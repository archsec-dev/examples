import json
import os
import secrets
import sqlite3
import time
import uuid
from contextlib import contextmanager
from typing import Any

from fastapi import FastAPI, HTTPException, Request, Response
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles
from itsdangerous import BadSignature, TimestampSigner
from pydantic import BaseModel
from webauthn import (
    base64url_to_bytes,
    generate_authentication_options,
    generate_registration_options,
    options_to_json,
    verify_authentication_response,
    verify_registration_response,
)
from webauthn.helpers import bytes_to_base64url
from webauthn.helpers.structs import (
    AttestationConveyancePreference,
    AuthenticatorSelectionCriteria,
    PublicKeyCredentialDescriptor,
    ResidentKeyRequirement,
    UserVerificationRequirement,
)

RP_ID = os.getenv("RP_ID", "localhost")
RP_NAME = os.getenv("RP_NAME", "ArchSec Passkey Demo")
ORIGIN = os.getenv("ORIGIN", "http://localhost:8000")
SESSION_SECRET = os.getenv("SESSION_SECRET", secrets.token_hex(32))
IS_PROD = ORIGIN.startswith("https://")

app = FastAPI(title="Passkeys from Scratch (FastAPI)")
app.mount("/static", StaticFiles(directory="static"), name="static")
signer = TimestampSigner(SESSION_SECRET)

# Single-use, short-TTL challenge store.
# PRODUCTION NOTE: Replace this in-memory dict with Redis using SETEX + atomic GETDEL
# so challenges work across multiple worker processes and expire automatically.
CHALLENGE_TTL_SECONDS = 60
_challenges: dict[str, tuple[bytes, float, str | None]] = {}


def store_challenge(challenge: bytes, user_id: str | None = None) -> str:
    ceremony_id = secrets.token_urlsafe(24)
    _challenges[ceremony_id] = (challenge, time.time() + CHALLENGE_TTL_SECONDS, user_id)
    return ceremony_id


def consume_challenge(ceremony_id: str) -> tuple[bytes, str | None]:
    entry = _challenges.pop(ceremony_id, None)  # Atomic single-use pop
    if not entry:
        raise HTTPException(status_code=400, detail="Invalid or already-used challenge")
    challenge, expires_at, user_id = entry
    if time.time() > expires_at:
        raise HTTPException(status_code=400, detail="Challenge expired")
    return challenge, user_id


@contextmanager
def get_db():
    conn = sqlite3.connect("passkeys.db")
    conn.row_factory = sqlite3.Row
    try:
        yield conn
        conn.commit()
    finally:
        conn.close()


def init_db():
    with get_db() as db:
        db.executescript(
            """
            CREATE TABLE IF NOT EXISTS users (
                id TEXT PRIMARY KEY,
                username TEXT UNIQUE NOT NULL,
                display_name TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS credentials (
                credential_id TEXT PRIMARY KEY,
                user_id TEXT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                public_key BLOB NOT NULL,
                sign_count INTEGER NOT NULL DEFAULT 0,
                transports TEXT
            );
            """
        )


init_db()


class RegisterOptionsReq(BaseModel):
    username: str


class VerifyReq(BaseModel):
    ceremony_id: str
    credential: dict[str, Any]


def set_session_cookie(response: Response, user_id: str) -> None:
    token = signer.sign(user_id).decode("utf-8")
    response.set_cookie(
        key="session",
        value=token,
        httponly=True,
        secure=IS_PROD,  # Always True in production HTTPS
        samesite="lax",
        max_age=3600,
    )


@app.get("/")
def index():
    return FileResponse("static/index.html")


@app.get("/me")
def get_current_user(request: Request):
    cookie = request.cookies.get("session")
    if not cookie:
        return {"authenticated": False}
    try:
        user_id = signer.unsign(cookie, max_age=3600).decode("utf-8")
    except BadSignature:
        return {"authenticated": False}
    with get_db() as db:
        user = db.execute("SELECT id, username FROM users WHERE id = ?", (user_id,)).fetchone()
        if not user:
            return {"authenticated": False}
        creds = db.execute(
            "SELECT credential_id, sign_count FROM credentials WHERE user_id = ?", (user_id,)
        ).fetchall()
    return {
        "authenticated": True,
        "username": user["username"],
        "credentials": [dict(c) for c in creds],
    }


@app.post("/register/options")
def register_options(body: RegisterOptionsReq):
    username = body.username.strip().lower()
    if not username:
        raise HTTPException(status_code=400, detail="Username is required")

    with get_db() as db:
        row = db.execute("SELECT id FROM users WHERE username = ?", (username,)).fetchone()
        if row:
            user_id = row["id"]
            existing = db.execute(
                "SELECT credential_id FROM credentials WHERE user_id = ?", (user_id,)
            ).fetchall()
        else:
            user_id = str(uuid.uuid4())
            db.execute(
                "INSERT INTO users (id, username, display_name) VALUES (?, ?, ?)",
                (user_id, username, username),
            )
            existing = []

    exclude_credentials = [
        PublicKeyCredentialDescriptor(id=base64url_to_bytes(c["credential_id"]))
        for c in existing
    ]

    options = generate_registration_options(
        rp_id=RP_ID,
        rp_name=RP_NAME,
        user_id=user_id.encode("utf-8"),
        user_name=username,
        user_display_name=username,
        attestation=AttestationConveyancePreference.NONE,
        exclude_credentials=exclude_credentials,
        authenticator_selection=AuthenticatorSelectionCriteria(
            resident_key=ResidentKeyRequirement.REQUIRED,
            user_verification=UserVerificationRequirement.REQUIRED,
        ),
    )
    ceremony_id = store_challenge(options.challenge, user_id=user_id)
    return {"ceremony_id": ceremony_id, "options": json.loads(options_to_json(options))}


@app.post("/register/verify")
def register_verify(body: VerifyReq, response: Response):
    expected_challenge, user_id = consume_challenge(body.ceremony_id)
    if not user_id:
        raise HTTPException(status_code=400, detail="Missing user context")

    try:
        verification = verify_registration_response(
            credential=body.credential,
            expected_challenge=expected_challenge,
            expected_origin=ORIGIN,
            expected_rp_id=RP_ID,
            require_user_verification=True,
        )
    except Exception as exc:
        raise HTTPException(status_code=400, detail=f"Registration failed: {exc}")

    cred_id_b64 = bytes_to_base64url(verification.credential_id)
    transports = json.dumps(body.credential.get("response", {}).get("transports", []))

    with get_db() as db:
        db.execute(
            """
            INSERT INTO credentials (credential_id, user_id, public_key, sign_count, transports)
            VALUES (?, ?, ?, ?, ?)
            """,
            (
                cred_id_b64,
                user_id,
                verification.credential_public_key,
                verification.sign_count,
                transports,
            ),
        )

    set_session_cookie(response, user_id)
    return {"verified": True, "credential_id": cred_id_b64}


@app.post("/login/options")
def login_options():
    # Empty allow_credentials enables discoverable passkeys & Conditional UI autofill
    options = generate_authentication_options(
        rp_id=RP_ID,
        user_verification=UserVerificationRequirement.REQUIRED,
    )
    ceremony_id = store_challenge(options.challenge)
    return {"ceremony_id": ceremony_id, "options": json.loads(options_to_json(options))}


@app.post("/login/verify")
def login_verify(body: VerifyReq, response: Response):
    expected_challenge, _ = consume_challenge(body.ceremony_id)
    raw_id = body.credential.get("id")
    if not raw_id:
        raise HTTPException(status_code=400, detail="Missing credential ID")

    with get_db() as db:
        cred = db.execute(
            "SELECT credential_id, user_id, public_key, sign_count FROM credentials WHERE credential_id = ?",
            (raw_id,),
        ).fetchone()
        if not cred:
            raise HTTPException(status_code=401, detail="Unknown credential")

        try:
            verification = verify_authentication_response(
                credential=body.credential,
                expected_challenge=expected_challenge,
                expected_origin=ORIGIN,
                expected_rp_id=RP_ID,
                credential_public_key=cred["public_key"],
                credential_current_sign_count=cred["sign_count"],
                require_user_verification=True,
            )
        except Exception as exc:
            raise HTTPException(status_code=401, detail=f"Authentication failed: {exc}")

        db.execute(
            "UPDATE credentials SET sign_count = ? WHERE credential_id = ?",
            (verification.new_sign_count, cred["credential_id"]),
        )

    set_session_cookie(response, cred["user_id"])
    return {"verified": True, "user_id": cred["user_id"]}
