# Passkeys (WebAuthn) from Scratch — FastAPI Companion

Companion project for **Implementing Passkeys (WebAuthn) from Scratch: A Phishing-Resistant Login Flow**.

## Directory Structure

```text
passkeys-fastapi/
├── README.md
├── requirements.txt
├── main.py
└── static/
    └── index.html
```

## Quickstart

```bash
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
uvicorn main:app --reload --port 8000
```

Open `http://localhost:8000` in a WebAuthn-capable browser. Note that `webauthn>=3.0.1` requires Python 3.10+.
