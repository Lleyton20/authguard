# AuthGuard

A small authentication service built with FastAPI that demonstrates how to do
auth *properly*: Argon2id password hashing, short-lived JWT access tokens,
refresh-token rotation with theft detection, account lockout, rate limiting,
and a structured audit log of every auth event.

It is intentionally small — one service, one SQLite database — so the security
mechanics are easy to read end to end. See [SECURITY.md](SECURITY.md) for the
threat model behind each control.

## Demo

No server or setup needed beyond installing the dependencies — the demo
drives the real app in-process and walks the whole story: register → login →
refresh rotation → **token reuse detected, family revoked** → brute-force
lockout → rate limiting → the audit trail it all left behind.

```bash
pip install -r requirements.txt
python demo.py
```

![Demo output](images/demo-output.png)

## Features

- **Registration & login** with passwords hashed using **Argon2id**
- **Short-lived access tokens** (JWT, 15 minutes) so a leaked token expires fast
- **Refresh tokens** (7 days) that **rotate on every use**
- **Reuse detection**: replaying an already-rotated refresh token revokes the
  entire token family — the standard defense against refresh-token theft
- **Account lockout** after 5 consecutive failed logins (15 minutes)
- **Rate limiting** per IP (20/min) and per account (10/min) on auth endpoints
- **Structured audit log**: every auth event written as a JSON line
- **No user enumeration**: identical error messages and constant-time password
  verification for unknown emails vs. wrong passwords
- Refresh tokens are stored only as **SHA-256 hashes** — a database leak does
  not leak usable tokens

## Architecture

![Architecture and threat model](images/architecture.png)

```
app/
├── main.py          # FastAPI app, table creation, /health
├── config.py        # pydantic-settings (env prefix AUTHGUARD_)
├── db.py            # SQLAlchemy engine/session (SQLite)
├── models.py        # User, RefreshToken (with token families)
├── security.py      # Argon2id hashing, JWT issue/verify, token hashing
├── rate_limit.py    # fixed-window in-memory rate limiter (per-IP, per-account)
├── audit.py         # JSON-lines audit log writer
├── schemas.py       # request/response models
└── routes/
    └── auth.py      # /auth/register, /login, /refresh, /logout, /me
tests/
└── test_auth.py     # pytest suite (FastAPI TestClient)
demo.py              # narrated end-to-end demo (python demo.py)
```

### Refresh rotation & reuse detection

```mermaid
sequenceDiagram
    participant C as Client
    participant A as Auth Service
    participant DB as Token Store
    C->>A: POST /auth/login
    A->>DB: create family F, store hash(token #1)
    A-->>C: access token + refresh token #1
    C->>A: POST /auth/refresh (token #1)
    A->>DB: mark #1 used, store hash(token #2) in family F
    A-->>C: access token + refresh token #2
    Note over C,A: later — token #1 is replayed (theft?)
    C->>A: POST /auth/refresh (token #1 again)
    A->>DB: #1 already used → REUSE DETECTED
    A->>DB: revoke ALL tokens in family F
    A-->>C: 401 — everyone must log in fresh
```

## Running it

```bash
python -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
uvicorn app.main:app --reload
```

The API is now at http://127.0.0.1:8000 (interactive docs at `/docs`).

Configuration is via environment variables prefixed `AUTHGUARD_`, e.g.
`AUTHGUARD_SECRET_KEY`, `AUTHGUARD_MAX_FAILED_LOGINS`. **Set a real secret key
outside of local development.**

## Example flow

```bash
# Register
curl -X POST localhost:8000/auth/register \
  -H 'Content-Type: application/json' \
  -d '{"email": "alice@example.com", "password": "correct-horse-battery-staple"}'

# Log in -> { "access_token": "...", "refresh_token": "...", ... }
curl -X POST localhost:8000/auth/login \
  -H 'Content-Type: application/json' \
  -d '{"email": "alice@example.com", "password": "correct-horse-battery-staple"}'

# Call a protected endpoint
curl localhost:8000/auth/me -H "Authorization: Bearer <access_token>"

# Refresh (the old refresh token is now spent; you get a new pair)
curl -X POST localhost:8000/auth/refresh \
  -H 'Content-Type: application/json' \
  -d '{"refresh_token": "<refresh_token>"}'

# Log out (revokes the whole token family)
curl -X POST localhost:8000/auth/logout \
  -H 'Content-Type: application/json' \
  -d '{"refresh_token": "<refresh_token>"}'
```

## Security controls

| Control | Defends against |
|---|---|
| Argon2id password hashing | Offline password cracking after a DB leak |
| Short-lived JWT access tokens (15 min) | Limits the window for a stolen access token |
| Refresh-token rotation | Limits the window for a stolen refresh token |
| Reuse detection → family revocation | Refresh-token theft/replay |
| Account lockout (5 failures → 15 min) | Online brute force against one account |
| Per-IP rate limit | Credential stuffing from a single source |
| Per-account rate limit | Password spraying / brute force from many sources |
| Uniform errors + dummy-hash verify | User enumeration (error-message and timing oracles) |
| Hashed refresh tokens at rest | Token theft from a database leak |
| JSON-lines audit log | Undetected attacks; enables incident reconstruction |

Full threat model, and what this project deliberately does *not* solve, are in
[SECURITY.md](SECURITY.md).

## Tests

```bash
pytest
```

The suite covers the happy path (register → login → /me), wrong passwords,
user-enumeration resistance, lockout after repeated failures (and counter reset
on success), per-account and per-IP rate limiting, refresh rotation, reuse
detection revoking the family, logout, and audit-log contents.

## Design decisions

- **Argon2id over bcrypt**: memory-hard hashing raises the cost of GPU/ASIC
  cracking; `argon2-cffi` provides it with sound defaults.
- **Refresh tokens are opaque random strings, not JWTs**: they must be
  revocable and single-use, which requires server-side state anyway. Only their
  SHA-256 hashes are stored (they are high-entropy, so a fast hash is fine —
  unlike passwords).
- **Access tokens are stateless JWTs**: verified without a DB lookup; the
  tradeoff is they can't be revoked before expiry, which is why they live only
  15 minutes.
- **Token families**: grouping rotations into a family makes reuse detection
  possible — a replayed old token implicates the whole chain, not just itself.
- **SQLite + in-memory rate limits**: zero-setup for a demo/single process. The
  seams are marked: swap the engine URL for Postgres and the limiter backend
  for Redis to scale out.
