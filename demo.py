#!/usr/bin/env python3
"""AuthGuard demo — walks the full security story in one run.

No server needed: it drives the real FastAPI app in-process (TestClient)
against a throwaway database and audit log in a temp directory.

    pip install -r requirements.txt
    python demo.py

Demo configuration note: the per-IP rate limit is raised for this run only,
so the *per-account* limit is the one that trips on camera. Every other
setting is the production default.
"""

import json
import os
import tempfile

# Point the app at throwaway storage BEFORE importing it.
_tmp = tempfile.mkdtemp(prefix="authguard-demo-")
os.environ["AUTHGUARD_DATABASE_URL"] = f"sqlite:///{_tmp}/demo.db"
os.environ["AUTHGUARD_AUDIT_LOG_PATH"] = f"{_tmp}/audit.log"

from fastapi.testclient import TestClient  # noqa: E402

from app.config import settings  # noqa: E402
from app.main import app  # noqa: E402

settings.rate_limit_per_ip = 10_000  # see docstring: isolate per-account limit

client = TestClient(app)

ALICE = {"email": "alice@example.com", "password": "correct-horse-battery-staple"}
BOB = {"email": "bob@example.com", "password": "bobs-own-password-123"}


def step(title: str) -> None:
    print()
    print("=" * 72)
    print(f"  {title}")
    print("=" * 72)


def show(label: str, response) -> None:
    body = response.json() if response.content else {}
    print(f"  {label:<46} -> HTTP {response.status_code}")
    return body


def short(token: str) -> str:
    return token[:28] + "..."


# ---------------------------------------------------------------------------
step("STEP 1 — Register a user (password stored as an Argon2id hash)")
r = client.post("/auth/register", json=ALICE)
show("POST /auth/register  alice@example.com", r)

step("STEP 2 — Log in: short-lived access token + refresh token")
r = client.post("/auth/login", json=ALICE)
tokens = show("POST /auth/login  correct password", r)
print(f"    access_token : {short(tokens['access_token'])}  (JWT, expires in {tokens['expires_in']}s)")
print(f"    refresh_token: {short(tokens['refresh_token'])}  (opaque, stored only as a hash)")

r = client.get("/auth/me", headers={"Authorization": f"Bearer {tokens['access_token']}"})
show("GET  /auth/me  with access token", r)

step("STEP 3 — Refresh ROTATES: the old refresh token is spent")
old_refresh = tokens["refresh_token"]
r = client.post("/auth/refresh", json={"refresh_token": old_refresh})
tokens = show("POST /auth/refresh  with refresh token #1", r)
new_refresh = tokens["refresh_token"]
print(f"    refresh_token: {short(new_refresh)}  (a brand-new token #2)")

step("STEP 4 — REUSE: replaying token #1 revokes the whole family")
print("  An attacker who stole token #1 (or a buggy client) presents it again:")
r = client.post("/auth/refresh", json={"refresh_token": old_refresh})
show("POST /auth/refresh  with STOLEN token #1", r)
print("  Reuse detected -> every token in the family is revoked, including #2:")
r = client.post("/auth/refresh", json={"refresh_token": new_refresh})
show("POST /auth/refresh  with legitimate token #2", r)
print("  Both sides are logged out and must log in fresh. The attacker gains nothing.")

step("STEP 5 — Brute force: account lockout after repeated failures")
r = client.post("/auth/register", json=BOB)
show("POST /auth/register  bob@example.com", r)
for i in range(1, settings.max_failed_logins + 1):
    r = client.post("/auth/login", json={"email": BOB["email"], "password": f"guess-{i}"})
    show(f"POST /auth/login  wrong password #{i}", r)
print(f"  {settings.max_failed_logins} failures -> account locked for {settings.lockout_seconds // 60} minutes.")
print("  Even the CORRECT password is now refused during the lockout:")
r = client.post("/auth/login", json=BOB)
show("POST /auth/login  correct password (locked)", r)

step("STEP 6 — Credential stuffing: per-account rate limiting")
print("  Rapid-fire guesses against an account, from 'many sources' —")
print(f"  the per-account limit is {settings.rate_limit_per_account} attempts/minute:")
for i in range(1, settings.rate_limit_per_account + 2):
    r = client.post("/auth/login", json={"email": "carol@example.com", "password": f"guess-{i}"})
    show(f"POST /auth/login  guess #{i} for carol@example.com", r)

step("STEP 7 — The audit log: every event above, as JSON lines")
with open(settings.audit_log_path) as f:
    events = [json.loads(line) for line in f if line.strip()]
for e in events:
    print(f"    {e['ts'][11:19]}  {e['event']:<24} {e['email'] or '-'}")
print()
print(f"  {len(events)} events recorded. This is the trail an incident responder")
print("  would follow to reconstruct the attack — including the reuse detection")
print("  in Step 4 and the lockout in Step 5.")
print()
print("Demo complete.")
