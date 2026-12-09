import json

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from sqlalchemy.pool import StaticPool

from app import models
from app.config import settings
from app.db import get_db
from app.main import app
from app.rate_limit import rate_limiter

EMAIL = "alice@example.com"
PASSWORD = "correct-horse-battery-staple"


@pytest.fixture()
def client(tmp_path, monkeypatch):
    # Isolated in-memory DB per test.
    engine = create_engine(
        "sqlite://", connect_args={"check_same_thread": False}, poolclass=StaticPool
    )
    models.Base.metadata.create_all(bind=engine)
    TestingSession = sessionmaker(bind=engine, autoflush=False, expire_on_commit=False)

    def override_get_db():
        db = TestingSession()
        try:
            yield db
        finally:
            db.close()

    # Isolated audit log per test.
    audit_path = tmp_path / "audit.log"
    monkeypatch.setattr(settings, "audit_log_path", str(audit_path))

    rate_limiter.reset()
    app.dependency_overrides[get_db] = override_get_db
    with TestClient(app) as c:
        c.audit_path = audit_path  # type: ignore[attr-defined]
        yield c
    app.dependency_overrides.clear()


def register(client, email=EMAIL, password=PASSWORD):
    return client.post("/auth/register", json={"email": email, "password": password})


def login(client, email=EMAIL, password=PASSWORD):
    return client.post("/auth/login", json={"email": email, "password": password})


def read_audit(client):
    path = client.audit_path  # type: ignore[attr-defined]
    if not path.exists():
        return []
    return [json.loads(line) for line in path.read_text().splitlines() if line.strip()]


# --- happy paths -----------------------------------------------------------

def test_register_and_login_happy_path(client):
    r = register(client)
    assert r.status_code == 201
    assert r.json()["email"] == EMAIL

    r = login(client)
    assert r.status_code == 200
    body = r.json()
    assert body["access_token"]
    assert body["refresh_token"]
    assert body["token_type"] == "bearer"

    r = client.get("/auth/me", headers={"Authorization": f"Bearer {body['access_token']}"})
    assert r.status_code == 200
    assert r.json()["email"] == EMAIL


def test_register_duplicate_email_conflict(client):
    assert register(client).status_code == 201
    assert register(client).status_code == 409


def test_register_short_password_rejected(client):
    assert register(client, password="short").status_code == 422


def test_me_requires_valid_token(client):
    assert client.get("/auth/me").status_code == 401
    assert client.get("/auth/me", headers={"Authorization": "Bearer garbage"}).status_code == 401


# --- failed logins, lockout ------------------------------------------------

def test_wrong_password_rejected(client):
    register(client)
    r = login(client, password="wrong-password")
    assert r.status_code == 401
    assert "access_token" not in r.json()


def test_unknown_email_same_error_as_wrong_password(client):
    register(client)
    r1 = login(client, password="wrong-password")
    r2 = login(client, email="nobody@example.com", password="whatever123")
    assert r1.status_code == r2.status_code == 401
    assert r1.json()["detail"] == r2.json()["detail"]


def test_lockout_after_repeated_failures(client):
    register(client)
    for _ in range(settings.max_failed_logins):
        assert login(client, password="wrong-password").status_code == 401
    # Account is now locked: even the correct password is refused.
    r = login(client)
    assert r.status_code == 423


def test_successful_login_resets_failure_count(client):
    register(client)
    for _ in range(settings.max_failed_logins - 1):
        assert login(client, password="wrong-password").status_code == 401
    assert login(client).status_code == 200  # resets the counter
    for _ in range(settings.max_failed_logins - 1):
        assert login(client, password="wrong-password").status_code == 401
    assert login(client).status_code == 200  # still not locked


# --- rate limiting ----------------------------------------------------------

def test_per_account_rate_limit(client):
    register(client)
    # Burn the account's login budget with failures, staying under the lockout
    # threshold semantics by using distinct... no: lockout would trigger first.
    # Use an unregistered account instead — rate limit applies before lookup.
    limit = settings.rate_limit_per_account
    statuses = [
        login(client, email="victim@example.com", password="guess").status_code
        for _ in range(limit + 1)
    ]
    assert statuses[-1] == 429
    assert all(s == 401 for s in statuses[:-1])


def test_per_ip_rate_limit(client, monkeypatch):
    monkeypatch.setattr(settings, "rate_limit_per_account", 10_000)  # isolate IP limit
    limit = settings.rate_limit_per_ip
    statuses = [
        login(client, email=f"user{i}@example.com", password="guess").status_code
        for i in range(limit + 1)
    ]
    assert statuses[-1] == 429


# --- refresh rotation & reuse detection ------------------------------------

def test_refresh_rotation_issues_new_tokens(client):
    register(client)
    tokens = login(client).json()
    r = client.post("/auth/refresh", json={"refresh_token": tokens["refresh_token"]})
    assert r.status_code == 200
    new_tokens = r.json()
    assert new_tokens["refresh_token"] != tokens["refresh_token"]
    assert new_tokens["access_token"]


def test_refresh_reuse_revokes_family(client):
    register(client)
    tokens = login(client).json()
    old_refresh = tokens["refresh_token"]

    # Legitimate rotation: old token is spent, new one issued.
    r = client.post("/auth/refresh", json={"refresh_token": old_refresh})
    assert r.status_code == 200
    newest_refresh = r.json()["refresh_token"]

    # Attacker replays the stolen old token -> reuse detected.
    r = client.post("/auth/refresh", json={"refresh_token": old_refresh})
    assert r.status_code == 401

    # The whole family is revoked: even the newest token is now dead.
    r = client.post("/auth/refresh", json={"refresh_token": newest_refresh})
    assert r.status_code == 401


def test_refresh_unknown_token_rejected(client):
    r = client.post("/auth/refresh", json={"refresh_token": "not-a-real-token"})
    assert r.status_code == 401


def test_logout_revokes_family(client):
    register(client)
    tokens = login(client).json()
    r = client.post("/auth/logout", json={"refresh_token": tokens["refresh_token"]})
    assert r.status_code == 204
    r = client.post("/auth/refresh", json={"refresh_token": tokens["refresh_token"]})
    assert r.status_code == 401


# --- audit log ---------------------------------------------------------------

def test_audit_log_records_events(client):
    register(client)
    login(client, password="wrong-password")
    tokens = login(client).json()
    client.post("/auth/refresh", json={"refresh_token": tokens["refresh_token"]})
    client.post("/auth/refresh", json={"refresh_token": tokens["refresh_token"]})  # reuse

    events = [e["event"] for e in read_audit(client)]
    assert "register_success" in events
    assert "login_failed" in events
    assert "login_success" in events
    assert "token_refreshed" in events
    assert "refresh_reuse_detected" in events


def test_audit_log_lockout_event(client):
    register(client)
    for _ in range(settings.max_failed_logins):
        login(client, password="wrong-password")
    events = [e["event"] for e in read_audit(client)]
    assert "account_locked" in events


def test_audit_entries_are_json_lines_with_fields(client):
    register(client)
    entries = read_audit(client)
    assert entries, "expected at least one audit entry"
    for e in entries:
        assert "ts" in e and "event" in e and "email" in e and "ip" in e
