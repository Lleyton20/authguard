"""Authentication endpoints: register, login, refresh, logout, /me."""

import uuid
from datetime import datetime, timedelta, timezone

import jwt
from fastapi import APIRouter, Depends, HTTPException, Request, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from sqlalchemy.orm import Session

from ..audit import audit
from ..config import settings
from ..db import get_db
from ..models import RefreshToken, User
from ..rate_limit import rate_limiter
from ..schemas import LoginRequest, RefreshRequest, RegisterRequest, TokenResponse, UserResponse
from ..security import (
    DUMMY_HASH,
    create_access_token,
    decode_access_token,
    hash_password,
    hash_token,
    new_refresh_token,
    verify_password,
)

router = APIRouter(prefix="/auth", tags=["auth"])
bearer = HTTPBearer(auto_error=False)


def _client_ip(request: Request) -> str:
    return request.client.host if request.client else "unknown"


def _now() -> datetime:
    """Naive UTC, matching how SQLite stores datetimes (see models.utcnow)."""
    return datetime.now(timezone.utc).replace(tzinfo=None)


def _check_ip_limit(request: Request) -> None:
    if not rate_limiter.allow_ip(_client_ip(request)):
        raise HTTPException(status.HTTP_429_TOO_MANY_REQUESTS, "Too many requests from this IP")


def _issue_tokens(db: Session, user: User, family_id: str) -> TokenResponse:
    raw_refresh = new_refresh_token()
    db.add(
        RefreshToken(
            user_id=user.id,
            family_id=family_id,
            token_hash=hash_token(raw_refresh),
            expires_at=_now() + timedelta(seconds=settings.refresh_token_ttl_seconds),
        )
    )
    db.commit()
    return TokenResponse(
        access_token=create_access_token(user.id, user.email),
        refresh_token=raw_refresh,
        expires_in=settings.access_token_ttl_seconds,
    )


def _revoke_family(db: Session, family_id: str) -> None:
    db.query(RefreshToken).filter(RefreshToken.family_id == family_id).update({"revoked": True})
    db.commit()


@router.post("/register", response_model=UserResponse, status_code=status.HTTP_201_CREATED)
def register(body: RegisterRequest, request: Request, db: Session = Depends(get_db)):
    _check_ip_limit(request)
    ip = _client_ip(request)
    existing = db.query(User).filter(User.email == body.email.lower()).first()
    if existing:
        audit("register_failed", email=body.email, ip=ip, detail="email already registered")
        raise HTTPException(status.HTTP_409_CONFLICT, "Email already registered")
    user = User(email=body.email.lower(), password_hash=hash_password(body.password))
    db.add(user)
    db.commit()
    db.refresh(user)
    audit("register_success", email=user.email, ip=ip)
    return UserResponse(id=user.id, email=user.email)


@router.post("/login", response_model=TokenResponse)
def login(body: LoginRequest, request: Request, db: Session = Depends(get_db)):
    _check_ip_limit(request)
    ip = _client_ip(request)
    email = body.email.lower()

    if not rate_limiter.allow_account(email):
        audit("login_rate_limited", email=email, ip=ip)
        raise HTTPException(status.HTTP_429_TOO_MANY_REQUESTS, "Too many login attempts for this account")

    user = db.query(User).filter(User.email == email).first()
    now = _now()

    if user and user.locked_until and user.locked_until > now:
        audit("login_blocked_locked", email=email, ip=ip)
        raise HTTPException(status.HTTP_423_LOCKED, "Account is temporarily locked")

    # Always run a verify (against a dummy hash if the user doesn't exist) so
    # response timing doesn't reveal whether the email is registered.
    password_ok = verify_password(body.password, user.password_hash if user else DUMMY_HASH)

    if not user or not password_ok:
        audit("login_failed", email=email, ip=ip, detail="bad credentials")
        if user:
            user.failed_login_count += 1
            if user.failed_login_count >= settings.max_failed_logins:
                user.locked_until = now + timedelta(seconds=settings.lockout_seconds)
                user.failed_login_count = 0
                audit("account_locked", email=email, ip=ip,
                      detail=f"locked for {settings.lockout_seconds}s after repeated failures")
            db.commit()
        # Same message for unknown email and wrong password: no user enumeration.
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "Invalid email or password")

    user.failed_login_count = 0
    user.locked_until = None
    db.commit()
    audit("login_success", email=email, ip=ip)
    return _issue_tokens(db, user, family_id=uuid.uuid4().hex)


@router.post("/refresh", response_model=TokenResponse)
def refresh(body: RefreshRequest, request: Request, db: Session = Depends(get_db)):
    _check_ip_limit(request)
    ip = _client_ip(request)
    token = db.query(RefreshToken).filter(RefreshToken.token_hash == hash_token(body.refresh_token)).first()

    if not token:
        audit("refresh_failed", ip=ip, detail="unknown token")
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "Invalid refresh token")

    user = db.get(User, token.user_id)

    if token.revoked:
        audit("refresh_failed", email=user.email if user else None, ip=ip, detail="token family revoked")
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "Invalid refresh token")

    if token.used:
        # An already-rotated token was presented again. Either the legitimate
        # client lost a race, or an attacker replayed a stolen token. Treat it
        # as theft: revoke the entire family, forcing a fresh login.
        _revoke_family(db, token.family_id)
        audit("refresh_reuse_detected", email=user.email if user else None, ip=ip,
              detail="rotated token replayed; family revoked")
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "Invalid refresh token")

    if token.expires_at < _now():
        audit("refresh_failed", email=user.email if user else None, ip=ip, detail="token expired")
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "Invalid refresh token")

    # Rotate: the presented token is spent, a fresh one is issued in its place.
    token.used = True
    db.commit()
    audit("token_refreshed", email=user.email if user else None, ip=ip)
    return _issue_tokens(db, user, family_id=token.family_id)


@router.post("/logout", status_code=status.HTTP_204_NO_CONTENT)
def logout(body: RefreshRequest, request: Request, db: Session = Depends(get_db)):
    token = db.query(RefreshToken).filter(RefreshToken.token_hash == hash_token(body.refresh_token)).first()
    if token:
        _revoke_family(db, token.family_id)
        user = db.get(User, token.user_id)
        audit("logout", email=user.email if user else None, ip=_client_ip(request))


def get_current_user(
    creds: HTTPAuthorizationCredentials | None = Depends(bearer),
    db: Session = Depends(get_db),
) -> User:
    if creds is None:
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "Missing access token")
    try:
        payload = decode_access_token(creds.credentials)
    except jwt.PyJWTError:
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "Invalid or expired access token")
    if payload.get("type") != "access":
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "Invalid token type")
    user = db.get(User, int(payload["sub"]))
    if not user:
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "User not found")
    return user


@router.get("/me", response_model=UserResponse)
def me(user: User = Depends(get_current_user)):
    return UserResponse(id=user.id, email=user.email)
