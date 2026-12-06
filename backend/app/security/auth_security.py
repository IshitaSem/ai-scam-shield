"""Argon2id password hashing, JWT validation, refresh-token rotation, and CSRF guards."""

from __future__ import annotations

import hashlib
import hmac
import re
import secrets
import uuid
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, Optional, Tuple
from urllib.parse import urlparse

import jwt
from argon2 import PasswordHasher, Type as Argon2Type
from argon2.exceptions import InvalidHashError, VerifyMismatchError
from fastapi import Request
from sqlalchemy import delete, or_, select, update
from sqlalchemy.orm import Session

from app.config import Settings
from app.database import DEMO_USER_ID, ensure_utc
from app.models import RefreshToken, User

_PASSWORD_HASHER = PasswordHasher(
    time_cost=3,
    memory_cost=65536,
    parallelism=4,
    hash_len=32,
    salt_len=16,
    type=Argon2Type.ID,
)

# Precomputed valid Argon2id dummy hash used to equalize timing when email does not exist
_DUMMY_ARGON2_HASH = _PASSWORD_HASHER.hash("DummyTimingEqualizer#2026!")


class AuthSecurityError(Exception):
    """Authentication or authorization security error."""

    def __init__(self, message: str, code: str = "UNAUTHORIZED", status_code: int = 401) -> None:
        super().__init__(message)
        self.message = message
        self.code = code
        self.status_code = status_code


def normalize_email(email: str) -> str:
    """Normalize email addresses consistently for uniqueness and lookups."""
    return email.strip().lower()


def compute_initials(full_name: str) -> str:
    """Compute 1-2 character avatar initials from full name."""
    parts = [p for p in full_name.strip().split() if p]
    if len(parts) >= 2:
        return (parts[0][0] + parts[-1][0]).upper()
    if parts:
        return parts[0][:2].upper()
    return "U"


def validate_password_strength(password: str) -> Optional[str]:
    """Enforce strong password rules. Returns an error message or None if valid."""
    if not password or len(password) < 8:
        return "Password must be at least 8 characters long."
    if len(password) > 128:
        return "Password cannot exceed 128 characters."
    if not re.search(r"[A-Z]", password):
        return "Password must contain at least one uppercase letter."
    if not re.search(r"[a-z]", password):
        return "Password must contain at least one lowercase letter."
    if not re.search(r"\d", password):
        return "Password must contain at least one digit."
    if not re.search(r"[^A-Za-z0-9\s]", password):
        return "Password must contain at least one special character."
    return None


def hash_password(password: str) -> str:
    """Hash a password with Argon2id."""
    return _PASSWORD_HASHER.hash(password)


def verify_password(plain_password: str, password_hash: Optional[str]) -> bool:
    """Verify password against Argon2id hash (equalizes timing when hash is absent)."""
    if not password_hash:
        try:
            _PASSWORD_HASHER.verify(_DUMMY_ARGON2_HASH, plain_password)
        except (VerifyMismatchError, InvalidHashError):
            pass
        return False
    try:
        return _PASSWORD_HASHER.verify(password_hash, plain_password)
    except (VerifyMismatchError, InvalidHashError):
        return False


def hash_refresh_token(raw_token: str) -> str:
    """Store only SHA-256 hash of refresh tokens in the database."""
    return hashlib.sha256(raw_token.encode("utf-8")).hexdigest()


def create_access_token(user: User, settings: Settings) -> Tuple[str, int]:
    """Create a short-lived signed HS256 JWT access token."""
    now = datetime.now(timezone.utc)
    ttl_minutes = settings.access_token_expire_minutes
    exp = now + timedelta(minutes=ttl_minutes)
    payload: Dict[str, Any] = {
        "sub": user.id,
        "email": user.email,
        "is_demo": bool(user.is_demo),
        "role": user.role,
        "tv": int(user.token_version),
        "type": "access",
        "iss": settings.jwt_issuer,
        "aud": settings.jwt_audience,
        "iat": int(now.timestamp()),
        "nbf": int(now.timestamp()),
        "jti": uuid.uuid4().hex,
        "exp": int(exp.timestamp()),
    }
    token = jwt.encode(payload, settings.effective_jwt_secret, algorithm=settings.jwt_algorithm)
    return token, ttl_minutes * 60


def decode_and_validate_access_token(token: str, settings: Settings) -> Dict[str, Any]:
    """Strictly verify JWT signature, HS256 algorithm, expiration, issuer, audience, and type."""
    if not token or not token.strip():
        raise AuthSecurityError("Authentication required.", code="UNAUTHORIZED", status_code=401)

    try:
        # Enforce exact algorithm allowlist (prevents 'none' and HS/RS substitution)
        header = jwt.get_unverified_header(token)
        if header.get("alg") != settings.jwt_algorithm:
            raise AuthSecurityError("Invalid authentication token.", code="INVALID_TOKEN", status_code=401)

        payload = jwt.decode(
            token,
            settings.effective_jwt_secret,
            algorithms=[settings.jwt_algorithm],
            issuer=settings.jwt_issuer,
            audience=settings.jwt_audience,
            options={
                "require": ["sub", "exp", "iat", "iss", "aud", "type", "tv"],
                "verify_signature": True,
                "verify_exp": True,
                "verify_iat": True,
                "verify_nbf": True,
                "verify_iss": True,
                "verify_aud": True,
            },
        )
    except jwt.ExpiredSignatureError as exc:
        raise AuthSecurityError("Session access token expired.", code="TOKEN_EXPIRED", status_code=401) from exc
    except jwt.PyJWTError as exc:
        raise AuthSecurityError("Invalid authentication token.", code="INVALID_TOKEN", status_code=401) from exc

    if payload.get("type") != "access":
        raise AuthSecurityError("Invalid token type.", code="INVALID_TOKEN_TYPE", status_code=401)

    if not payload.get("sub"):
        raise AuthSecurityError("Invalid authentication subject.", code="INVALID_TOKEN", status_code=401)

    return payload


def issue_refresh_session(
    db: Session,
    user: User,
    settings: Settings,
    *,
    family_id: Optional[str] = None,
) -> Tuple[str, RefreshToken]:
    """Create and persist a new hashed refresh token in the database."""
    raw_token = secrets.token_urlsafe(48)
    now = datetime.now(timezone.utc)
    expires_at = now + timedelta(days=1 if user.is_demo else settings.refresh_token_expire_days)
    row = RefreshToken(
        id=str(uuid.uuid4()),
        user_id=user.id,
        family_id=family_id or str(uuid.uuid4()),
        token_hash=hash_refresh_token(raw_token),
        is_demo=bool(user.is_demo),
        expires_at=expires_at,
    )
    db.add(row)
    db.flush()
    return raw_token, row


def rotate_refresh_session(
    db: Session,
    raw_refresh_token: str,
    settings: Settings,
) -> Tuple[User, str, RefreshToken]:
    """Validate, rotate, and detect reuse of a refresh token."""
    token_hash = hash_refresh_token(raw_refresh_token)
    existing = db.execute(
        select(RefreshToken).where(RefreshToken.token_hash == token_hash)
    ).scalar_one_or_none()

    if existing is None:
        raise AuthSecurityError("Invalid or expired refresh session.", code="INVALID_REFRESH", status_code=401)

    now = datetime.now(timezone.utc)

    # REUSE DETECTION: If a previously rotated/revoked token is replayed, revoke the entire
    # refresh session family AND bump token_version to invalidate active access JWTs immediately.
    if existing.revoked_at is not None:
        db.execute(
            update(RefreshToken)
            .where(RefreshToken.family_id == existing.family_id, RefreshToken.revoked_at.is_(None))
            .values(revoked_at=now)
        )
        compromised_user = db.execute(select(User).where(User.id == existing.user_id)).scalar_one_or_none()
        if compromised_user is not None and not compromised_user.is_demo:
            compromised_user.token_version = int(compromised_user.token_version) + 1
        db.commit()
        raise AuthSecurityError(
            "Refresh session revoked due to potential token reuse. Please sign in again.",
            code="SESSION_REVOKED",
            status_code=401,
        )

    if ensure_utc(existing.expires_at) <= now:
        existing.revoked_at = now
        db.commit()
        raise AuthSecurityError("Refresh session expired. Please sign in again.", code="REFRESH_EXPIRED", status_code=401)

    # Atomic Compare-And-Swap claim so concurrent multi-worker refreshes CANNOT mint 2 sessions
    claim_res = db.execute(
        update(RefreshToken)
        .where(
            RefreshToken.id == existing.id,
            RefreshToken.revoked_at.is_(None),
        )
        .values(revoked_at=now)
    )
    if int(claim_res.rowcount or 0) != 1:
        db.execute(
            update(RefreshToken)
            .where(RefreshToken.family_id == existing.family_id, RefreshToken.revoked_at.is_(None))
            .values(revoked_at=now)
        )
        raced_user = db.execute(select(User).where(User.id == existing.user_id)).scalar_one_or_none()
        if raced_user is not None and not raced_user.is_demo:
            raced_user.token_version = int(raced_user.token_version) + 1
        db.commit()
        raise AuthSecurityError(
            "Refresh session revoked due to concurrent or repeated token use. Please sign in again.",
            code="SESSION_REVOKED",
            status_code=401,
        )

    user = db.execute(select(User).where(User.id == existing.user_id)).scalar_one_or_none()
    if user is None or not user.is_active:
        db.commit()
        raise AuthSecurityError("Account is inactive or unavailable.", code="ACCOUNT_INACTIVE", status_code=401)

    # Rotate: issue replacement token in same family and record replacement pointer
    new_raw, new_row = issue_refresh_session(db, user, settings, family_id=existing.family_id)
    db.execute(
        update(RefreshToken)
        .where(RefreshToken.id == existing.id)
        .values(replaced_by_id=new_row.id)
    )
    db.commit()
    return user, new_raw, new_row


def revoke_refresh_family(db: Session, raw_refresh_token: str) -> Optional[str]:
    """Revoke the entire refresh token family associated with a refresh token."""
    token_hash = hash_refresh_token(raw_refresh_token)
    existing = db.execute(
        select(RefreshToken).where(RefreshToken.token_hash == token_hash)
    ).scalar_one_or_none()
    if existing is None:
        return None
    now = datetime.now(timezone.utc)
    db.execute(
        update(RefreshToken)
        .where(RefreshToken.family_id == existing.family_id, RefreshToken.revoked_at.is_(None))
        .values(revoked_at=now)
    )
    return existing.user_id


def verify_origin_if_present(request: Request, settings: Settings, *, reject_cross_site_fetch: bool = False) -> None:
    """Enforce allowed Origin / Referer / Sec-Fetch-Site checks when sent by browsers."""
    # CORS preflight requests carry no cookies or state mutations and are handled by CORSMiddleware
    if request.method.upper() == "OPTIONS":
        return
    allowed_lower = {o.lower() for o in settings.allowed_origins}
    origin = request.headers.get("origin")
    origin_verified = False
    if origin:
        if origin.lower() not in allowed_lower:
            raise AuthSecurityError("Cross-origin request rejected by CSRF policy.", code="CSRF_ERROR", status_code=403)
        origin_verified = True
    else:
        referer = request.headers.get("referer")
        if referer:
            parsed = urlparse(referer)
            if parsed.scheme and parsed.netloc:
                referer_origin = f"{parsed.scheme}://{parsed.netloc}".lower()
                if referer_origin not in allowed_lower:
                    raise AuthSecurityError("Cross-origin referer rejected by CSRF policy.", code="CSRF_ERROR", status_code=403)

    if reject_cross_site_fetch:
        sec_fetch_site = (request.headers.get("sec-fetch-site") or "").strip().lower()
        # Reject cross-site requests unless Origin matched the explicit CORS allowlist
        if sec_fetch_site == "cross-site" and not origin_verified:
            raise AuthSecurityError("Cross-site state mutation rejected by CSRF policy.", code="CSRF_ERROR", status_code=403)


def cleanup_expired_auth_records(
    db: Session,
    settings: Settings,
    *,
    now: Optional[datetime] = None,
) -> Dict[str, int]:
    """Purge expired/stale-revoked refresh tokens and expired ephemeral demo sessions idempotently.

    Active refresh tokens (revoked_at IS NULL and expires_at > now) are strictly preserved.
    """
    ref_time = now or datetime.now(timezone.utc)
    revoked_cutoff = ref_time - timedelta(days=settings.refresh_token_retention_days)
    demo_cutoff = ref_time - timedelta(hours=settings.demo_session_retention_hours)

    token_del = db.execute(
        delete(RefreshToken).where(
            or_(
                RefreshToken.expires_at <= ref_time,
                (RefreshToken.revoked_at.is_not(None)) & (RefreshToken.revoked_at <= revoked_cutoff),
            )
        )
    )
    deleted_tokens = int(token_del.rowcount or 0)

    active_demo_subquery = select(RefreshToken.user_id).where(
        RefreshToken.revoked_at.is_(None),
        RefreshToken.expires_at > ref_time,
    )
    demo_users = list(
        db.execute(
            select(User).where(
                User.is_demo.is_(True),
                User.id != DEMO_USER_ID,
                User.created_at <= demo_cutoff,
                ~User.id.in_(active_demo_subquery),
            )
        ).scalars().all()
    )
    deleted_demo_users = 0
    for demo_u in demo_users:
        db.delete(demo_u)
        deleted_demo_users += 1

    db.commit()
    return {
        "deletedRefreshTokens": deleted_tokens,
        "deletedDemoUsers": deleted_demo_users,
    }


def verify_csrf_for_cookie_request(request: Request, settings: Settings) -> None:
    """Enforce Origin check and double-submit CSRF cookie/header verification."""
    verify_origin_if_present(request, settings, reject_cross_site_fetch=True)

    csrf_cookie = request.cookies.get(settings.csrf_cookie_name)
    csrf_header = request.headers.get("X-CSRF-Token")
    if not csrf_cookie or not csrf_header or not hmac.compare_digest(csrf_cookie, csrf_header):
        raise AuthSecurityError("Missing or invalid CSRF token.", code="CSRF_ERROR", status_code=403)
