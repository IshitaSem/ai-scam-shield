"""FastAPI dependency providers for authentication, authorization, rate limiting, and AI."""

from __future__ import annotations

from fastapi import Depends, HTTPException, Request, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.config import get_settings
from app.database import get_db
from app.models import User, UserPreference
from app.security.auth_security import AuthSecurityError, decode_and_validate_access_token
from app.security.rate_limiter import (
    RateLimitBackendUnavailableError,
    RateLimitExceededError,
    get_trusted_client_ip,
    rate_limiter,
)
from app.services.ai_engine import GeminiAIEngine
from app.services.risk_engine import HybridRiskEngine

_bearer_scheme = HTTPBearer(auto_error=False)


def get_current_active_user(
    credentials: HTTPAuthorizationCredentials | None = Depends(_bearer_scheme),
    db: Session = Depends(get_db),
) -> User:
    """Authenticate request via verified JWT Bearer access token and load active user."""
    if credentials is None or credentials.scheme.lower() != "bearer" or not credentials.credentials:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail={"code": "UNAUTHORIZED", "message": "Authentication required."},
            headers={"WWW-Authenticate": "Bearer"},
        )

    settings = get_settings()
    try:
        payload = decode_and_validate_access_token(credentials.credentials, settings)
    except AuthSecurityError as exc:
        raise HTTPException(
            status_code=exc.status_code,
            detail={"code": exc.code, "message": exc.message},
            headers={"WWW-Authenticate": "Bearer"},
        ) from exc

    user_id = str(payload["sub"])
    token_version = int(payload.get("tv", -1))
    claim_is_demo = bool(payload.get("is_demo", False))

    user = db.execute(select(User).where(User.id == user_id)).scalar_one_or_none()
    if user is None or not user.is_active:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail={"code": "ACCOUNT_INACTIVE", "message": "Authentication failed."},
            headers={"WWW-Authenticate": "Bearer"},
        )

    if int(user.token_version) != token_version:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail={"code": "TOKEN_REVOKED", "message": "Session has been revoked. Please sign in again."},
            headers={"WWW-Authenticate": "Bearer"},
        )

    # Prevent real user token / demo claim confusion
    if bool(user.is_demo) != claim_is_demo:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail={"code": "INVALID_TOKEN", "message": "Invalid session claim."},
            headers={"WWW-Authenticate": "Bearer"},
        )

    if user.is_demo and not settings.demo_mode_enabled:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail={"code": "DEMO_DISABLED", "message": "Demo mode is disabled."},
        )

    if user.preferences is None:
        pref = UserPreference(
            user_id=user.id,
            save_scan_history=True,
            store_redacted_only=True,
            real_time_alerts=True,
        )
        db.add(pref)
        db.commit()
        db.refresh(user)

    return user


# Backwards-compatible alias for dependency overrides in tests
get_active_user = get_current_active_user


def get_risk_engine() -> HybridRiskEngine:
    """Provide the hybrid 3-stage risk analysis orchestrator."""
    settings = get_settings()
    return HybridRiskEngine(ai_engine=GeminiAIEngine(settings=settings))


def enforce_rate_limit(request: Request) -> None:
    """Apply sliding-window rate limiting to scan endpoints."""
    settings = get_settings()
    client_host = get_trusted_client_ip(request, settings.trusted_proxy_list)
    try:
        rate_limiter.check(f"scan:{client_host}")
    except RateLimitExceededError as exc:
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail={
                "code": "RATE_LIMITED",
                "message": "Too many scan requests. Please wait a moment and try again.",
                "details": {"retryAfterSeconds": exc.retry_after_seconds},
            },
            headers={"Retry-After": str(exc.retry_after_seconds)},
        ) from exc
    except RateLimitBackendUnavailableError as exc:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail={
                "code": "RATE_LIMIT_UNAVAILABLE",
                "message": "Security rate-limiting service is temporarily unavailable.",
            },
            headers={"Retry-After": "5"},
        ) from exc


def enforce_auth_rate_limit(request: Request, action: str = "auth") -> None:
    """Apply stricter rate limiting to authentication endpoints."""
    settings = get_settings()
    client_host = get_trusted_client_ip(request, settings.trusted_proxy_list)
    try:
        rate_limiter.check_with_limit(f"auth:{action}:{client_host}", settings.auth_rate_limit_per_min)
    except RateLimitExceededError as exc:
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail={
                "code": "RATE_LIMITED",
                "message": "Too many authentication attempts. Please wait a minute and try again.",
                "details": {"retryAfterSeconds": exc.retry_after_seconds},
            },
            headers={"Retry-After": str(exc.retry_after_seconds)},
        ) from exc
    except RateLimitBackendUnavailableError as exc:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail={
                "code": "RATE_LIMIT_UNAVAILABLE",
                "message": "Authentication protection service is temporarily unavailable.",
            },
            headers={"Retry-After": "5"},
        ) from exc
