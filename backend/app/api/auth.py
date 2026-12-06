"""Authentication endpoints: register, login, isolated demo session, refresh rotation, logout, me, and deletion."""

from __future__ import annotations

import secrets
import time
import uuid
from datetime import datetime, timedelta, timezone

from fastapi import APIRouter, BackgroundTasks, Body, Depends, HTTPException, Request, Response, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from sqlalchemy import select, update
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

import app.database as db_module
from app.api.deps import enforce_auth_rate_limit, get_current_active_user
from app.config import Settings, get_settings
from app.database import (
    DEMO_USER_EMAIL,
    create_isolated_demo_session_user,
    ensure_utc,
    get_db,
)
from app.models import Notification, RefreshToken, User, UserPreference
from app.schemas import (
    AuthTokenResponse,
    AuthUserResponse,
    DeleteAccountRequest,
    DeleteAccountResponse,
    LoginRequest,
    LogoutResponse,
    RegisterRequest,
)
from app.security.auth_security import (
    AuthSecurityError,
    cleanup_expired_auth_records,
    compute_initials,
    create_access_token,
    decode_and_validate_access_token,
    hash_password,
    issue_refresh_session,
    normalize_email,
    revoke_refresh_family,
    rotate_refresh_session,
    validate_password_strength,
    verify_csrf_for_cookie_request,
    verify_origin_if_present,
    verify_password,
)
from app.security.rate_limiter import (
    RateLimitBackendUnavailableError,
    RateLimitExceededError,
    get_trusted_client_ip,
    rate_limiter,
)

router = APIRouter(prefix="/auth", tags=["Authentication"])
_optional_bearer = HTTPBearer(auto_error=False)
_LAST_CLEANUP_AT = 0.0
_CLEANUP_INTERVAL_SECONDS = 300.0


def _run_background_auth_cleanup() -> None:
    """Non-blocking retention cleanup task executed after response completion."""
    settings = get_settings()
    try:
        with db_module.SessionLocal() as session:
            cleanup_expired_auth_records(session, settings)
    except Exception:
        pass


def _maybe_schedule_cleanup(background_tasks: BackgroundTasks) -> None:
    global _LAST_CLEANUP_AT
    now = time.monotonic()
    if now - _LAST_CLEANUP_AT >= _CLEANUP_INTERVAL_SECONDS:
        _LAST_CLEANUP_AT = now
        background_tasks.add_task(_run_background_auth_cleanup)


def _user_to_auth_response(user: User) -> AuthUserResponse:
    return AuthUserResponse(
        id=user.id,
        fullName=user.full_name,
        email=user.email,
        initials=user.initials,
        planTier=user.plan_tier,
        isDemo=user.is_demo,
        isActive=user.is_active,
        createdAt=ensure_utc(user.created_at).isoformat().replace("+00:00", "Z"),
    )


def _set_auth_cookies(
    response: Response,
    *,
    raw_refresh_token: str,
    csrf_token: str,
    is_demo: bool,
    settings: Settings,
) -> None:
    max_age = (1 if is_demo else settings.refresh_token_expire_days) * 86400
    response.set_cookie(
        key=settings.refresh_cookie_name,
        value=raw_refresh_token,
        httponly=True,
        secure=settings.cookie_secure,
        samesite=settings.cookie_samesite,
        path="/api",
        max_age=max_age,
    )
    response.set_cookie(
        key=settings.csrf_cookie_name,
        value=csrf_token,
        httponly=False,
        secure=settings.cookie_secure,
        samesite=settings.cookie_samesite,
        path="/",
        max_age=max_age,
    )


def _clear_auth_cookies(response: Response, settings: Settings) -> None:
    response.delete_cookie(
        key=settings.refresh_cookie_name,
        path="/api",
        httponly=True,
        secure=settings.cookie_secure,
        samesite=settings.cookie_samesite,
    )
    response.delete_cookie(
        key=settings.csrf_cookie_name,
        path="/",
        httponly=False,
        secure=settings.cookie_secure,
        samesite=settings.cookie_samesite,
    )


def _build_session_response(
    user: User,
    response: Response,
    settings: Settings,
    *,
    raw_refresh: str,
) -> AuthTokenResponse:
    access_token, expires_in = create_access_token(user, settings)
    csrf_token = secrets.token_urlsafe(32)
    _set_auth_cookies(
        response,
        raw_refresh_token=raw_refresh,
        csrf_token=csrf_token,
        is_demo=user.is_demo,
        settings=settings,
    )
    return AuthTokenResponse(
        accessToken=access_token,
        tokenType="bearer",
        expiresIn=expires_in,
        csrfToken=csrf_token,
        user=_user_to_auth_response(user),
    )


@router.post(
    "/register",
    response_model=AuthTokenResponse,
    status_code=status.HTTP_201_CREATED,
    summary="Register a new user account",
)
def register(
    payload: RegisterRequest,
    request: Request,
    response: Response,
    db: Session = Depends(get_db),
) -> AuthTokenResponse:
    settings = get_settings()
    try:
        verify_origin_if_present(request, settings, reject_cross_site_fetch=True)
    except AuthSecurityError as exc:
        raise HTTPException(status_code=exc.status_code, detail={"code": exc.code, "message": exc.message}) from exc
    enforce_auth_rate_limit(request, "register")

    full_name = payload.fullName.strip()
    if len(full_name) < 2:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail={
                "code": "VALIDATION_ERROR",
                "message": "Full name must be at least 2 characters.",
                "details": {"field": "fullName"},
            },
        )

    normalized_email = normalize_email(str(payload.email))
    if normalized_email == DEMO_USER_EMAIL or normalized_email.endswith("@demo.ai-scam-shield.local"):
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail={
                "code": "EMAIL_EXISTS",
                "message": "An account with this email cannot be registered.",
                "details": {"field": "email"},
            },
        )

    pw_error = validate_password_strength(payload.password)
    if pw_error:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail={
                "code": "WEAK_PASSWORD",
                "message": pw_error,
                "details": {"field": "password"},
            },
        )

    existing = db.execute(select(User.id).where(User.email == normalized_email)).first()
    if existing is not None:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail={
                "code": "EMAIL_EXISTS",
                "message": "An account with this email already exists.",
                "details": {"field": "email"},
            },
        )

    user = User(
        id=str(uuid.uuid4()),
        email=normalized_email,
        password_hash=hash_password(payload.password),
        full_name=full_name,
        initials=compute_initials(full_name),
        plan_tier="free",
        role="user",
        is_active=True,
        is_demo=False,
        token_version=0,
        failed_login_attempts=0,
        last_login_at=datetime.now(timezone.utc),
    )
    db.add(user)
    db.flush()

    db.add(
        UserPreference(
            user_id=user.id,
            save_scan_history=True,
            store_redacted_only=True,
            real_time_alerts=True,
        )
    )
    db.add(
        Notification(
            id=f"ntf_{uuid.uuid4().hex[:12]}",
            user_id=user.id,
            title="Welcome to AI Scam Shield",
            body="Your private workspace is active. Only redacted scan previews and hashes are saved by default.",
            severity="info",
            is_read=False,
            is_demo=False,
        )
    )

    raw_refresh, _ = issue_refresh_session(db, user, settings)
    try:
        db.commit()
    except IntegrityError as exc:
        db.rollback()
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail={"code": "EMAIL_EXISTS", "message": "An account with this email already exists."},
        ) from exc

    db.refresh(user)
    return _build_session_response(user, response, settings, raw_refresh=raw_refresh)


@router.post("/login", response_model=AuthTokenResponse, summary="Authenticate with email and password")
def login(
    payload: LoginRequest,
    request: Request,
    response: Response,
    background_tasks: BackgroundTasks,
    db: Session = Depends(get_db),
) -> AuthTokenResponse:
    settings = get_settings()
    try:
        verify_origin_if_present(request, settings, reject_cross_site_fetch=True)
    except AuthSecurityError as exc:
        raise HTTPException(status_code=exc.status_code, detail={"code": exc.code, "message": exc.message}) from exc

    normalized_email = normalize_email(str(payload.email))
    client_host = get_trusted_client_ip(request, settings.trusted_proxy_list)

    try:
        # Global per-IP throttle stops password spraying across distinct accounts
        rate_limiter.check_with_limit(
            f"auth:login-ip:{client_host}",
            max(settings.auth_rate_limit_per_min * 3, 24),
        )
        # Per-account throttle stops targeted brute-force against a single email
        rate_limiter.check_with_limit(
            f"auth:login:{client_host}:{normalized_email}",
            settings.auth_rate_limit_per_min,
        )
    except RateLimitExceededError as exc:
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail={
                "code": "RATE_LIMITED",
                "message": "Too many failed login attempts. Please wait before trying again.",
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

    user = db.execute(select(User).where(User.email == normalized_email)).scalar_one_or_none()
    now = datetime.now(timezone.utc)

    # Disallow normal password login on demo/inactive accounts with timing equalization
    if user is None or user.is_demo or not user.is_active:
        verify_password(payload.password, None)
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail={"code": "INVALID_CREDENTIALS", "message": "Invalid email or password."},
        )

    # Active lockout blocks authentication EVEN with a valid password while returning generic 401
    # (prevents distinguishable account-existence disclosure on locked emails).
    if user.locked_until is not None and ensure_utc(user.locked_until) > now:
        verify_password(payload.password, None)
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail={"code": "INVALID_CREDENTIALS", "message": "Invalid email or password."},
        )

    if not verify_password(payload.password, user.password_hash):
        user.failed_login_attempts = int(user.failed_login_attempts) + 1
        if user.failed_login_attempts >= 5:
            user.locked_until = now + timedelta(minutes=5)
        db.commit()
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail={"code": "INVALID_CREDENTIALS", "message": "Invalid email or password."},
        )

    user.failed_login_attempts = 0
    user.locked_until = None
    user.last_login_at = now
    raw_refresh, _ = issue_refresh_session(db, user, settings)
    db.commit()
    db.refresh(user)
    _maybe_schedule_cleanup(background_tasks)
    return _build_session_response(user, response, settings, raw_refresh=raw_refresh)


@router.post("/demo", response_model=AuthTokenResponse, summary="Start an isolated ephemeral Demo Mode session (Alex Morgan)")
def start_demo_session(
    request: Request,
    response: Response,
    background_tasks: BackgroundTasks,
    db: Session = Depends(get_db),
) -> AuthTokenResponse:
    settings = get_settings()
    try:
        verify_origin_if_present(request, settings, reject_cross_site_fetch=True)
    except AuthSecurityError as exc:
        raise HTTPException(status_code=exc.status_code, detail={"code": exc.code, "message": exc.message}) from exc
    if not settings.demo_mode_enabled:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail={"code": "DEMO_DISABLED", "message": "Demo mode is disabled."},
        )
    enforce_auth_rate_limit(request, "demo")
    demo_user = create_isolated_demo_session_user(db, seed_samples=settings.auto_seed_demo_data)
    raw_refresh, _ = issue_refresh_session(db, demo_user, settings)
    db.commit()
    db.refresh(demo_user)
    _maybe_schedule_cleanup(background_tasks)
    return _build_session_response(demo_user, response, settings, raw_refresh=raw_refresh)


@router.post("/refresh", response_model=AuthTokenResponse, summary="Rotate refresh cookie and issue a new access token")
def refresh_session(
    request: Request,
    response: Response,
    db: Session = Depends(get_db),
) -> AuthTokenResponse:
    enforce_auth_rate_limit(request, "refresh")
    settings = get_settings()

    try:
        verify_csrf_for_cookie_request(request, settings)
    except AuthSecurityError as exc:
        raise HTTPException(
            status_code=exc.status_code,
            detail={"code": exc.code, "message": exc.message},
        ) from exc

    raw_refresh = request.cookies.get(settings.refresh_cookie_name)
    if not raw_refresh:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail={"code": "MISSING_REFRESH", "message": "Refresh session cookie is missing."},
        )

    try:
        user, new_raw, _ = rotate_refresh_session(db, raw_refresh, settings)
    except AuthSecurityError as exc:
        _clear_auth_cookies(response, settings)
        raise HTTPException(
            status_code=exc.status_code,
            detail={"code": exc.code, "message": exc.message},
        ) from exc

    return _build_session_response(user, response, settings, raw_refresh=new_raw)


@router.post("/logout", response_model=LogoutResponse, summary="Revoke refresh family, invalidate active session, and clear cookies")
def logout(
    request: Request,
    response: Response,
    credentials: HTTPAuthorizationCredentials | None = Depends(_optional_bearer),
    db: Session = Depends(get_db),
) -> LogoutResponse:
    settings = get_settings()
    try:
        verify_origin_if_present(request, settings, reject_cross_site_fetch=True)
    except AuthSecurityError as exc:
        raise HTTPException(status_code=exc.status_code, detail={"code": exc.code, "message": exc.message}) from exc
    raw_refresh = request.cookies.get(settings.refresh_cookie_name)

    if raw_refresh:
        try:
            verify_csrf_for_cookie_request(request, settings)
        except AuthSecurityError as exc:
            raise HTTPException(
                status_code=exc.status_code,
                detail={"code": exc.code, "message": exc.message},
            ) from exc
        user_id = revoke_refresh_family(db, raw_refresh)
        if user_id:
            target_user = db.execute(select(User).where(User.id == user_id)).scalar_one_or_none()
            if target_user is not None:
                target_user.token_version = int(target_user.token_version) + 1

    # Also revoke current access token if Bearer header was supplied
    if credentials and credentials.scheme.lower() == "bearer" and credentials.credentials:
        try:
            payload = decode_and_validate_access_token(credentials.credentials, settings)
            bearer_uid = str(payload.get("sub") or "")
            if bearer_uid:
                target_user = db.execute(select(User).where(User.id == bearer_uid)).scalar_one_or_none()
                if target_user is not None:
                    target_user.token_version = int(target_user.token_version) + 1
        except AuthSecurityError:
            pass

    db.commit()
    _clear_auth_cookies(response, settings)
    return LogoutResponse(loggedOut=True)


@router.get("/me", response_model=AuthUserResponse, summary="Get the currently authenticated user profile")
def get_me(user: User = Depends(get_current_active_user)) -> AuthUserResponse:
    return _user_to_auth_response(user)


@router.delete(
    "/me",
    response_model=DeleteAccountResponse,
    summary="Permanently delete the authenticated registered account and all user data",
)
def delete_current_account(
    request: Request,
    response: Response,
    payload: DeleteAccountRequest = Body(...),
    user: User = Depends(get_current_active_user),
    db: Session = Depends(get_db),
) -> DeleteAccountResponse:
    settings = get_settings()
    try:
        verify_origin_if_present(request, settings, reject_cross_site_fetch=True)
    except AuthSecurityError as exc:
        raise HTTPException(status_code=exc.status_code, detail={"code": exc.code, "message": exc.message}) from exc

    if user.is_demo:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail={
                "code": "DEMO_ACCOUNT_PROTECTED",
                "message": "Demo workspace accounts cannot be permanently deleted.",
            },
        )

    if not verify_password(payload.password, user.password_hash):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail={
                "code": "INVALID_CREDENTIALS",
                "message": "Incorrect password. Account deletion cancelled.",
            },
        )

    now = datetime.now(timezone.utc)
    db.execute(
        update(RefreshToken)
        .where(RefreshToken.user_id == user.id, RefreshToken.revoked_at.is_(None))
        .values(revoked_at=now)
    )
    user.token_version = int(user.token_version) + 1
    db.flush()
    db.delete(user)
    db.commit()

    _clear_auth_cookies(response, settings)
    return DeleteAccountResponse(deleted=True)
