"""FastAPI application entrypoint for AI Scam Shield Backend."""

from __future__ import annotations

import uuid
from contextlib import asynccontextmanager

from fastapi import APIRouter, FastAPI, HTTPException, Request, status
from fastapi.exceptions import RequestValidationError
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from sqlalchemy.exc import SQLAlchemyError

import app.database as db_module
from app.api import auth, dashboard, health, notifications, safety, scans, settings as settings_api
from app.config import Settings, get_settings
from app.security.auth_security import cleanup_expired_auth_records
from app.security.rate_limiter import rate_limiter
from app.utils.logger import configure_logging, get_logger

settings = get_settings()
configure_logging(settings.log_level)
logger = get_logger("main")


def create_app(custom_settings: Settings | None = None) -> FastAPI:
    """Build and configure the FastAPI application with outermost CORS middleware."""
    active_settings = custom_settings or settings

    @asynccontextmanager
    async def lifespan(_app: FastAPI):
        """Initialize rate limits, database schema, demo seed, and retention cleanup on startup."""
        runtime_settings = get_settings() if custom_settings is None else active_settings
        rate_limiter.configure(
            runtime_settings.rate_limit_per_min,
            backend=runtime_settings.rate_limit_backend,
            redis_url=runtime_settings.redis_url,
            redis_ssl_root_cert=runtime_settings.redis_ssl_root_cert,
        )
        db_module.init_db(seed_demo=runtime_settings.demo_mode_enabled)
        try:
            with db_module.SessionLocal() as session:
                cleanup_expired_auth_records(session, runtime_settings)
        except Exception as exc:
            logger.warning("Startup auth retention cleanup skipped (%s)", exc.__class__.__name__)
        if runtime_settings.app_env.lower() != "production" and not runtime_settings.jwt_secret_key.strip():
            logger.warning("JWT_SECRET_KEY is not set; using ephemeral development signing key.")
        logger.info(
            "AI Scam Shield backend initialized (AI provider=%s, model=%s, rate_limit_backend=%s, cors_origins=%s)",
            runtime_settings.ai_provider,
            runtime_settings.ai_model,
            rate_limiter.active_backend,
            runtime_settings.allowed_origins,
        )
        yield

    application = FastAPI(
        title=active_settings.app_name,
        version=active_settings.app_version,
        description=(
            "AI Scam Shield backend providing hybrid rule-based + Google Gemini scam detection, "
            "SSRF-hardened website inspection, email phishing analysis, scan history, and safety resources."
        ),
        lifespan=lifespan,
    )

    # Register HTTP security-header middleware BEFORE CORSMiddleware: Starlette wraps
    # middleware in reverse registration order (LIFO), so CORSMiddleware must be added last
    # to remain outermost and handle OPTIONS preflight + error headers cleanly.
    @application.middleware("http")
    async def security_and_request_id_middleware(request: Request, call_next):
        request_id = request.headers.get("X-Request-ID") or f"req_{uuid.uuid4().hex[:12]}"
        request.state.request_id = request_id
        response = await call_next(request)
        response.headers["X-Request-ID"] = request_id
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "no-referrer"
        response.headers["Permissions-Policy"] = "camera=(), microphone=(), geolocation=()"
        if request.url.path.startswith("/api/auth") or request.url.path.startswith("/api/v1/auth"):
            response.headers["Cache-Control"] = "no-store"
            response.headers["Pragma"] = "no-cache"
        return response

    application.add_middleware(
        CORSMiddleware,
        allow_origins=active_settings.allowed_origins,
        allow_credentials=True,
        allow_methods=["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"],
        allow_headers=["Accept", "Content-Type", "Authorization", "X-Request-ID", "X-CSRF-Token"],
        expose_headers=["Content-Disposition", "Retry-After", "X-Request-ID"],
    )

    def _get_request_id(request: Request) -> str:
        return getattr(request.state, "request_id", f"req_{uuid.uuid4().hex[:12]}")

    @application.exception_handler(HTTPException)
    async def http_exception_handler(request: Request, exc: HTTPException) -> JSONResponse:
        req_id = _get_request_id(request)
        if isinstance(exc.detail, dict):
            code = str(exc.detail.get("code") or "HTTP_ERROR")
            message = str(exc.detail.get("message") or "Request failed.")
            details = exc.detail.get("details")
        else:
            code = "HTTP_ERROR"
            message = str(exc.detail or "Request failed.")
            details = None
        return JSONResponse(
            status_code=exc.status_code,
            content={"error": {"code": code, "message": message, "details": details, "requestId": req_id}},
            headers=exc.headers,
        )

    @application.exception_handler(RequestValidationError)
    async def validation_exception_handler(request: Request, exc: RequestValidationError) -> JSONResponse:
        req_id = _get_request_id(request)
        first_err = exc.errors()[0] if exc.errors() else {}
        loc = ".".join(str(x) for x in first_err.get("loc", []) if x != "body")
        msg = first_err.get("msg", "Invalid request payload.")
        return JSONResponse(
            status_code=status.HTTP_400_BAD_REQUEST,
            content={
                "error": {
                    "code": "VALIDATION_ERROR",
                    "message": f"{loc}: {msg}" if loc else msg,
                    "details": {"field": loc or None},
                    "requestId": req_id,
                }
            },
        )

    @application.exception_handler(SQLAlchemyError)
    async def sqlalchemy_exception_handler(request: Request, exc: SQLAlchemyError) -> JSONResponse:
        req_id = _get_request_id(request)
        logger.error("Database error (%s) request_id=%s", exc.__class__.__name__, req_id)
        return JSONResponse(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            content={
                "error": {
                    "code": "DATABASE_ERROR",
                    "message": "A database error occurred while processing your request.",
                    "details": None,
                    "requestId": req_id,
                }
            },
        )

    @application.exception_handler(Exception)
    async def unhandled_exception_handler(request: Request, exc: Exception) -> JSONResponse:
        req_id = _get_request_id(request)
        logger.error("Unhandled exception (%s) request_id=%s", exc.__class__.__name__, req_id)
        return JSONResponse(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            content={
                "error": {
                    "code": "INTERNAL_ERROR",
                    "message": "An unexpected internal error occurred.",
                    "details": None,
                    "requestId": req_id,
                }
            },
        )

    # Primary API Router (/api/*)
    api_router = APIRouter()
    api_router.include_router(health.router)
    api_router.include_router(auth.router)
    api_router.include_router(dashboard.router)
    api_router.include_router(scans.router)
    api_router.include_router(safety.router)
    api_router.include_router(notifications.router)
    api_router.include_router(settings_api.router)

    application.include_router(api_router, prefix="/api")
    # Compatibility alias matching analysis-handoff/API_CONTRACTS.md (/api/v1/*)
    application.include_router(api_router, prefix="/api/v1", include_in_schema=False)

    @application.get("/", include_in_schema=False)
    def root():
        return {
            "service": active_settings.app_name,
            "version": active_settings.app_version,
            "docs": "/docs",
            "health": "/api/health",
        }

    return application


app = create_app(settings)
