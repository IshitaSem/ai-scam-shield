"""Application configuration loaded via Pydantic Settings."""

from __future__ import annotations

import ipaddress
import secrets
from functools import lru_cache
from typing import List, Literal, Optional
from urllib.parse import urlparse

from pydantic import Field, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict


# Ephemeral random signing fallback generated per-process for local dev/test ONLY if JWT_SECRET_KEY is unset.
_DEV_EPHEMERAL_SECRET = secrets.token_urlsafe(48)


def _normalize_origin(raw: str) -> str:
    """Normalize a configured origin by trimming whitespace, accidental quotes, trailing slashes, and host case."""
    cleaned = raw.strip().strip('"').strip("'").strip().rstrip("/")
    if not cleaned:
        return ""
    parsed = urlparse(cleaned)
    if parsed.scheme and parsed.netloc:
        path = parsed.path.rstrip("/")
        return f"{parsed.scheme.lower()}://{parsed.netloc.lower()}{path}"
    return cleaned


class Settings(BaseSettings):
    """Runtime settings for AI Scam Shield backend."""

    model_config = SettingsConfigDict(
        env_file=".env",
        env_file_encoding="utf-8",
        case_sensitive=False,
        extra="ignore",
    )

    app_name: str = "AI Scam Shield API"
    app_version: str = "1.1.0"
    app_env: str = "development"
    host: str = "127.0.0.1"
    port: int = 8000
    uvicorn_workers: int = Field(default=1, ge=1, le=64)
    log_level: str = "INFO"

    # CORS (Strict allowlist; wildcard '*' rejected when credentials enabled)
    frontend_origin: str = "http://localhost:8443"
    cors_origins: str = "http://localhost:8443,http://127.0.0.1:8443,http://localhost:5173"

    # Database (SQLite local default; PostgreSQL compatible via DATABASE_URL)
    database_url: str = "sqlite:///./scam_shield.db"
    database_ssl_mode: Optional[str] = None
    database_ssl_root_cert: str = ""

    # Authentication & Session Security
    jwt_secret_key: str = ""
    jwt_algorithm: str = "HS256"
    jwt_issuer: str = "ai-scam-shield"
    jwt_audience: str = "ai-scam-shield-web"
    access_token_expire_minutes: int = Field(default=15, ge=1, le=60)
    refresh_token_expire_days: int = Field(default=7, ge=1, le=30)
    refresh_token_retention_days: int = Field(default=30, ge=1, le=365)
    demo_session_retention_hours: int = Field(default=24, ge=1, le=168)

    cookie_secure: bool = False
    cookie_samesite: Literal["lax", "strict", "none"] = "lax"
    refresh_cookie_name: str = "scam_shield_refresh"
    csrf_cookie_name: str = "scam_shield_csrf"

    # AI Provider Configuration
    ai_provider: str = "gemini"
    ai_api_key: str = ""
    ai_model: str = "gemini-2.5-flash"
    ai_timeout_ms: int = Field(default=12000, ge=1000, le=60000)

    # Input & Inspection Limits
    max_message_length: int = Field(default=5000, ge=100, le=20000)
    max_url_length: int = Field(default=2048, ge=64, le=8192)
    max_email_length: int = Field(default=10000, ge=200, le=50000)
    url_fetch_timeout_ms: int = Field(default=4000, ge=500, le=15000)
    url_max_redirects: int = Field(default=4, ge=0, le=10)
    url_max_body_bytes: int = Field(default=65536, ge=4096, le=524288)

    # Rate Limiting & Trusted Reverse Proxies
    rate_limit_per_min: int = Field(default=30, ge=1, le=1000)
    auth_rate_limit_per_min: int = Field(default=12, ge=1, le=200)
    rate_limit_backend: Literal["auto", "memory", "redis"] = "auto"
    redis_url: str = ""
    redis_ssl_root_cert: str = ""
    trusted_proxy_cidrs: str = ""

    # Demo Mode
    demo_mode_enabled: bool = True
    auto_seed_demo_data: bool = True

    @model_validator(mode="after")
    def validate_security_posture(self) -> "Settings":
        origins = self.allowed_origins
        if "*" in origins:
            raise ValueError("Wildcard '*' CORS origin is forbidden when credentialed cookies are enabled.")

        is_prod = self.app_env.strip().lower() == "production"
        secret = self.jwt_secret_key.strip()
        if is_prod:
            if len(secret) < 32 or "replace-with" in secret.lower():
                raise ValueError("Production requires JWT_SECRET_KEY of at least 32 random characters.")
            if not self.cookie_secure:
                raise ValueError("Production requires COOKIE_SECURE=true.")
            for origin in origins:
                if not origin.lower().startswith("https://"):
                    raise ValueError("Production requires explicit HTTPS origins in FRONTEND_ORIGIN and CORS_ORIGINS.")
            if self.uvicorn_workers > 1:
                if self.rate_limit_backend != "redis" or not self.redis_url.strip():
                    raise ValueError("Multi-worker production (UVICORN_WORKERS > 1) requires RATE_LIMIT_BACKEND=redis and REDIS_URL.")
                if self.database_url.strip().lower().startswith("sqlite"):
                    raise ValueError("Multi-worker production (UVICORN_WORKERS > 1) requires PostgreSQL instead of SQLite.")
            if self.database_url.strip().lower().startswith(("postgres://", "postgresql")):
                ssl_val = (self.database_ssl_mode or "").strip().lower()
                if ssl_val in ("disable", "allow"):
                    raise ValueError("Production PostgreSQL connections cannot use DATABASE_SSL_MODE=disable or allow.")
        if self.jwt_algorithm.upper() != "HS256":
            raise ValueError("JWT_ALGORITHM must be HS256 to prevent algorithm substitution.")
        for cidr in self.trusted_proxy_list:
            ipaddress.ip_network(cidr, strict=False)
        if self.database_ssl_mode:
            allowed_ssl = {"disable", "allow", "prefer", "require", "verify-ca", "verify-full"}
            if self.database_ssl_mode.strip().lower() not in allowed_ssl:
                raise ValueError(f"Unsupported DATABASE_SSL_MODE '{self.database_ssl_mode}'.")
        if self.redis_url.strip() and not self.redis_url.strip().lower().startswith(("redis://", "rediss://")):
            raise ValueError("REDIS_URL must use redis:// or rediss:// scheme.")
        if self.rate_limit_backend == "redis" and not self.redis_url.strip():
            raise ValueError("RATE_LIMIT_BACKEND=redis requires a non-empty REDIS_URL.")
        return self

    @property
    def trusted_proxy_list(self) -> List[str]:
        return [item.strip() for item in self.trusted_proxy_cidrs.split(",") if item.strip()]

    @property
    def effective_jwt_secret(self) -> str:
        secret = self.jwt_secret_key.strip()
        if secret and "replace-with" not in secret.lower():
            return secret
        return _DEV_EPHEMERAL_SECRET

    @property
    def allowed_origins(self) -> List[str]:
        origins: List[str] = []
        seen: set[str] = set()

        def _append_unique(value: str, *, prepend: bool = False) -> None:
            norm = _normalize_origin(value)
            if not norm:
                return
            key = norm.lower()
            if key in seen:
                return
            seen.add(key)
            if prepend:
                origins.insert(0, norm)
            else:
                origins.append(norm)

        for item in self.cors_origins.split(","):
            _append_unique(item)
        if self.frontend_origin:
            _append_unique(self.frontend_origin, prepend=True)
        return origins

    @property
    def ai_configured(self) -> bool:
        return bool(self.ai_api_key and self.ai_api_key.strip())


@lru_cache
def get_settings() -> Settings:
    """Cached settings singleton."""
    return Settings()
