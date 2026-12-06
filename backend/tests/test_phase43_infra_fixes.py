"""Phase 4.3 regression tests for PostgreSQL Alembic TLS, Redis TLS CA, and Nginx staging config."""

from __future__ import annotations

from pathlib import Path
from unittest.mock import MagicMock

import pytest

from app.config import Settings
from app.security.rate_limiter import SlidingWindowRateLimiter


def test_rate_limiter_passes_custom_ca_for_rediss_and_resp2_protocol(monkeypatch: pytest.MonkeyPatch):
    captured_calls: list[dict] = []

    class _DummyRedis:
        def ping(self) -> bool:
            return True

        def register_script(self, _src: str):
            return lambda **_kw: [1, 0]

    def _fake_from_url(url: str, **kwargs):
        captured_calls.append({"url": url, "kwargs": kwargs})
        return _DummyRedis()

    import redis as redis_lib

    monkeypatch.setattr(redis_lib.Redis, "from_url", staticmethod(_fake_from_url))

    limiter = SlidingWindowRateLimiter(30)
    limiter.configure(
        30,
        backend="redis",
        redis_url="rediss://:secret@redis.internal:6380/0",
        redis_ssl_root_cert="/etc/ssl/certs/redis-ca.crt",
    )
    assert len(captured_calls) == 1
    assert captured_calls[0]["kwargs"]["protocol"] == 2
    assert captured_calls[0]["kwargs"]["ssl_ca_certs"] == "/etc/ssl/certs/redis-ca.crt"
    assert captured_calls[0]["kwargs"]["ssl_cert_reqs"] == "required"

    # Plain redis:// must NOT pass ssl_ca_certs
    captured_calls.clear()
    limiter.configure(
        30,
        backend="redis",
        redis_url="redis://:secret@127.0.0.1:6379/0",
        redis_ssl_root_cert="/etc/ssl/certs/redis-ca.crt",
    )
    assert len(captured_calls) == 1
    assert captured_calls[0]["kwargs"]["protocol"] == 2
    assert "ssl_ca_certs" not in captured_calls[0]["kwargs"]

    cfg = Settings(
        jwt_secret_key="x" * 32,
        redis_url="rediss://:secret@redis.internal:6380/0",
        redis_ssl_root_cert="/etc/ssl/certs/redis-ca.crt",
    )
    assert cfg.redis_ssl_root_cert == "/etc/ssl/certs/redis-ca.crt"


def test_alembic_env_forwards_postgres_ssl_connect_args(monkeypatch: pytest.MonkeyPatch):
    env_path = Path(__file__).resolve().parent.parent / "alembic" / "env.py"
    source = env_path.read_text(encoding="utf-8")
    assert 'if sqlalchemy_url and not sqlalchemy_url.startswith("sqlite"):' in source
    assert 'connect_args["sslmode"] = settings.database_ssl_mode.strip().lower()' in source
    assert 'connect_args["sslrootcert"] = settings.database_ssl_root_cert.strip()' in source
    assert "connect_args=connect_args" in source


def test_nginx_security_template_uses_modern_http2_and_deduplicates_api_headers():
    nginx_conf = (
        Path(__file__).resolve().parent.parent.parent / "frontend" / "deploy" / "nginx.security.conf"
    )
    text = nginx_conf.read_text(encoding="utf-8")
    assert "listen 443 ssl http2;" not in text
    assert "listen 443 ssl;" in text
    assert "http2 on;" in text
    for hdr in (
        "X-Content-Type-Options",
        "X-Frame-Options",
        "Referrer-Policy",
        "Permissions-Policy",
    ):
        assert f"proxy_hide_header {hdr};" in text


def test_cross_origin_allowlisted_vercel_origin_with_sec_fetch_cross_site_allowed(anon_client, monkeypatch: pytest.MonkeyPatch):
    """Allowlisted CORS origins must pass login/demo even when browsers send Sec-Fetch-Site: cross-site."""
    monkeypatch.setenv("FRONTEND_ORIGIN", "https://aiscamshield-dun.vercel.app/")
    monkeypatch.setenv("CORS_ORIGINS", "https://aiscamshield-dun.vercel.app/")
    from app.config import get_settings

    get_settings.cache_clear()
    cfg = get_settings()
    assert cfg.allowed_origins == ["https://aiscamshield-dun.vercel.app"]

    # Trusted CORS Origin + Sec-Fetch-Site: cross-site is permitted
    ok_res = anon_client.post(
        "/api/auth/demo",
        headers={
            "Origin": "https://aiscamshield-dun.vercel.app",
            "Sec-Fetch-Site": "cross-site",
        },
    )
    assert ok_res.status_code == 200

    # Untrusted Origin + Sec-Fetch-Site: cross-site remains blocked (403 CSRF_ERROR)
    evil_res = anon_client.post(
        "/api/auth/demo",
        headers={
            "Origin": "https://evil.attacker.com",
            "Sec-Fetch-Site": "cross-site",
        },
    )
    assert evil_res.status_code == 403
    assert evil_res.json()["error"]["code"] == "CSRF_ERROR"

    # Missing Origin + Sec-Fetch-Site: cross-site remains blocked (403 CSRF_ERROR)
    no_origin_res = anon_client.post(
        "/api/auth/demo",
        headers={"Sec-Fetch-Site": "cross-site"},
    )
    assert no_origin_res.status_code == 403
    assert no_origin_res.json()["error"]["code"] == "CSRF_ERROR"


def test_cors_exposes_download_and_retry_headers():
    main_src = (Path(__file__).resolve().parent.parent / "app" / "main.py").read_text(encoding="utf-8")
    assert 'expose_headers=["Content-Disposition", "Retry-After", "X-Request-ID"]' in main_src
