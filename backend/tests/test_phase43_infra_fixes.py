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


def test_cors_middleware_is_outermost_and_origin_parsing_normalizes_quotes_and_case():
    from app.main import create_app

    cfg = Settings(
        app_env="production",
        jwt_secret_key="prod-test-secret-key-at-least-32-chars-2026",
        cookie_secure=True,
        cookie_samesite="none",
        frontend_origin='"https://AiScamShield-Dun.vercel.app/"',
        cors_origins=' "https://aiscamshield-dun.vercel.app/" , https://secondary.example/ ',
    )
    assert cfg.allowed_origins == [
        "https://aiscamshield-dun.vercel.app",
        "https://secondary.example",
    ]

    prod_app = create_app(cfg)
    chain: list[str] = []
    cur = prod_app.build_middleware_stack()
    while cur is not None:
        chain.append(type(cur).__name__)
        cur = getattr(cur, "app", None)

    assert "CORSMiddleware" in chain
    assert "BaseHTTPMiddleware" in chain
    assert chain.index("CORSMiddleware") < chain.index("BaseHTTPMiddleware")


def test_production_cors_preflight_and_cross_site_auth_flows(isolated_db, monkeypatch: pytest.MonkeyPatch):
    import app.database as db_module
    from app.config import get_settings
    from app.main import app, create_app
    from fastapi.testclient import TestClient

    vercel_origin = "https://aiscamshield-dun.vercel.app"
    monkeypatch.setenv("APP_ENV", "production")
    monkeypatch.setenv("JWT_SECRET_KEY", "prod-test-secret-key-at-least-32-chars-2026")
    monkeypatch.setenv("COOKIE_SECURE", "true")
    monkeypatch.setenv("COOKIE_SAMESITE", "none")
    monkeypatch.setenv("FRONTEND_ORIGIN", vercel_origin)
    monkeypatch.setenv("CORS_ORIGINS", vercel_origin)
    monkeypatch.setenv("AI_API_KEY", "")
    get_settings.cache_clear()

    prod_app = create_app(get_settings())
    prod_app.dependency_overrides[db_module.get_db] = app.dependency_overrides[db_module.get_db]

    with TestClient(prod_app, base_url="https://testserver") as client:
        # 1. OPTIONS preflight succeeds (200) across all auth endpoints for allowlisted Vercel origin
        for path in ("/api/auth/login", "/api/auth/demo", "/api/auth/register", "/api/auth/refresh"):
            preflight = client.options(
                path,
                headers={
                    "Origin": vercel_origin,
                    "Referer": f"{vercel_origin}/",
                    "Access-Control-Request-Method": "POST",
                    "Access-Control-Request-Headers": "accept,content-type,x-csrf-token,authorization,x-request-id",
                    "Sec-Fetch-Site": "cross-site",
                    "Sec-Fetch-Mode": "cors",
                    "Sec-Fetch-Dest": "empty",
                },
            )
            assert preflight.status_code == 200, f"Preflight failed on {path}: {preflight.status_code} {preflight.text}"
            assert preflight.headers.get("access-control-allow-origin") == vercel_origin
            assert preflight.headers.get("access-control-allow-credentials") == "true"
            allow_methods = preflight.headers.get("access-control-allow-methods", "")
            for method in ("GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"):
                assert method in allow_methods
            allow_headers = preflight.headers.get("access-control-allow-headers", "").lower()
            for hdr in ("accept", "content-type", "authorization", "x-csrf-token", "x-request-id"):
                assert hdr in allow_headers

        # 2. Untrusted OPTIONS preflight origin fails without Access-Control-Allow-Origin
        untrusted_preflight = client.options(
            "/api/auth/login",
            headers={
                "Origin": "https://evil.attacker.com",
                "Access-Control-Request-Method": "POST",
                "Access-Control-Request-Headers": "content-type",
            },
        )
        assert untrusted_preflight.status_code == 400
        assert untrusted_preflight.headers.get("access-control-allow-origin") is None

        # 3. Valid cross-site POST register, login, demo, and CSRF-verified refresh succeed
        cross_headers = {
            "Origin": vercel_origin,
            "Referer": f"{vercel_origin}/",
            "Sec-Fetch-Site": "cross-site",
        }
        reg_res = client.post(
            "/api/auth/register",
            json={
                "fullName": "Cors Test User",
                "email": "cors-vercel@example.com",
                "password": "StrongCorsPass#2026",
            },
            headers=cross_headers,
        )
        assert reg_res.status_code == 201, reg_res.text
        assert reg_res.headers.get("access-control-allow-origin") == vercel_origin
        assert reg_res.headers.get("access-control-allow-credentials") == "true"

        login_res = client.post(
            "/api/auth/login",
            json={"email": "cors-vercel@example.com", "password": "StrongCorsPass#2026"},
            headers=cross_headers,
        )
        assert login_res.status_code == 200, login_res.text
        assert login_res.headers.get("access-control-allow-origin") == vercel_origin
        assert login_res.headers.get("access-control-allow-credentials") == "true"
        csrf_token = login_res.json()["csrfToken"]
        access_token = login_res.json()["accessToken"]
        set_cookies = login_res.headers.get_list("set-cookie")
        assert any("SameSite=none" in c and "Secure" in c for c in set_cookies)

        refresh_res = client.post(
            "/api/auth/refresh",
            headers={**cross_headers, "X-CSRF-Token": csrf_token},
        )
        assert refresh_res.status_code == 200, refresh_res.text
        assert refresh_res.headers.get("access-control-allow-origin") == vercel_origin
        assert refresh_res.headers.get("access-control-allow-credentials") == "true"
        new_csrf = refresh_res.json()["csrfToken"]

        demo_res = client.post("/api/auth/demo", headers=cross_headers)
        assert demo_res.status_code == 200, demo_res.text
        assert demo_res.headers.get("access-control-allow-origin") == vercel_origin

        # 4. Untrusted cross-origin POST and DELETE requests still fail with 403 CSRF_ERROR
        evil_post = client.post(
            "/api/auth/login",
            json={"email": "cors-vercel@example.com", "password": "StrongCorsPass#2026"},
            headers={"Origin": "https://evil.attacker.com", "Sec-Fetch-Site": "cross-site"},
        )
        assert evil_post.status_code == 403
        assert evil_post.json()["error"]["code"] == "CSRF_ERROR"

        evil_refresh_no_csrf = client.post("/api/auth/refresh", headers=cross_headers)
        assert evil_refresh_no_csrf.status_code == 403
        assert evil_refresh_no_csrf.json()["error"]["code"] == "CSRF_ERROR"

        evil_delete = client.request(
            "DELETE",
            "/api/auth/me",
            json={"password": "StrongCorsPass#2026"},
            headers={
                "Authorization": f"Bearer {access_token}",
                "Origin": "https://evil.attacker.com",
                "Sec-Fetch-Site": "cross-site",
                "X-CSRF-Token": new_csrf,
            },
        )
        assert evil_delete.status_code == 403
        assert evil_delete.json()["error"]["code"] == "CSRF_ERROR"
