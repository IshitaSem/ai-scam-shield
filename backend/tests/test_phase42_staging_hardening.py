"""Phase 4.2 Staging Hardening, Redis Fail-Closed, Production Config & Live Multi-Worker OS Tests."""

from __future__ import annotations

import os
import socket
import subprocess
import sys
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import httpx
import pytest
from fastapi.testclient import TestClient

from app.config import Settings, get_settings
from app.security.rate_limiter import (
    RateLimitBackendUnavailableError,
    SlidingWindowRateLimiter,
    rate_limiter,
)


def _find_free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return int(s.getsockname()[1])


# ---------------------------------------------------------------------------
# Task 7: Strict Production Startup Configuration Validation
# ---------------------------------------------------------------------------


def test_production_config_enforces_https_redis_postgres_and_ssl():
    valid_secret = "p" * 48

    # Reject plaintext HTTP origins in production
    with pytest.raises(ValueError, match="HTTPS origins"):
        Settings(
            app_env="production",
            jwt_secret_key=valid_secret,
            cookie_secure=True,
            frontend_origin="http://staging.ai-scam-shield.local",
            cors_origins="http://staging.ai-scam-shield.local",
        )

    # Reject multi-worker production without Redis + PostgreSQL
    with pytest.raises(ValueError, match="RATE_LIMIT_BACKEND=redis"):
        Settings(
            app_env="production",
            jwt_secret_key=valid_secret,
            cookie_secure=True,
            frontend_origin="https://staging.ai-scam-shield.local",
            cors_origins="https://staging.ai-scam-shield.local",
            uvicorn_workers=2,
            rate_limit_backend="auto",
        )

    with pytest.raises(ValueError, match="PostgreSQL"):
        Settings(
            app_env="production",
            jwt_secret_key=valid_secret,
            cookie_secure=True,
            frontend_origin="https://staging.ai-scam-shield.local",
            cors_origins="https://staging.ai-scam-shield.local",
            uvicorn_workers=2,
            rate_limit_backend="redis",
            redis_url="rediss://:secret@redis.internal:6380/0",
            database_url="sqlite:///./scam_shield.db",
        )

    # Reject insecure PostgreSQL SSL mode in production
    with pytest.raises(ValueError, match="DATABASE_SSL_MODE"):
        Settings(
            app_env="production",
            jwt_secret_key=valid_secret,
            cookie_secure=True,
            frontend_origin="https://staging.ai-scam-shield.local",
            cors_origins="https://staging.ai-scam-shield.local",
            database_url="postgresql+psycopg://u:p@db.internal:5432/shield",
            database_ssl_mode="disable",
        )

    # Reject invalid Redis URI scheme
    with pytest.raises(ValueError, match="REDIS_URL"):
        Settings(
            jwt_secret_key=valid_secret,
            redis_url="http://not-redis:6379/0",
        )

    # Full valid production configuration succeeds cleanly
    prod_ok = Settings(
        app_env="production",
        jwt_secret_key=valid_secret,
        cookie_secure=True,
        frontend_origin="https://staging.ai-scam-shield.local",
        cors_origins="https://staging.ai-scam-shield.local",
        uvicorn_workers=4,
        rate_limit_backend="redis",
        redis_url="rediss://:pass@redis.internal:6380/0",
        database_url="postgresql+psycopg://app:pass@db.internal:5432/shield",
        database_ssl_mode="verify-full",
        trusted_proxy_cidrs="127.0.0.1/32",
    )
    assert prod_ok.uvicorn_workers == 4
    assert prod_ok.cookie_secure is True


# ---------------------------------------------------------------------------
# Task 3 Security: Mandatory Redis Fail-Safe & Invalid Response Handling
# ---------------------------------------------------------------------------


def test_mandatory_redis_fails_fast_at_startup_and_fails_closed_at_runtime(anon_client: TestClient):
    # 1. Startup must fail loudly when backend='redis' cannot connect
    strict_limiter = SlidingWindowRateLimiter(30)
    with pytest.raises(RateLimitBackendUnavailableError):
        strict_limiter.configure(30, backend="redis", redis_url="redis://127.0.0.1:1/0")

    # 2. Invalid/corrupted Redis evaluation response fails closed (HTTP 503) rather than disabling limits!
    class _BrokenRedis:
        def eval(self, *args, **kwargs):
            return "CORRUPT_RESPONSE"

    rate_limiter.configure(30, backend="redis", redis_client=_BrokenRedis())
    try:
        login_res = anon_client.post(
            "/api/auth/login",
            json={"email": "user@example.com", "password": "SomePassword#2026"},
        )
        assert login_res.status_code == 503
        assert login_res.json()["error"]["code"] == "RATE_LIMIT_UNAVAILABLE"
        assert login_res.headers.get("Retry-After") == "5"
    finally:
        rate_limiter.configure(1000, backend="memory")

    # 3. Runtime Redis connection failure on backend='redis' also fails closed with HTTP 503
    class _DisconnectedRedis:
        def eval(self, *args, **kwargs):
            raise ConnectionError("Redis connection dropped")

    rate_limiter.configure(30, backend="redis", redis_client=_DisconnectedRedis())
    try:
        demo_res = anon_client.post("/api/auth/demo")
        assert demo_res.status_code == 503
        assert demo_res.json()["error"]["code"] == "RATE_LIMIT_UNAVAILABLE"
    finally:
        rate_limiter.configure(1000, backend="memory")

    # 4. Safe dev 'auto' fallback still falls back cleanly to in-memory
    dev_limiter = SlidingWindowRateLimiter(5)
    dev_limiter.configure(5, backend="auto", redis_url="redis://127.0.0.1:1/0")
    assert dev_limiter.active_backend == "memory"
    dev_limiter.check_with_limit("dev:ip", 5)


# ---------------------------------------------------------------------------
# Task 4: Real Multi-Process OS Workers (2 Live Uvicorn Processes + Concurrent CAS Refresh)
# ---------------------------------------------------------------------------


def test_real_two_uvicorn_processes_share_db_and_enforce_atomic_refresh_rotation(tmp_path: Path):
    """Spawn 2 genuine OS backend processes against a shared temp DB (SQLite WAL)."""
    db_file = tmp_path / "multiworker_real.db"
    backend_dir = Path(__file__).resolve().parent.parent
    python_exe = sys.executable

    p1 = _find_free_port()
    p2 = _find_free_port()

    env = os.environ.copy()
    env["DATABASE_URL"] = f"sqlite:///{db_file.as_posix()}"
    env["APP_ENV"] = "development"
    env["JWT_SECRET_KEY"] = "multiworker-shared-secret-key-at-least-32-chars!"
    env["COOKIE_SECURE"] = "false"
    env["RATE_LIMIT_BACKEND"] = "memory"
    env["AI_API_KEY"] = ""
    env["CORS_ORIGINS"] = "http://localhost:8443,http://127.0.0.1:8443"

    proc1 = subprocess.Popen(
        [python_exe, "-m", "uvicorn", "app.main:app", "--host", "127.0.0.1", "--port", str(p1)],
        cwd=str(backend_dir),
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    proc2 = subprocess.Popen(
        [python_exe, "-m", "uvicorn", "app.main:app", "--host", "127.0.0.1", "--port", str(p2)],
        cwd=str(backend_dir),
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )

    try:
        # Wait until both workers finish lifespan startup & pass /api/health
        for idx, (port, proc) in enumerate(((p1, proc1), (p2, proc2)), start=1):
            deadline = time.monotonic() + 25.0
            ready = False
            while time.monotonic() < deadline:
                if proc.poll() is not None:
                    break
                try:
                    r = httpx.get(f"http://127.0.0.1:{port}/api/health", timeout=1.0)
                    if r.status_code == 200:
                        ready = True
                        break
                except httpx.HTTPError:
                    time.sleep(0.2)
            if not ready:
                err_out = proc.stderr.read().decode(errors="ignore") if proc.stderr else ""
                pytest.fail(f"Worker {idx} on port {port} failed to become ready (rc={proc.poll()}): {err_out}")

        # 1. Register on Worker 1, then authenticate & scan via Worker 2
        reg = httpx.post(
            f"http://127.0.0.1:{p1}/api/auth/register",
            json={"fullName": "Multi Worker", "email": "mw@example.com", "password": "MultiPass#2026"},
            timeout=5.0,
        )
        assert reg.status_code == 201
        reg_json = reg.json()
        access_tok = reg_json["accessToken"]
        csrf_tok = reg_json["csrfToken"]
        refresh_cookie = reg.cookies.get("scam_shield_refresh")
        assert refresh_cookie

        me_w2 = httpx.get(
            f"http://127.0.0.1:{p2}/api/auth/me",
            headers={"Authorization": f"Bearer {access_tok}"},
            timeout=5.0,
        )
        assert me_w2.status_code == 200
        assert me_w2.json()["email"] == "mw@example.com"

        scan_w1 = httpx.post(
            f"http://127.0.0.1:{p1}/api/scans/message",
            headers={"Authorization": f"Bearer {access_tok}"},
            json={"content": "URGENT bank alert OTP 112233 at http://phish-mw.top"},
            timeout=5.0,
        )
        assert scan_w1.status_code == 200
        scan_id = scan_w1.json()["id"]

        hist_w2 = httpx.get(
            f"http://127.0.0.1:{p2}/api/scans/{scan_id}",
            headers={"Authorization": f"Bearer {access_tok}"},
            timeout=5.0,
        )
        assert hist_w2.status_code == 200

        # Concurrent scan inserts across both OS workers (no DB locking or lost writes)
        def _concurrent_scan(idx: int) -> int:
            target_port = p1 if idx % 2 == 0 else p2
            res = httpx.post(
                f"http://127.0.0.1:{target_port}/api/scans/message",
                headers={"Authorization": f"Bearer {access_tok}"},
                json={"content": f"Multiworker concurrent scan check #{idx} confirms normal status."},
                timeout=5.0,
            )
            return res.status_code

        with ThreadPoolExecutor(max_workers=4) as scan_pool:
            scan_statuses = list(scan_pool.map(_concurrent_scan, range(4)))
        assert scan_statuses == [200, 200, 200, 200]
        assert httpx.get(
            f"http://127.0.0.1:{p2}/api/dashboard/summary",
            headers={"Authorization": f"Bearer {access_tok}"},
            timeout=5.0,
        ).json()["totalScans"] == 5

        # 2. Concurrent refresh race across Worker 1 and Worker 2 using the SAME single-use refresh cookie
        def _hit_refresh(port: int) -> httpx.Response:
            return httpx.post(
                f"http://127.0.0.1:{port}/api/auth/refresh",
                cookies={"scam_shield_refresh": refresh_cookie, "scam_shield_csrf": csrf_tok},
                headers={"X-CSRF-Token": csrf_tok},
                timeout=5.0,
            )

        with ThreadPoolExecutor(max_workers=2) as pool:
            f1 = pool.submit(_hit_refresh, p1)
            f2 = pool.submit(_hit_refresh, p2)
            res1 = f1.result()
            res2 = f2.result()

        statuses = sorted([res1.status_code, res2.status_code])
        # Atomic CAS guarantees NEVER two 200 responses from the same single-use refresh token!
        assert 200 in statuses
        assert statuses == [200, 401]
    finally:
        for proc in (proc1, proc2):
            if proc.poll() is None:
                proc.terminate()
                try:
                    proc.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    proc.kill()
