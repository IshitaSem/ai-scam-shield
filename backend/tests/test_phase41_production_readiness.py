"""Phase 4.1 Production Readiness Remediation Tests (Tasks 1-7)."""

from __future__ import annotations

import io
from contextlib import redirect_stdout
from datetime import datetime, timedelta, timezone
from pathlib import Path
from types import SimpleNamespace

import pytest
from alembic import command
from alembic.config import Config as AlembicConfig
from fastapi.testclient import TestClient
from sqlalchemy import select

from app.config import Settings, get_settings
from app.database import DEMO_USER_ID, build_engine, normalize_database_url
from app.main import app
from app.models import Notification, RefreshToken, Scan, User, UserPreference
from app.security.auth_security import cleanup_expired_auth_records, issue_refresh_session
from app.security.rate_limiter import (
    RateLimitExceededError,
    SlidingWindowRateLimiter,
    get_trusted_client_ip,
    rate_limiter,
)


# ---------------------------------------------------------------------------
# Task 1: Isolated Ephemeral Demo Workspaces & Read-Only Seeded Samples
# ---------------------------------------------------------------------------


def test_two_simultaneous_demo_visitors_cannot_corrupt_shared_state(isolated_db, monkeypatch):
    monkeypatch.setenv("AI_API_KEY", "")
    get_settings.cache_clear()

    with TestClient(app) as demo1, TestClient(app) as demo2:
        d1 = demo1.post("/api/auth/demo")
        d2 = demo2.post("/api/auth/demo")
        assert d1.status_code == 200 and d2.status_code == 200
        d1_user = d1.json()["user"]
        d2_user = d2.json()["user"]
        assert d1_user["id"] != d2_user["id"]
        assert d1_user["isDemo"] is True and d2_user["isDemo"] is True

        demo1.headers["Authorization"] = f"Bearer {d1.json()['accessToken']}"
        demo2.headers["Authorization"] = f"Bearer {d2.json()['accessToken']}"

        # Both start with 5 seeded demo samples and 0 live scans
        h1 = demo1.get("/api/scans?include_demo=true").json()
        h2 = demo2.get("/api/scans?include_demo=true").json()
        assert h1["pagination"]["total"] == 5
        assert h2["pagination"]["total"] == 5

        # Demo visitor 1 CANNOT delete seeded example scans (403 DEMO_SAMPLE_READONLY)
        seeded_id = h1["items"][0]["id"]
        del_seeded = demo1.delete(f"/api/scans/{seeded_id}")
        assert del_seeded.status_code == 403
        assert del_seeded.json()["error"]["code"] == "DEMO_SAMPLE_READONLY"

        # Demo visitor 1 updates settings & runs a scan -> isolated strictly to demo1!
        p1 = demo1.patch("/api/settings", json={"fullName": "Tampered Demo", "saveScanHistory": True})
        assert p1.status_code == 200
        scan1 = demo1.post(
            "/api/scans/message",
            json={"content": "URGENT: Demo visitor 1 KYC scam alert OTP 998877 http://fake-bank.top"},
        )
        assert scan1.status_code == 200
        scan1_id = scan1.json()["id"]

        # Demo visitor 2 NEVER sees demo1's scan or preference changes, and canonical DB seed is untouched
        s2 = demo2.get("/api/settings").json()
        assert s2["user"]["fullName"] == "Alex Morgan"
        dash2 = demo2.get("/api/dashboard/summary").json()
        assert dash2["totalScans"] == 0
        assert demo2.get(f"/api/scans/{scan1_id}").status_code == 404
        assert demo2.get("/api/scans?include_demo=false").json()["items"] == []


# ---------------------------------------------------------------------------
# Task 2: Redis Multi-Worker Sync & Trusted Proxy IP Anti-Spoofing
# ---------------------------------------------------------------------------


class _InMemoryFakeRedis:
    """Thread-safe minimal sorted-set fake validating the Redis Lua sliding-window protocol."""

    def __init__(self) -> None:
        self.sets: dict[str, dict[str, float]] = {}

    def eval(self, _script: str, _numkeys: int, key: str, now_ms: int, window_ms: int, limit: int, member: str):
        cutoff = now_ms - window_ms
        bucket = self.sets.setdefault(key, {})
        for k in [m for m, score in bucket.items() if score <= cutoff]:
            del bucket[k]
        if len(bucket) >= limit:
            oldest_ts = min(bucket.values()) if bucket else now_ms
            retry_sec = max(1, int((window_ms - (now_ms - oldest_ts)) / 1000) + 1)
            return [0, retry_sec]
        bucket[member] = float(now_ms)
        return [1, 0]


def test_trusted_proxy_ip_extraction_prevents_xff_spoofing():
    # Direct untrusted client spoofing X-Forwarded-For -> header MUST be ignored!
    untrusted_req = SimpleNamespace(
        client=SimpleNamespace(host="203.0.113.55"),
        headers={"x-forwarded-for": "127.0.0.1, 8.8.8.8", "x-real-ip": "1.1.1.1"},
    )
    assert get_trusted_client_ip(untrusted_req, ["10.0.0.0/8"]) == "203.0.113.55"
    assert get_trusted_client_ip(untrusted_req, []) == "203.0.113.55"

    # Trusted proxy chain: attacker prepends fake IP, trusted LB appends true client & edge hop
    proxied_req = SimpleNamespace(
        client=SimpleNamespace(host="10.0.0.12"),
        headers={"x-forwarded-for": "9.9.9.9, 198.51.100.77, 10.0.0.5"},
    )
    assert get_trusted_client_ip(proxied_req, ["10.0.0.0/24"]) == "198.51.100.77"


def test_spoofed_xff_does_not_bypass_rate_limit_and_multiworker_redis_shares_state(
    anon_client: TestClient,
    monkeypatch,
):
    monkeypatch.setenv("AUTH_RATE_LIMIT_PER_MIN", "2")
    get_settings.cache_clear()
    rate_limiter.reset()

    # Different spoofed X-Forwarded-For headers from an untrusted peer share the same bucket!
    r1 = anon_client.post(
        "/api/auth/login",
        headers={"X-Forwarded-For": "198.51.100.1"},
        json={"email": "victim@example.com", "password": "BadPass#1"},
    )
    r2 = anon_client.post(
        "/api/auth/login",
        headers={"X-Forwarded-For": "198.51.100.2"},
        json={"email": "victim@example.com", "password": "BadPass#2"},
    )
    r3 = anon_client.post(
        "/api/auth/login",
        headers={"X-Forwarded-For": "198.51.100.3"},
        json={"email": "victim@example.com", "password": "BadPass#3"},
    )
    assert r1.status_code == 401 and r2.status_code == 401
    assert r3.status_code == 429

    # Multi-worker shared Redis state: worker_a + worker_b share limit=3 cleanly, distinct IPs stay isolated
    shared_redis = _InMemoryFakeRedis()
    worker_a = SlidingWindowRateLimiter(30)
    worker_b = SlidingWindowRateLimiter(30)
    worker_a.configure(30, backend="redis", redis_client=shared_redis)
    worker_b.configure(30, backend="redis", redis_client=shared_redis)

    worker_a.check_with_limit("scan:198.51.100.10", 3)
    worker_b.check_with_limit("scan:198.51.100.10", 3)
    worker_a.check_with_limit("scan:198.51.100.10", 3)
    with pytest.raises(RateLimitExceededError):
        worker_b.check_with_limit("scan:198.51.100.10", 3)

    # Different client IP remains unaffected
    worker_b.check_with_limit("scan:198.51.100.11", 3)

    # Stale in-memory bucket sweep prevents unbounded growth
    mem_lim = SlidingWindowRateLimiter(5)
    mem_lim.window_seconds = 0.01
    for i in range(2100):
        mem_lim._buckets[f"stale:{i}"].append(0.0)
    mem_lim.check_with_limit("fresh-key", 5)
    assert len(mem_lim._buckets) < 100


# ---------------------------------------------------------------------------
# Task 3: Permanent Account Deletion & Non-Blocking Refresh Token Cleanup
# ---------------------------------------------------------------------------


def test_account_deletion_cascade_auth_guards_and_token_cleanup(
    anon_client: TestClient,
    user_client_factory,
    isolated_db,
):
    client_a, user_a_data = user_client_factory(
        full_name="Delete Victim",
        email="delete.me@example.com",
        password="DeletePass#2026",
    )
    user_a_id = user_a_data["user"]["id"]
    access_a = user_a_data["accessToken"]
    csrf_a = user_a_data["csrfToken"]

    # Seed scan & high-risk notification for User A
    scan_res = client_a.post(
        "/api/scans/message",
        json={"content": "URGENT bank KYC update OTP 482910 at http://hdfc-verify.top"},
    )
    assert scan_res.status_code == 200

    # Anonymous rejected -> 401
    assert anon_client.request("DELETE", "/api/auth/me", json={"password": "DeletePass#2026"}).status_code == 401

    # Wrong password rejected -> 401 and account preserved
    wrong_pw = client_a.request("DELETE", "/api/auth/me", json={"password": "WrongPassword#1"})
    assert wrong_pw.status_code == 401
    assert client_a.get("/api/auth/me").status_code == 200

    # Cross-origin attempt rejected -> 403 CSRF_ERROR
    bad_origin = client_a.request(
        "DELETE",
        "/api/auth/me",
        headers={"Origin": "https://evil.example", "X-CSRF-Token": csrf_a},
        json={"password": "DeletePass#2026"},
    )
    assert bad_origin.status_code == 403

    # Demo user CANNOT delete Demo account -> 403
    demo_res = anon_client.post("/api/auth/demo")
    demo_tok = demo_res.json()["accessToken"]
    demo_del = anon_client.request(
        "DELETE",
        "/api/auth/me",
        headers={"Authorization": f"Bearer {demo_tok}"},
        json={"password": "anything"},
    )
    assert demo_del.status_code == 403
    assert demo_del.json()["error"]["code"] == "DEMO_ACCOUNT_PROTECTED"

    # Valid deletion succeeds, cascades all records, revokes JWT + refresh cookie, and blocks login
    deleted = client_a.request("DELETE", "/api/auth/me", json={"password": "DeletePass#2026"})
    assert deleted.status_code == 200
    assert deleted.json() == {"deleted": True}

    assert client_a.get("/api/auth/me", headers={"Authorization": f"Bearer {access_a}"}).status_code == 401
    assert client_a.post("/api/auth/refresh", headers={"X-CSRF-Token": csrf_a}).status_code in (401, 403)
    assert anon_client.post("/api/auth/login", json={"email": "delete.me@example.com", "password": "DeletePass#2026"}).status_code == 401

    with isolated_db() as session:
        assert session.execute(select(User).where(User.id == user_a_id)).scalar_one_or_none() is None
        assert session.execute(select(Scan).where(Scan.user_id == user_a_id)).first() is None
        assert session.execute(select(Notification).where(Notification.user_id == user_a_id)).first() is None
        assert session.execute(select(UserPreference).where(UserPreference.user_id == user_a_id)).first() is None
        assert session.execute(select(RefreshToken).where(RefreshToken.user_id == user_a_id)).first() is None


def test_retention_cleanup_preserves_active_tokens_and_removes_expired_idempotently(
    isolated_db,
    user_client_factory,
):
    _c, data = user_client_factory(full_name="Retention User", email="ret@example.com")
    uid = data["user"]["id"]
    settings = get_settings()
    now = datetime.now(timezone.utc)

    with isolated_db() as session:
        active_tok = RefreshToken(
            id="rt-active-keep",
            user_id=uid,
            family_id="fam-1",
            token_hash="1" * 64,
            is_demo=False,
            expires_at=now + timedelta(days=5),
            revoked_at=None,
        )
        expired_tok = RefreshToken(
            id="rt-expired-del",
            user_id=uid,
            family_id="fam-2",
            token_hash="2" * 64,
            is_demo=False,
            expires_at=now - timedelta(hours=1),
            revoked_at=None,
        )
        old_revoked_tok = RefreshToken(
            id="rt-revoked-del",
            user_id=uid,
            family_id="fam-3",
            token_hash="3" * 64,
            is_demo=False,
            expires_at=now + timedelta(days=2),
            revoked_at=now - timedelta(days=settings.refresh_token_retention_days + 2),
        )
        old_ephemeral_demo = User(
            id="ephemeral-demo-old",
            email="demo+old@demo.ai-scam-shield.local",
            full_name="Alex Morgan",
            initials="AM",
            plan_tier="free",
            role="demo",
            is_active=True,
            is_demo=True,
            created_at=now - timedelta(hours=settings.demo_session_retention_hours + 3),
        )
        session.add_all([active_tok, expired_tok, old_revoked_tok, old_ephemeral_demo])
        session.commit()

        first_run = cleanup_expired_auth_records(session, settings, now=now)
        assert first_run["deletedRefreshTokens"] >= 2
        assert first_run["deletedDemoUsers"] == 1

        # Idempotent repeat run deletes 0 and keeps active token + canonical demo seed
        second_run = cleanup_expired_auth_records(session, settings, now=now)
        assert second_run == {"deletedRefreshTokens": 0, "deletedDemoUsers": 0}
        assert session.execute(select(RefreshToken).where(RefreshToken.id == "rt-active-keep")).scalar_one_or_none() is not None
        assert session.execute(select(User).where(User.id == DEMO_USER_ID)).scalar_one_or_none() is not None


# ---------------------------------------------------------------------------
# Task 4: PostgreSQL URL Normalization, SSL Config & Offline Alembic DDL
# ---------------------------------------------------------------------------


def test_postgresql_engine_ssl_config_and_offline_alembic_sql_generation():
    assert normalize_database_url("postgres://u:p@db.internal:5432/shield") == "postgresql+psycopg://u:p@db.internal:5432/shield"
    assert normalize_database_url("postgresql://u:p@db.internal:5432/shield") == "postgresql+psycopg://u:p@db.internal:5432/shield"

    pg_engine = build_engine(
        "postgresql://u:p@db.internal:5432/shield",
        ssl_mode="verify-full",
        ssl_root_cert="/etc/ssl/certs/ca-bundle.crt",
    )
    assert pg_engine.dialect.name == "postgresql"
    assert pg_engine.pool._pre_ping is True
    pg_engine.dispose()

    with pytest.raises(ValueError, match="DATABASE_SSL_MODE"):
        Settings(database_ssl_mode="invalid-ssl-mode", jwt_secret_key="a" * 40)

    # Verify offline PostgreSQL DDL generation via Alembic (`alembic upgrade head --sql`)
    backend_dir = Path(__file__).resolve().parent.parent
    cfg = AlembicConfig(str(backend_dir / "alembic.ini"))
    cfg.set_main_option("script_location", str(backend_dir / "alembic"))
    cfg.set_main_option("sqlalchemy.url", "postgresql+psycopg://u:p@localhost:5432/scam_shield")
    sql_buf = io.StringIO()
    cfg.print_stdout = lambda text_line, *args, **kwargs: sql_buf.write(str(text_line) + "\n")
    with redirect_stdout(sql_buf):
        command.upgrade(cfg, "head", sql=True)
    generated_sql = sql_buf.getvalue()
    assert "CREATE TABLE users" in generated_sql
    assert "CREATE TABLE refresh_tokens" in generated_sql
    assert "FOREIGN KEY(user_id) REFERENCES users (id) ON DELETE CASCADE" in generated_sql


# ---------------------------------------------------------------------------
# Task 7: SQL LIKE Wildcard Escaping & Complete Origin / Referer Matrix
# ---------------------------------------------------------------------------


def test_history_search_escapes_sql_like_wildcards(user_client_factory):
    client, _ = user_client_factory(full_name="Wildcard User", email="wild@example.com")
    client.post("/api/scans/message", json={"content": "Offer 100% legit discount_code inside message!"})
    client.post("/api/scans/message", json={"content": "Routine team lunch confirmation for Tuesday."})

    # Literal '%' matches only the message containing '%' (NOT all rows!)
    pct_res = client.get("/api/scans?q=%25").json()
    assert pct_res["pagination"]["total"] == 1
    assert "%" in pct_res["items"][0]["source"]

    # Literal '_' in 'discount_' matches only that row, and 'Rout_ne' does NOT wildcard-match 'Routine'
    underscore_res = client.get("/api/scans?q=discount_").json()
    assert underscore_res["pagination"]["total"] == 1
    no_wildcard_res = client.get("/api/scans?q=Rout_ne").json()
    assert no_wildcard_res["pagination"]["total"] == 0
    assert "_" in underscore_res["items"][0]["source"]


@pytest.mark.parametrize(
    ("headers", "expected_status"),
    [
        ({"Origin": "http://localhost:8443"}, 200),
        ({"Origin": "https://evil.attacker.com"}, 403),
        ({"Referer": "http://127.0.0.1:8443/overview"}, 200),
        ({"Referer": "https://evil.attacker.com/phish.html"}, 403),
        ({"Sec-Fetch-Site": "cross-site"}, 403),
        ({}, 200),
        ({"User-Agent": "curl/8.5.0"}, 200),
    ],
)
def test_auth_origin_referer_sec_fetch_matrix(anon_client: TestClient, headers: dict, expected_status: int):
    res = anon_client.post("/api/auth/demo", headers=headers)
    assert res.status_code == expected_status
    if expected_status == 403:
        assert res.json()["error"]["code"] == "CSRF_ERROR"
