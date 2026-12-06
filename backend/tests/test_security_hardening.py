"""Phase 3 hardening tests: DNS rebinding, CORS policy, prod config guards, PII redaction, Alembic migration."""

from __future__ import annotations

import socket
from pathlib import Path

import httpx
import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, inspect, text

from app.config import Settings
from app.database import ensure_demo_user, init_db
from app.security.input_validation import redact_sensitive_text
from app.services.url_inspector import inspect_website_async


@pytest.mark.asyncio
async def test_dns_rebinding_mitigated_via_validated_ip_pinning(monkeypatch):
    """Simulate DNS changing between validation and HTTP fetch; inspector must NOT reconnect to 127.0.0.1."""
    calls = {"count": 0}
    dialed_urls: list[str] = []

    def _rebinding_dns(host: str, port: int, *args, **kwargs):
        calls["count"] += 1
        ip = "93.184.216.34" if calls["count"] == 1 else "127.0.0.1"
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (ip, port))]

    monkeypatch.setattr("app.security.ssrf_blocker.socket.getaddrinfo", _rebinding_dns)

    class PinCapturingClient:
        def __init__(self, **_kw):
            pass

        async def __aenter__(self):
            return self

        async def __aexit__(self, *args):
            return False

        async def aclose(self):
            return None

        def stream(self, method: str, url: str, headers=None, extensions=None):
            dialed_urls.append(url)
            assert "93.184.216.34" in url
            assert "127.0.0.1" not in url
            assert (extensions or {}).get("sni_hostname") == "rebinding-test.example"
            assert (headers or {}).get("Host") == "rebinding-test.example"

            class _FakeStream:
                status_code = 200
                headers = {"content-type": "text/html"}

                async def __aenter__(self):
                    return self

                async def __aexit__(self, *args):
                    return False

                async def aiter_bytes(self):
                    yield b"<title>Clean Example</title>"

            return _FakeStream()

    monkeypatch.setattr("app.services.url_inspector.httpx.AsyncClient", PinCapturingClient)
    res = await inspect_website_async("https://rebinding-test.example")
    assert res.http_verified is True
    assert calls["count"] == 1  # No second DNS resolution!
    assert len(dialed_urls) == 1


def test_production_config_rejects_weak_secrets_insecure_cookies_and_wildcard_cors():
    with pytest.raises(ValueError, match="JWT_SECRET_KEY"):
        Settings(app_env="production", jwt_secret_key="short", cookie_secure=True)

    with pytest.raises(ValueError, match="COOKIE_SECURE"):
        Settings(app_env="production", jwt_secret_key="a" * 40, cookie_secure=False)

    with pytest.raises(ValueError, match="Wildcard"):
        Settings(cors_origins="*", jwt_secret_key="a" * 40)


def test_cors_strict_allowlist_headers(anon_client: TestClient):
    allowed = anon_client.options(
        "/api/health",
        headers={"Origin": "http://localhost:8443", "Access-Control-Request-Method": "GET"},
    )
    assert allowed.headers.get("access-control-allow-origin") == "http://localhost:8443"
    assert allowed.headers.get("access-control-allow-credentials") == "true"

    blocked = anon_client.options(
        "/api/health",
        headers={"Origin": "https://malicious.attacker.example", "Access-Control-Request-Method": "GET"},
    )
    assert blocked.headers.get("access-control-allow-origin") is None


def test_password_and_token_redaction():
    sample = "Account password: MyS3cr3t!Pass token=tok_live_987654 OTP is 123456"
    redacted = redact_sensitive_text(sample)
    assert "MyS3cr3t!Pass" not in redacted
    assert "tok_live_987654" not in redacted
    assert "123456" not in redacted


def test_alembic_upgrades_legacy_v1_database_preserving_existing_demo_data(tmp_path: Path):
    """Simulate a pre-Alembic v1 DB (4 tables, no alembic_version) and verify zero data loss on migration."""
    db_file = tmp_path / "legacy_v1.db"
    engine = create_engine(f"sqlite:///{db_file.as_posix()}", future=True)

    # Create legacy v1 schema without Phase 3 columns
    with engine.begin() as conn:
        conn.execute(text("""
            CREATE TABLE users (
                id VARCHAR(36) PRIMARY KEY,
                email VARCHAR(255) NOT NULL UNIQUE,
                password_hash TEXT,
                full_name VARCHAR(120) NOT NULL,
                initials VARCHAR(4) NOT NULL,
                plan_tier VARCHAR(32) NOT NULL,
                is_demo BOOLEAN NOT NULL,
                created_at DATETIME NOT NULL,
                updated_at DATETIME NOT NULL
            )
        """))
        conn.execute(text("""
            CREATE TABLE user_preferences (
                user_id VARCHAR(36) PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
                save_scan_history BOOLEAN NOT NULL,
                store_redacted_only BOOLEAN NOT NULL,
                real_time_alerts BOOLEAN NOT NULL,
                updated_at DATETIME NOT NULL
            )
        """))
        conn.execute(text("""
            CREATE TABLE scans (
                id VARCHAR(36) PRIMARY KEY,
                user_id VARCHAR(36) NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                scan_type VARCHAR(16) NOT NULL,
                source_preview VARCHAR(160) NOT NULL,
                content_hash VARCHAR(64) NOT NULL,
                risk_score SMALLINT NOT NULL,
                risk_level VARCHAR(16) NOT NULL,
                verification_status VARCHAR(16) NOT NULL,
                confidence FLOAT NOT NULL,
                scam_category VARCHAR(64) NOT NULL,
                headline VARCHAR(220) NOT NULL,
                explanation TEXT NOT NULL,
                signals_json JSON NOT NULL,
                recommendations_json JSON NOT NULL,
                technical_metadata_json JSON,
                ai_status VARCHAR(16) NOT NULL,
                analysis_mode VARCHAR(24) NOT NULL,
                analysis_stages_json JSON NOT NULL,
                is_demo BOOLEAN NOT NULL,
                created_at DATETIME NOT NULL
            )
        """))
        conn.execute(text("""
            CREATE TABLE notifications (
                id VARCHAR(36) PRIMARY KEY,
                user_id VARCHAR(36) NOT NULL REFERENCES users(id) ON DELETE CASCADE,
                title VARCHAR(140) NOT NULL,
                body TEXT NOT NULL,
                severity VARCHAR(16) NOT NULL,
                is_read BOOLEAN NOT NULL,
                is_demo BOOLEAN NOT NULL,
                created_at DATETIME NOT NULL
            )
        """))
        conn.execute(text("""
            INSERT INTO users (id, email, password_hash, full_name, initials, plan_tier, is_demo, created_at, updated_at)
            VALUES ('00000000-0000-4000-8000-000000000001', 'demo@ai-scam-shield.local', NULL, 'Alex Morgan', 'AM', 'free', 1, '2026-12-01 00:00:00', '2026-12-01 00:00:00')
        """))
        conn.execute(text("""
            INSERT INTO scans (id, user_id, scan_type, source_preview, content_hash, risk_score, risk_level, verification_status, confidence, scam_category, headline, explanation, signals_json, recommendations_json, ai_status, analysis_mode, analysis_stages_json, is_demo, created_at)
            VALUES ('demo-legacy-1', '00000000-0000-4000-8000-000000000001', 'website', 'accounts-verify-secure.net', 'abc', 94, 'HIGH RISK', 'partial', 0.9, 'phishing_credential', 'Legacy Demo', 'Legacy explanation', '[]', '{}', 'unavailable', 'demo_seed', '["demo_seed"]', 1, '2026-12-01 00:00:00')
        """))

    # Run controlled upgrade via init_db
    init_db(target_engine=engine, seed_demo=True)

    inspector = inspect(engine)
    tables = set(inspector.get_table_names())
    assert "refresh_tokens" in tables
    assert "alembic_version" in tables
    user_cols = {c["name"] for c in inspector.get_columns("users")}
    assert {"role", "is_active", "token_version", "failed_login_attempts", "locked_until", "last_login_at"}.issubset(user_cols)

    # Confirm existing legacy demo data survived migration untouched
    with engine.connect() as conn:
        scan_row = conn.execute(text("SELECT id, source_preview FROM scans WHERE id = 'demo-legacy-1'")).first()
        assert scan_row is not None
        assert scan_row[1] == "accounts-verify-secure.net"
    engine.dispose()
