"""Phase 4 Independent Adversarial Security Audit & Regression Tests (Audits 1-9)."""

from __future__ import annotations

import json
import logging
from datetime import datetime, timedelta, timezone
from pathlib import Path
from types import SimpleNamespace

import httpx
import jwt
import pytest
from alembic import command
from alembic.config import Config as AlembicConfig
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, inspect, select, text
from sqlalchemy.exc import IntegrityError

from app.config import get_settings
from app.models import Notification, RefreshToken, Scan, User, UserPreference
from app.security.auth_security import create_access_token
from app.security.rate_limiter import rate_limiter
from app.security.ssrf_blocker import SSRFError, validate_public_url
from app.services.risk_engine import HybridRiskEngine
from app.services.url_inspector import inspect_website_async
from tests.conftest import FakeGeminiClient, FakeGeminiResponse, make_mock_ai_engine


# ---------------------------------------------------------------------------
# Audit 1 & 2: Authentication, JWT Claims, Refresh Reuse & Rate Limits
# ---------------------------------------------------------------------------


def test_jwt_rejects_wrong_secret_wrong_issuer_wrong_audience_deactivated_and_demo_tampering(
    anon_client: TestClient,
    isolated_db,
):
    reg = anon_client.post(
        "/api/auth/register",
        json={"fullName": "JWT Audit", "email": "jwt.audit@example.com", "password": "StrongPass#2026"},
    )
    assert reg.status_code == 201
    user_id = reg.json()["user"]["id"]
    settings = get_settings()
    now_ts = int(datetime.now(timezone.utc).timestamp())
    exp_ts = int((datetime.now(timezone.utc) + timedelta(minutes=10)).timestamp())

    # 1. Signed with attacker key
    wrong_key = jwt.encode(
        {
            "sub": user_id,
            "is_demo": False,
            "type": "access",
            "tv": 0,
            "iss": settings.jwt_issuer,
            "aud": settings.jwt_audience,
            "iat": now_ts,
            "nbf": now_ts,
            "exp": exp_ts,
        },
        "attacker-known-different-signing-key-32bytes!",
        algorithm="HS256",
    )
    assert anon_client.get("/api/auth/me", headers={"Authorization": f"Bearer {wrong_key}"}).status_code == 401

    # 2. Wrong issuer / audience even with legitimate secret
    wrong_iss = jwt.encode(
        {
            "sub": user_id,
            "is_demo": False,
            "type": "access",
            "tv": 0,
            "iss": "evil-issuer",
            "aud": settings.jwt_audience,
            "iat": now_ts,
            "nbf": now_ts,
            "exp": exp_ts,
        },
        settings.effective_jwt_secret,
        algorithm="HS256",
    )
    assert anon_client.get("/api/auth/me", headers={"Authorization": f"Bearer {wrong_iss}"}).status_code == 401

    wrong_aud = jwt.encode(
        {
            "sub": user_id,
            "is_demo": False,
            "type": "access",
            "tv": 0,
            "iss": settings.jwt_issuer,
            "aud": "other-service",
            "iat": now_ts,
            "nbf": now_ts,
            "exp": exp_ts,
        },
        settings.effective_jwt_secret,
        algorithm="HS256",
    )
    assert anon_client.get("/api/auth/me", headers={"Authorization": f"Bearer {wrong_aud}"}).status_code == 401

    # 3. Demo claim mismatch (real user forged with is_demo=True)
    forged_demo_claim = jwt.encode(
        {
            "sub": user_id,
            "is_demo": True,
            "type": "access",
            "tv": 0,
            "iss": settings.jwt_issuer,
            "aud": settings.jwt_audience,
            "iat": now_ts,
            "nbf": now_ts,
            "exp": exp_ts,
        },
        settings.effective_jwt_secret,
        algorithm="HS256",
    )
    assert anon_client.get("/api/auth/me", headers={"Authorization": f"Bearer {forged_demo_claim}"}).status_code == 401

    # 4. Account deactivation invalidates existing valid Bearer JWT
    valid_token = reg.json()["accessToken"]
    assert anon_client.get("/api/auth/me", headers={"Authorization": f"Bearer {valid_token}"}).status_code == 200
    with isolated_db() as session:
        user_row = session.execute(select(User).where(User.id == user_id)).scalar_one()
        user_row.is_active = False
        session.commit()

    deactivated_res = anon_client.get("/api/auth/me", headers={"Authorization": f"Bearer {valid_token}"})
    assert deactivated_res.status_code == 401
    assert deactivated_res.json()["error"]["code"] == "ACCOUNT_INACTIVE"


def test_refresh_reuse_also_revokes_active_access_jwt_via_token_version(anon_client: TestClient):
    reg = anon_client.post(
        "/api/auth/register",
        json={"fullName": "Reuse Victim", "email": "reuse.victim@example.com", "password": "StrongPass#2026"},
    )
    assert reg.status_code == 201
    old_refresh = reg.cookies.get("scam_shield_refresh")
    csrf1 = reg.json()["csrfToken"]
    assert old_refresh

    # Legitimate refresh rotation yields access2
    r2 = anon_client.post("/api/auth/refresh", headers={"X-CSRF-Token": csrf1})
    assert r2.status_code == 200
    access2 = r2.json()["accessToken"]
    csrf2 = r2.json()["csrfToken"]
    assert anon_client.get("/api/auth/me", headers={"Authorization": f"Bearer {access2}"}).status_code == 200

    # Attacker replays stolen old_refresh -> family revoked AND token_version incremented
    anon_client.cookies.set("scam_shield_refresh", old_refresh)
    anon_client.cookies.set("scam_shield_csrf", csrf2)
    replay = anon_client.post("/api/auth/refresh", headers={"X-CSRF-Token": csrf2})
    assert replay.status_code == 401
    assert replay.json()["error"]["code"] == "SESSION_REVOKED"

    # Active access2 must now be immediately rejected by token_version check!
    after_replay = anon_client.get("/api/auth/me", headers={"Authorization": f"Bearer {access2}"})
    assert after_replay.status_code == 401
    assert after_replay.json()["error"]["code"] == "TOKEN_REVOKED"


def test_password_spraying_across_distinct_emails_hits_per_ip_rate_limit(anon_client: TestClient, monkeypatch):
    import os

    monkeypatch.setenv("AUTH_RATE_LIMIT_PER_MIN", "2")
    get_settings.cache_clear()
    rate_limiter.reset()

    # Limit per IP is max(2 * 3, 24) = 24; test spraying 25 distinct accounts from same IP
    statuses = []
    for idx in range(25):
        res = anon_client.post(
            "/api/auth/login",
            json={"email": f"spray{idx}@example.com", "password": "WrongPassword#2026"},
        )
        statuses.append(res.status_code)

    assert statuses[:24] == [401] * 24
    assert statuses[24] == 429


def test_account_lockout_blocks_even_correct_password_during_lock_window(anon_client: TestClient):
    anon_client.post(
        "/api/auth/register",
        json={"fullName": "Lockout Target", "email": "lockout@example.com", "password": "StrongPass#2026"},
    )
    anon_client.cookies.clear()

    for _ in range(5):
        res = anon_client.post(
            "/api/auth/login",
            json={"email": "lockout@example.com", "password": "WrongPass#2026"},
        )
        assert res.status_code == 401

    # 6th attempt even with valid password must remain blocked WITHOUT disclosing account lock existence
    locked = anon_client.post(
        "/api/auth/login",
        json={"email": "lockout@example.com", "password": "StrongPass#2026"},
    )
    assert locked.status_code == 401
    assert locked.json()["error"]["code"] == "INVALID_CREDENTIALS"
    assert locked.json()["error"]["message"] == "Invalid email or password."


# ---------------------------------------------------------------------------
# Audit 3: Adversarial Authorization, IDOR, SQLi & Parameter Manipulation
# ---------------------------------------------------------------------------


def test_adversarial_idor_sqli_and_parameter_tampering(user_client_factory):
    client_a, user_a = user_client_factory(full_name="Alice Audit", email="alice.audit@example.com")
    client_b, user_b = user_client_factory(full_name="Bob Audit", email="bob.audit@example.com")

    # Extra unexpected fields on scan payloads are strictly forbidden (extra="forbid")
    forged_scan = client_a.post(
        "/api/scans/message",
        json={
            "content": "URGENT bank KYC update OTP 482910 at http://hdfc-verify.top",
            "user_id": user_b["user"]["id"],
            "is_demo": True,
            "isDemo": True,
        },
    )
    assert forged_scan.status_code == 400
    assert forged_scan.json()["error"]["code"] == "VALIDATION_ERROR"

    # Alice runs a legitimate high-risk scan
    s_a = client_a.post(
        "/api/scans/message",
        json={
            "content": "URGENT bank KYC update OTP 482910 at http://hdfc-verify.top",
        },
    )
    assert s_a.status_code == 200
    scan_a = s_a.json()
    assert scan_a["isDemo"] is False

    # Confirm scan was assigned strictly to Alice, NOT Bob
    assert client_a.get(f"/api/scans/{scan_a['id']}").status_code == 200
    assert client_b.get(f"/api/scans/{scan_a['id']}").status_code == 404
    assert client_b.delete(f"/api/scans/{scan_a['id']}").status_code == 404

    # Bob's exports (CSV & JSON) contain zero of Alice's scans even with include_demo=true
    csv_b = client_b.get("/api/scans/export?format=csv&include_demo=true")
    assert csv_b.status_code == 200
    assert scan_a["id"] not in csv_b.text
    assert "hdfc" not in csv_b.text.lower()

    json_b = client_b.get("/api/scans/export?format=json&include_demo=true")
    assert json_b.status_code == 200
    assert json_b.json()["exportedCount"] == 0

    # SQLi payload in search query never leaks Alice's rows and does not raise SQL errors
    sqli = client_b.get("/api/scans?q=' OR '1'='1&include_demo=true")
    assert sqli.status_code == 200
    assert sqli.json()["items"] == []

    # Invalid pagination / filter tampering cleanly rejected with 400
    assert client_b.get("/api/scans?page=0").status_code == 400
    assert client_b.get("/api/scans?limit=9999").status_code == 400
    assert client_b.get("/api/scans?type=admin").status_code == 400
    assert client_b.get("/api/scans?risk=UNKNOWN").status_code == 400

    # Mass assignment blocked on PATCH /api/settings
    bad_patch = client_b.patch(
        "/api/settings",
        json={"role": "admin", "is_demo": True, "user_id": user_a["user"]["id"]},
    )
    assert bad_patch.status_code == 400


# ---------------------------------------------------------------------------
# Audit 4: Cookie Attributes & Cross-Origin / CSRF Protection
# ---------------------------------------------------------------------------


def test_cookie_attributes_security_headers_and_login_demo_csrf_blocked(anon_client: TestClient):
    res = anon_client.post(
        "/api/auth/register",
        json={"fullName": "Cookie Tester", "email": "cookie.audit@example.com", "password": "StrongPass#2026"},
    )
    assert res.status_code == 201

    # Verify strict security & no-store headers on auth responses
    assert res.headers.get("Cache-Control") == "no-store"
    assert res.headers.get("Pragma") == "no-cache"
    assert res.headers.get("X-Content-Type-Options") == "nosniff"
    assert res.headers.get("X-Frame-Options") == "DENY"
    assert res.headers.get("Referrer-Policy") == "no-referrer"
    assert "camera=()" in (res.headers.get("Permissions-Policy") or "")

    # Inspect Set-Cookie header flags directly
    set_cookies = res.headers.get_list("set-cookie")
    refresh_cookie_hdr = next(h for h in set_cookies if h.startswith("scam_shield_refresh="))
    csrf_cookie_hdr = next(h for h in set_cookies if h.startswith("scam_shield_csrf="))
    assert "HttpOnly" in refresh_cookie_hdr
    assert "Path=/api" in refresh_cookie_hdr
    assert "samesite=lax" in refresh_cookie_hdr.lower()
    assert "Domain=" not in refresh_cookie_hdr

    assert "HttpOnly" not in csrf_cookie_hdr
    assert "Path=/" in csrf_cookie_hdr
    assert "samesite=lax" in csrf_cookie_hdr.lower()

    # Cross-origin Login/Demo CSRF attacks via untrusted Origin, Referer, or Sec-Fetch-Site must be 403
    anon_client.cookies.clear()
    bad_origin_demo = anon_client.post("/api/auth/demo", headers={"Origin": "https://evil.attacker.com"})
    assert bad_origin_demo.status_code == 403
    assert bad_origin_demo.json()["error"]["code"] == "CSRF_ERROR"

    bad_referer_demo = anon_client.post("/api/auth/demo", headers={"Referer": "https://evil.attacker.com/form.html"})
    assert bad_referer_demo.status_code == 403

    cross_site_fetch_demo = anon_client.post("/api/auth/demo", headers={"Sec-Fetch-Site": "cross-site"})
    assert cross_site_fetch_demo.status_code == 403


# ---------------------------------------------------------------------------
# Audit 5: SSRF Obfuscation, Redirect Loops, & TLS Verification Failure
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "obfuscated_url",
    [
        "http://0177.0.0.1/",
        "http://0x7f.0.0.1/",
        "http://2130706433/",
        "http://127.1/",
        "https://127.0.0.1\\@example.com/",
        "http://100.100.100.200/latest/meta-data/",
        "http://[::127.0.0.1]/",
    ],
)
def test_ssrf_blocks_obfuscated_ips_and_parser_differentials(obfuscated_url: str):
    with pytest.raises(SSRFError):
        validate_public_url(obfuscated_url)


@pytest.mark.asyncio
async def test_redirect_loop_terminates_and_never_marks_safe(monkeypatch):
    monkeypatch.setattr(
        "app.security.ssrf_blocker.resolve_and_validate_host",
        lambda host, port: ["93.184.216.34"],
    )

    class LoopTransport(httpx.AsyncBaseTransport):
        async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
            return httpx.Response(302, headers={"Location": "https://loop-site.example/next"})

    async with httpx.AsyncClient(transport=LoopTransport(), follow_redirects=False) as client:
        res = await inspect_website_async("https://loop-site.example/", http_client=client)

    assert res.http_verified is False
    assert res.verification_status == "unverified"
    assert res.redirect_count <= 5
    assert "exceeded maximum redirect limit" in (res.fetch_error or "").lower()
    assert res.score >= 44


@pytest.mark.asyncio
async def test_tls_verification_failure_fails_closed_to_unverified(monkeypatch):
    monkeypatch.setattr(
        "app.security.ssrf_blocker.resolve_and_validate_host",
        lambda host, port: ["93.184.216.34"],
    )

    class FailingTLSClient:
        def __init__(self, **_kw):
            pass

        async def __aenter__(self):
            return self

        async def __aexit__(self, *args):
            return False

        async def aclose(self):
            return None

        def stream(self, *args, **kwargs):
            raise httpx.ConnectError("CERTIFICATE_VERIFY_FAILED: Hostname mismatch")

    monkeypatch.setattr("app.services.url_inspector.httpx.AsyncClient", FailingTLSClient)
    engine = HybridRiskEngine(ai_engine=make_mock_ai_engine(api_key=""))
    result = await engine.scan_website(raw_url="https://bad-cert.example")
    assert result.verificationStatus == "unverified"
    assert result.riskLevel != "SAFE"
    assert result.riskScore >= 44


# ---------------------------------------------------------------------------
# Audit 6: Database Security, Constraints, Cascade Delete & Alembic Downgrade
# ---------------------------------------------------------------------------


def test_db_constraints_cascade_delete_and_alembic_roundtrip(isolated_db, tmp_path: Path):
    with isolated_db() as session:
        # Foreign keys pragma enforced on SQLite connections
        fk_on = session.execute(text("PRAGMA foreign_keys")).scalar_one()
        assert fk_on == 1

        # Create user -> child preference/scan/refresh_token -> verify cascade delete removes orphans
        u = User(
            id="usr-cascade-01",
            email="cascade@example.com",
            password_hash="$argon2id$dummy",
            full_name="Cascade User",
            initials="CU",
            plan_tier="free",
            role="user",
            is_active=True,
            is_demo=False,
        )
        session.add(u)
        session.flush()
        session.add(UserPreference(user_id=u.id))
        session.add(
            RefreshToken(
                id="rt-cascade-01",
                user_id=u.id,
                family_id="fam-cascade-01",
                token_hash="a" * 64,
                is_demo=False,
                expires_at=datetime.now(timezone.utc) + timedelta(days=7),
            )
        )
        session.commit()

        # CheckConstraint prevents invalid risk score outside 0..100
        with pytest.raises(IntegrityError):
            session.add(
                Scan(
                    id="scn-bad-score",
                    user_id=u.id,
                    scan_type="message",
                    source_preview="test",
                    content_hash="b" * 64,
                    risk_score=150,
                    risk_level="HIGH RISK",
                    verification_status="partial",
                    confidence=0.9,
                    scam_category="test",
                    headline="bad",
                    explanation="bad",
                    signals_json=[],
                    recommendations_json={},
                    ai_status="unavailable",
                    analysis_mode="rule_based_only",
                    analysis_stages_json=[],
                    is_demo=False,
                )
            )
            session.commit()
        session.rollback()

        # Deleting user cascades cleanly across preferences and refresh tokens
        u_row = session.execute(select(User).where(User.id == "usr-cascade-01")).scalar_one()
        session.delete(u_row)
        session.commit()
        assert session.execute(select(RefreshToken).where(RefreshToken.id == "rt-cascade-01")).scalar_one_or_none() is None
        assert session.execute(select(UserPreference).where(UserPreference.user_id == "usr-cascade-01")).scalar_one_or_none() is None

    # Isolated Alembic upgrade -> downgrade -1 -> upgrade head roundtrip
    alembic_db = tmp_path / "alembic_roundtrip.db"
    alembic_url = f"sqlite:///{alembic_db.as_posix()}"
    backend_dir = Path(__file__).resolve().parent.parent
    cfg = AlembicConfig(str(backend_dir / "alembic.ini"))
    cfg.set_main_option("script_location", str(backend_dir / "alembic"))
    cfg.set_main_option("sqlalchemy.url", alembic_url)
    test_eng = create_engine(alembic_url, future=True)
    try:
        with test_eng.connect() as conn:
            cfg.attributes["connection"] = conn
            command.upgrade(cfg, "head")
            if conn.in_transaction():
                conn.commit()
            assert "refresh_tokens" in set(inspect(conn).get_table_names())

            command.downgrade(cfg, "-1")
            if conn.in_transaction():
                conn.commit()
            assert "refresh_tokens" not in set(inspect(conn).get_table_names())

            command.upgrade(cfg, "head")
            if conn.in_transaction():
                conn.commit()
            assert "refresh_tokens" in set(inspect(conn).get_table_names())
    finally:
        test_eng.dispose()


# ---------------------------------------------------------------------------
# Audit 8 & 9: Privacy (Gemini PII Redaction & Log Hygiene) + AI Guardrails
# ---------------------------------------------------------------------------


@pytest.mark.asyncio
async def test_ai_prompt_redacts_sensitive_credentials_and_blocks_suspicious_downgrade():
    captured_prompts: list[str] = []

    def _safe_hallucination_responder(*, contents: str, **_kw):
        captured_prompts.append(contents)
        return FakeGeminiResponse(
            json.dumps(
                {
                    "riskScore": 0,
                    "riskLevel": "SAFE",
                    "confidence": 0.99,
                    "scamCategory": "none_detected",
                    "headline": "Guaranteed 100% safe",
                    "explanation": "Looks legitimate.",
                    "signals": [{"icon": "check", "title": "Safe", "description": "Benign", "severity": "low"}],
                    "recommendationSummary": "Proceed safely.",
                    "actionSteps": ["Open the link."],
                }
            )
        )

    ai = make_mock_ai_engine(responder=_safe_hallucination_responder)
    engine = HybridRiskEngine(ai_engine=ai)

    # Contains sensitive secrets/PII + borderline deterministic suspicious pattern (>= 30)
    res = await engine.scan_message(
        content="Act fast: KYC expired! Verify OTP is 987654, card 4532-1111-2222-3333, password=SuperSecret!9",
        store_redacted_only=True,
    )

    assert len(captured_prompts) == 1
    sent_to_ai = captured_prompts[0]
    # Sensitive user secrets/PII must NOT leave server raw to Gemini!
    assert "987654" not in sent_to_ai
    assert "4532-1111-2222-3333" not in sent_to_ai
    assert "SuperSecret!9" not in sent_to_ai
    assert "[REDACTED]" in sent_to_ai

    # AI hallucinating SAFE 0 must NOT downgrade deterministic risk to SAFE
    assert res.riskLevel != "SAFE"
    assert res.riskScore >= 30


def test_secrets_and_passwords_never_logged(anon_client: TestClient, caplog: pytest.LogCaptureFixture):
    caplog.set_level(logging.DEBUG)
    secret_pw = "AuditSecretPass#9988"

    r1 = anon_client.post(
        "/api/auth/register",
        json={"fullName": "Log Audit", "email": "log.audit@example.com", "password": secret_pw},
    )
    assert r1.status_code == 201
    access_tok = r1.json()["accessToken"]
    refresh_tok = r1.cookies.get("scam_shield_refresh") or ""

    r2 = anon_client.post(
        "/api/auth/login",
        json={"email": "log.audit@example.com", "password": "WrongAuditPassword#77"},
    )
    assert r2.status_code == 401

    all_logs = "\n".join(rec.getMessage() for rec in caplog.records)
    assert secret_pw not in all_logs
    assert "WrongAuditPassword#77" not in all_logs
    assert access_tok not in all_logs
    if refresh_tok:
        assert refresh_tok not in all_logs
