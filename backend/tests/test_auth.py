"""Authentication security tests: registration, Argon2id, JWT validation, refresh rotation, reuse detection, CSRF, logout."""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

import jwt
from fastapi.testclient import TestClient
from sqlalchemy import select

from app.config import get_settings
from app.models import RefreshToken, User
from app.security.rate_limiter import rate_limiter


def test_registration_success_argon2id_and_no_mass_assignment(anon_client: TestClient, isolated_db):
    # Reject mass assignment of privileged fields
    mass_assign = anon_client.post(
        "/api/auth/register",
        json={
            "fullName": "Evil Admin",
            "email": "evil@example.com",
            "password": "StrongPass#2026",
            "role": "admin",
            "planTier": "enterprise",
            "isDemo": True,
        },
    )
    assert mass_assign.status_code == 400

    # Reject weak password
    weak = anon_client.post(
        "/api/auth/register",
        json={"fullName": "Priya Sharma", "email": "priya@example.com", "password": "password"},
    )
    assert weak.status_code == 400
    assert weak.json()["error"]["code"] == "WEAK_PASSWORD"

    # Reject reserved demo email registration
    demo_reg = anon_client.post(
        "/api/auth/register",
        json={"fullName": "Fake Alex", "email": "demo@ai-scam-shield.local", "password": "StrongPass#2026"},
    )
    assert demo_reg.status_code == 409

    # Valid registration normalizes email and hashes password with Argon2id
    ok = anon_client.post(
        "/api/auth/register",
        json={"fullName": "  Priya Sharma ", "email": "  PRIYA@Example.COM ", "password": "StrongPass#2026"},
    )
    assert ok.status_code == 201
    assert ok.headers.get("Cache-Control") == "no-store"
    body = ok.json()
    assert body["user"]["email"] == "priya@example.com"
    assert body["user"]["fullName"] == "Priya Sharma"
    assert body["user"]["initials"] == "PS"
    assert body["user"]["planTier"] == "free"
    assert body["user"]["isDemo"] is False
    assert "password_hash" not in body["user"]
    assert "password" not in body["user"]
    assert "scam_shield_refresh" in ok.cookies
    assert "scam_shield_csrf" in ok.cookies

    with isolated_db() as session:
        user_row = session.execute(select(User).where(User.email == "priya@example.com")).scalar_one()
        assert user_row.password_hash is not None
        assert user_row.password_hash.startswith("$argon2id$")
        assert user_row.password_hash != "StrongPass#2026"
        assert user_row.role == "user"

    # Duplicate email rejected
    dup = anon_client.post(
        "/api/auth/register",
        json={"fullName": "Priya Two", "email": "priya@example.com", "password": "StrongPass#2026"},
    )
    assert dup.status_code == 409


def test_login_generic_errors_demo_block_and_rate_limiting(anon_client: TestClient):
    anon_client.post(
        "/api/auth/register",
        json={"fullName": "Alice User", "email": "alice@example.com", "password": "StrongPass#2026"},
    )
    anon_client.cookies.clear()

    # Invalid password vs nonexistent email must return identical generic 401 message
    bad_pw = anon_client.post(
        "/api/auth/login",
        json={"email": "alice@example.com", "password": "WrongPassword#1"},
    )
    bad_email = anon_client.post(
        "/api/auth/login",
        json={"email": "nobody@example.com", "password": "WrongPassword#1"},
    )
    assert bad_pw.status_code == 401
    assert bad_email.status_code == 401
    assert bad_pw.json()["error"]["message"] == bad_email.json()["error"]["message"] == "Invalid email or password."

    # Cannot log in to Demo user (Alex Morgan) via password login
    demo_login = anon_client.post(
        "/api/auth/login",
        json={"email": "demo@ai-scam-shield.local", "password": "StrongPass#2026"},
    )
    assert demo_login.status_code == 401

    # Valid login succeeds
    good = anon_client.post(
        "/api/auth/login",
        json={"email": "ALICE@example.com", "password": "StrongPass#2026"},
    )
    assert good.status_code == 200
    token = good.json()["accessToken"]
    me = anon_client.get("/api/auth/me", headers={"Authorization": f"Bearer {token}"})
    assert me.status_code == 200
    assert me.json()["email"] == "alice@example.com"

    # Login rate limit triggers 429
    rate_limiter.reset()
    # Lower auth limit temporarily via monkeypatch-free env check -> use Settings override via env
    import os
    orig = os.environ.get("AUTH_RATE_LIMIT_PER_MIN")
    os.environ["AUTH_RATE_LIMIT_PER_MIN"] = "2"
    get_settings.cache_clear()
    try:
        r1 = anon_client.post("/api/auth/login", json={"email": "alice@example.com", "password": "bad"})
        r2 = anon_client.post("/api/auth/login", json={"email": "alice@example.com", "password": "bad"})
        r3 = anon_client.post("/api/auth/login", json={"email": "alice@example.com", "password": "bad"})
        assert r1.status_code == 401
        assert r2.status_code == 401
        assert r3.status_code == 429
    finally:
        if orig is None:
            os.environ.pop("AUTH_RATE_LIMIT_PER_MIN", None)
        else:
            os.environ["AUTH_RATE_LIMIT_PER_MIN"] = orig
        get_settings.cache_clear()


def test_jwt_validation_rejects_expired_tampered_alg_none_and_wrong_type(anon_client: TestClient):
    reg = anon_client.post(
        "/api/auth/register",
        json={"fullName": "Token Tester", "email": "jwt@example.com", "password": "StrongPass#2026"},
    )
    user_id = reg.json()["user"]["id"]
    token = reg.json()["accessToken"]
    settings = get_settings()

    # Tampered signature
    tampered = token[:-4] + ("AAAA" if not token.endswith("AAAA") else "BBBB")
    assert anon_client.get("/api/auth/me", headers={"Authorization": f"Bearer {tampered}"}).status_code == 401

    # Alg: none substitution
    alg_none = jwt.encode(
        {
            "sub": user_id,
            "type": "access",
            "tv": 0,
            "iss": settings.jwt_issuer,
            "aud": settings.jwt_audience,
            "iat": int(datetime.now(timezone.utc).timestamp()),
            "exp": int((datetime.now(timezone.utc) + timedelta(minutes=10)).timestamp()),
        },
        "",
        algorithm="none",
    )
    assert anon_client.get("/api/auth/me", headers={"Authorization": f"Bearer {alg_none}"}).status_code == 401

    # Expired access token
    expired = jwt.encode(
        {
            "sub": user_id,
            "type": "access",
            "tv": 0,
            "iss": settings.jwt_issuer,
            "aud": settings.jwt_audience,
            "iat": int((datetime.now(timezone.utc) - timedelta(hours=2)).timestamp()),
            "exp": int((datetime.now(timezone.utc) - timedelta(hours=1)).timestamp()),
        },
        settings.effective_jwt_secret,
        algorithm="HS256",
    )
    exp_res = anon_client.get("/api/auth/me", headers={"Authorization": f"Bearer {expired}"})
    assert exp_res.status_code == 401
    assert exp_res.json()["error"]["code"] == "TOKEN_EXPIRED"

    # Wrong token type
    wrong_type = jwt.encode(
        {
            "sub": user_id,
            "type": "refresh",
            "tv": 0,
            "iss": settings.jwt_issuer,
            "aud": settings.jwt_audience,
            "iat": int(datetime.now(timezone.utc).timestamp()),
            "exp": int((datetime.now(timezone.utc) + timedelta(minutes=10)).timestamp()),
        },
        settings.effective_jwt_secret,
        algorithm="HS256",
    )
    assert anon_client.get("/api/auth/me", headers={"Authorization": f"Bearer {wrong_type}"}).status_code == 401


def test_refresh_rotation_reuse_detection_csrf_and_logout_revocation(anon_client: TestClient, isolated_db):
    reg = anon_client.post(
        "/api/auth/register",
        json={"fullName": "Session User", "email": "session@example.com", "password": "StrongPass#2026"},
    )
    assert reg.status_code == 201
    old_refresh = reg.cookies.get("scam_shield_refresh")
    csrf1 = reg.json()["csrfToken"]
    access1 = reg.json()["accessToken"]
    assert old_refresh

    # Refresh without CSRF header -> 403 CSRF_ERROR
    no_csrf = anon_client.post("/api/auth/refresh")
    assert no_csrf.status_code == 403
    assert no_csrf.json()["error"]["code"] == "CSRF_ERROR"

    # Refresh from untrusted Origin -> 403 CSRF_ERROR
    bad_origin = anon_client.post(
        "/api/auth/refresh",
        headers={"X-CSRF-Token": csrf1, "Origin": "https://attacker.evil"},
    )
    assert bad_origin.status_code == 403

    # Valid refresh rotates refresh token
    refreshed = anon_client.post("/api/auth/refresh", headers={"X-CSRF-Token": csrf1})
    assert refreshed.status_code == 200
    new_refresh = refreshed.cookies.get("scam_shield_refresh")
    csrf2 = refreshed.json()["csrfToken"]
    access2 = refreshed.json()["accessToken"]
    assert new_refresh and new_refresh != old_refresh

    # REUSE DETECTION: replaying old_refresh revokes the entire token family!
    anon_client.cookies.set("scam_shield_refresh", old_refresh)
    anon_client.cookies.set("scam_shield_csrf", csrf2)
    reuse = anon_client.post("/api/auth/refresh", headers={"X-CSRF-Token": csrf2})
    assert reuse.status_code == 401
    assert reuse.json()["error"]["code"] == "SESSION_REVOKED"

    # Even the previously valid new_refresh is now revoked across the whole family!
    anon_client.cookies.set("scam_shield_refresh", new_refresh)
    anon_client.cookies.set("scam_shield_csrf", csrf2)
    after_reuse = anon_client.post("/api/auth/refresh", headers={"X-CSRF-Token": csrf2})
    assert after_reuse.status_code == 401

    # Re-login and test logout revocation (invalidates both refresh cookie and current access token)
    login_res = anon_client.post(
        "/api/auth/login",
        json={"email": "session@example.com", "password": "StrongPass#2026"},
    )
    assert login_res.status_code == 200
    access_live = login_res.json()["accessToken"]
    csrf_live = login_res.json()["csrfToken"]

    logout_res = anon_client.post(
        "/api/auth/logout",
        headers={"Authorization": f"Bearer {access_live}", "X-CSRF-Token": csrf_live},
    )
    assert logout_res.status_code == 200
    assert logout_res.json()["loggedOut"] is True

    # Revoked access token is immediately rejected via token_version check
    assert anon_client.get("/api/auth/me", headers={"Authorization": f"Bearer {access_live}"}).status_code == 401
