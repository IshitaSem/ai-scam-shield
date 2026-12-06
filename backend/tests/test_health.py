"""Startup, root endpoint, and health endpoint tests."""

from __future__ import annotations

from fastapi.testclient import TestClient


def test_root_endpoint(client: TestClient):
    res = client.get("/")
    assert res.status_code == 200
    data = res.json()
    assert data["service"] == "AI Scam Shield API"
    assert data["health"] == "/api/health"


def test_health_endpoint_without_gemini_key(client: TestClient):
    res = client.get("/api/health")
    assert res.status_code == 200
    data = res.json()
    assert data["status"] == "ok"
    assert data["database"] == "connected"
    assert data["aiProvider"] == "gemini"
    assert data["aiModel"] == "gemini-2.5-flash"
    assert data["aiStatus"] == "unavailable"
    assert data["demoMode"] is True
    assert "X-Request-ID" in res.headers
    assert res.headers.get("X-Content-Type-Options") == "nosniff"


def test_health_endpoint_v1_alias_and_configured_ai(client: TestClient, monkeypatch):
    monkeypatch.setenv("AI_API_KEY", "dummy-configured-key")
    from app.config import get_settings
    get_settings.cache_clear()

    res = client.get("/api/v1/health")
    assert res.status_code == 200
    data = res.json()
    assert data["aiStatus"] == "available"
