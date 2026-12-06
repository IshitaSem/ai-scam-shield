"""API endpoint integration tests for message, website, and email scanning."""

from __future__ import annotations

import json

import httpx
from fastapi.testclient import TestClient
from sqlalchemy import select

from app.api.deps import get_risk_engine
from app.main import app
from app.models import Scan
from app.services.risk_engine import HybridRiskEngine
from tests.conftest import FakeGeminiResponse, build_mock_http_client, make_mock_ai_engine, mock_public_dns


def test_post_message_scan_empty_and_length_validation(client: TestClient):
    assert client.post("/api/scans/message", json={"content": ""}).status_code == 400
    assert client.post("/api/scans/message", json={"content": "   "}).status_code == 400
    assert client.post("/api/scans/message", json={"content": "hi"}).status_code == 400
    assert client.post("/api/scans/message", json={"content": "a" * 5001}).status_code == 400

    # Exact max boundary (5000) succeeds
    ok = client.post("/api/scans/message", json={"content": "Hello team " + ("x" * 4989)})
    assert ok.status_code == 200


def test_post_message_scan_persists_redacted_preview_only(client: TestClient, isolated_db):
    secret_body = "URGENT bank KYC suspended! Share OTP 998877 and card 4111 2222 3333 4444 at http://bit.ly/kyc"
    res = client.post("/api/scans/message", json={"content": secret_body})
    assert res.status_code == 200
    data = res.json()

    assert data["riskLevel"] == "HIGH RISK"
    assert data["riskScore"] >= 70
    assert data["aiStatus"] == "unavailable"
    assert data["analysisMode"] == "rule_based_only"
    assert data["isDemo"] is False
    assert "998877" not in data["sourcePreview"]
    assert "4111" not in data["sourcePreview"]

    with isolated_db() as session:
        row = session.execute(select(Scan).where(Scan.id == data["id"])).scalar_one()
        assert row.is_demo is False
        assert len(row.content_hash) == 64
        assert "998877" not in row.source_preview
        assert "4111" not in row.source_preview


def test_post_website_scan_blocks_ssrf_and_handles_unverified(client: TestClient, monkeypatch):
    # SSRF attempts rejected at API level
    ssrf1 = client.post("/api/scans/website", json={"url": "http://127.0.0.1:8000/api/health"})
    assert ssrf1.status_code == 400
    assert ssrf1.json()["error"]["code"] == "SSRF_BLOCKED"

    ssrf2 = client.post("/api/scans/website", json={"url": "http://169.254.169.254/latest/meta-data"})
    assert ssrf2.status_code == 400

    ssrf3 = client.post("/api/scans/website", json={"url": "javascript:alert(1)"})
    assert ssrf3.status_code == 400

    # Max length validation
    too_long = client.post("/api/scans/website", json={"url": "https://example.com/" + ("a" * 2040)})
    assert too_long.status_code == 400

    # Unreachable website returns 200 with verificationStatus=unverified and NEVER SAFE
    mock_public_dns(monkeypatch, "93.184.216.34")
    offline_client = build_mock_http_client(lambda _r: (_ for _ in ()).throw(httpx.ConnectError("offline")))
    monkeypatch.setattr(
        "app.services.url_inspector.httpx.AsyncClient",
        lambda **_kw: offline_client,
    )
    unverified_res = client.post("/api/scans/website", json={"url": "https://some-unreachable-site.example"})
    assert unverified_res.status_code == 200
    body = unverified_res.json()
    assert body["verificationStatus"] == "unverified"
    assert body["riskLevel"] != "SAFE"
    assert body["riskScore"] >= 30


def test_post_email_scan_with_mocked_gemini_and_validation(client: TestClient):
    assert client.post("/api/scans/email", json={"content": ""}).status_code == 400
    assert client.post("/api/scans/email", json={"content": "short"}).status_code == 400
    assert client.post("/api/scans/email", json={"content": "a" * 10001}).status_code == 400

    payload = {
        "riskScore": 92,
        "riskLevel": "HIGH RISK",
        "confidence": 0.95,
        "scamCategory": "payment_billing_fraud",
        "headline": "Billing impersonation email detected",
        "explanation": "Spoofs Netflix billing support from an unofficial .co domain.",
        "signals": [
            {"icon": "mail", "title": "Spoofed domain", "description": "Uses netflix-support.co", "severity": "high"}
        ],
        "recommendationSummary": "Delete the email and check your billing directly in the Netflix app.",
        "actionSteps": ["Do not click any billing links."],
    }
    mock_ai = make_mock_ai_engine(responder=lambda **_kw: FakeGeminiResponse(json.dumps(payload)))
    app.dependency_overrides[get_risk_engine] = lambda: HybridRiskEngine(ai_engine=mock_ai)
    try:
        res = client.post(
            "/api/scans/email",
            json={
                "content": (
                    "From: Netflix Billing <billing@netflix-support.co>\n"
                    "Subject: Payment declined\n\n"
                    "Update your payment card within 24 hours at https://netflix-support.co/login"
                )
            },
        )
    finally:
        app.dependency_overrides.pop(get_risk_engine, None)

    assert res.status_code == 200
    data = res.json()
    assert data["type"] == "email"
    assert data["riskLevel"] == "HIGH RISK"
    assert data["aiStatus"] == "available"
    assert data["analysisMode"] == "hybrid_ai"
    assert data["technicalMetadata"]["displayNameSpoofed"] is True


def test_post_message_scan_falls_back_cleanly_when_gemini_fails(client: TestClient):
    from google.genai import errors as genai_errors

    def _boom(**_kw):
        raise genai_errors.APIError(code=503, response_json={"error": {"message": "Upstream down"}})

    mock_ai = make_mock_ai_engine(responder=_boom)
    app.dependency_overrides[get_risk_engine] = lambda: HybridRiskEngine(ai_engine=mock_ai)
    try:
        res = client.post(
            "/api/scans/message",
            json={"content": "URGENT bank KYC blocked! Send OTP 112233 at http://bit.ly/bank"},
        )
    finally:
        app.dependency_overrides.pop(get_risk_engine, None)

    assert res.status_code == 200
    data = res.json()
    assert data["aiStatus"] == "failed"
    assert data["analysisMode"] == "rule_based_only"
    assert "gemini_ai" not in data["analysisStages"]
    assert data["riskLevel"] == "HIGH RISK"
    assert "rule-based" in data["explanation"].lower()

