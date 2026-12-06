"""Security tests: SSRF protection, DNS rebinding, CSV formula injection, PII redaction, rate limit."""

from __future__ import annotations

import socket

import pytest
from fastapi.testclient import TestClient

from app.security.input_validation import defang_url, redact_sensitive_text
from app.security.rate_limiter import rate_limiter
from app.security.ssrf_blocker import SSRFError, validate_public_url
from app.services.export_service import sanitize_csv_cell


@pytest.mark.parametrize(
    "blocked_url",
    [
        "http://localhost/admin",
        "http://127.0.0.1:8000/api/health",
        "http://[::1]/secret",
        "http://[::ffff:127.0.0.1]/secret",
        "http://10.0.0.1/internal",
        "http://172.16.5.4/internal",
        "http://192.168.1.1/router",
        "http://169.254.169.254/latest/meta-data/",
        "http://metadata.google.internal/computeMetadata/v1/",
        "http://100.64.0.1/cgnat",
        "http://0.0.0.0/",
        "http://myservice.local/api",
        "file:///etc/passwd",
        "javascript:alert(1)",
        "data:text/html,<script>alert(1)</script>",
        "ftp://example.com/file",
        "https://user:pass@example.com/",
        "https://example.com:22/",
    ],
)
def test_ssrf_blocker_rejects_unsafe_targets(blocked_url: str):
    with pytest.raises(SSRFError):
        validate_public_url(blocked_url)


def test_ssrf_blocker_rejects_dns_resolving_to_private_ip(monkeypatch):
    def _evil_dns(host: str, port: int, *args, **kwargs):
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("127.0.0.1", port))]

    monkeypatch.setattr("app.security.ssrf_blocker.socket.getaddrinfo", _evil_dns)
    with pytest.raises(SSRFError):
        validate_public_url("https://rebind-attack.example.com")


def test_csv_formula_injection_neutralized():
    assert sanitize_csv_cell("=CMD('calc')") == "'=CMD('calc')"
    assert sanitize_csv_cell("+1+1") == "'+1+1"
    assert sanitize_csv_cell("-2+3") == "'-2+3"
    assert sanitize_csv_cell("@SUM(A1:A2)") == "'@SUM(A1:A2)"
    assert sanitize_csv_cell("  =HYPERLINK()") == "'  =HYPERLINK()"
    assert sanitize_csv_cell("normal-domain.com") == "normal-domain.com"


def test_pii_redaction_and_url_defanging():
    text = "My OTP is 849201, card 4111 2222 3333 4444, phone +91 9876543210"
    redacted = redact_sensitive_text(text)
    assert "849201" not in redacted
    assert "4111" not in redacted
    assert "9876543210" not in redacted
    assert defang_url("https://evil-phish.net/login") == "hxxps://evil-phish[.]net/login"


def test_rate_limiter_returns_429(client: TestClient):
    rate_limiter.configure(2)
    rate_limiter.reset()

    r1 = client.post("/api/scans/message", json={"content": "Meeting at 4pm tomorrow in main hall"})
    r2 = client.post("/api/scans/message", json={"content": "Lunch break moved to 1pm today"})
    r3 = client.post("/api/scans/message", json={"content": "Third request should hit rate limit"})

    assert r1.status_code == 200
    assert r2.status_code == 200
    assert r3.status_code == 429
    assert r3.json()["error"]["code"] == "RATE_LIMITED"
    assert "Retry-After" in r3.headers
