"""Unit tests for website lexical checks, live inspection, redirects, and unverified handling."""

from __future__ import annotations

import httpx
import pytest

from app.security.ssrf_blocker import SSRFError
from app.services.url_inspector import analyze_url_lexically, inspect_website_async
from tests.conftest import build_mock_http_client, mock_public_dns


def test_lexical_flags_brand_impersonation_and_typosquatting():
    lex1 = analyze_url_lexically("https://netflix-support.co/billing")
    assert lex1.impersonated_brand == "netflix"
    assert lex1.score >= 50

    lex2 = analyze_url_lexically("https://paypa1-security.xyz/login")
    assert lex2.score >= 60

    lex3 = analyze_url_lexically("https://accounts-verify-secure.net/login")
    assert lex3.score >= 45


def test_lexical_recognizes_official_domain():
    lex = analyze_url_lexically("https://www.nhs.uk/conditions")
    assert lex.impersonated_brand is None
    assert lex.score == 0


@pytest.mark.asyncio
async def test_verified_safe_https_website(monkeypatch):
    mock_public_dns(monkeypatch, "93.184.216.34")
    mock_client = build_mock_http_client(
        lambda _req: httpx.Response(200, headers={"content-type": "text/html"}, text="<html><title>NHS Official</title></html>")
    )
    async with mock_client:
        res = await inspect_website_async("https://www.nhs.uk", http_client=mock_client)
    assert res.http_verified is True
    assert res.verification_status == "verified"
    assert res.score < 30
    assert res.page_title == "NHS Official"


@pytest.mark.asyncio
async def test_unreachable_website_is_unverified_and_never_safe(monkeypatch):
    mock_public_dns(monkeypatch, "93.184.216.34")

    def _fail(_req: httpx.Request) -> httpx.Response:
        raise httpx.ConnectTimeout("timed out")

    mock_client = build_mock_http_client(_fail)
    async with mock_client:
        res = await inspect_website_async("https://obscure-unknown-domain.example", http_client=mock_client)

    assert res.http_verified is False
    assert res.verification_status == "unverified"
    assert res.score >= 30  # Must NEVER be < 30 (SAFE)


@pytest.mark.asyncio
async def test_http_500_website_is_unverified(monkeypatch):
    mock_public_dns(monkeypatch, "93.184.216.34")
    mock_client = build_mock_http_client(lambda _req: httpx.Response(503, text="Unavailable"))
    async with mock_client:
        res = await inspect_website_async("https://example.org", http_client=mock_client)
    assert res.verification_status == "unverified"
    assert res.score >= 30


@pytest.mark.asyncio
async def test_redirect_to_internal_metadata_ip_is_blocked(monkeypatch):
    mock_public_dns(monkeypatch, "93.184.216.34")
    visited: list[str] = []

    def _handler(req: httpx.Request) -> httpx.Response:
        visited.append(str(req.url))
        return httpx.Response(302, headers={"Location": "http://169.254.169.254/latest/meta-data/"})

    mock_client = build_mock_http_client(_handler)
    async with mock_client:
        res = await inspect_website_async("https://public-redirector.example", http_client=mock_client)

    assert res.ssrf_redirect_blocked is True
    assert res.http_verified is False
    assert res.score >= 80
    assert len(visited) == 1
    assert "169.254.169.254" not in visited[0]


@pytest.mark.asyncio
async def test_cross_domain_redirect_validation(monkeypatch):
    mock_public_dns(monkeypatch, "93.184.216.34")

    def _handler(req: httpx.Request) -> httpx.Response:
        if req.url.host == "bit.ly":
            return httpx.Response(302, headers={"Location": "https://login-verify-account.xyz/auth"})
        return httpx.Response(200, headers={"content-type": "text/html"}, text="<title>Verify Account</title>")

    mock_client = build_mock_http_client(_handler)
    async with mock_client:
        res = await inspect_website_async("https://bit.ly/3abc", http_client=mock_client)

    assert res.redirect_count == 1
    assert res.cross_domain_redirect is True
    assert res.score >= 70


@pytest.mark.asyncio
async def test_direct_private_ip_raises_ssrf_error():
    with pytest.raises(SSRFError):
        await inspect_website_async("http://127.0.0.1:8080/admin")
