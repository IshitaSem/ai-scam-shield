"""Website & URL lexical analyzer + SSRF-safe HTTP/redirect inspector."""

from __future__ import annotations

import html
import ipaddress
import re
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import urljoin, urlparse

import httpx

from app.config import get_settings
from app.security.input_validation import defang_url
from app.security.ssrf_blocker import SSRFError, ValidatedTarget, validate_public_url

_SHORTENER_DOMAINS = {
    "bit.ly", "tinyurl.com", "t.co", "rb.gy", "is.gd", "cutt.ly",
    "shorturl.at", "ow.ly", "tiny.cc", "goo.gl", "buff.ly", "rebrand.ly",
}

_RISKY_TLDS = {
    ".tk", ".ml", ".ga", ".cf", ".gq", ".xyz", ".top", ".click",
    ".loan", ".work", ".cam", ".buzz", ".monster", ".icu", ".rest",
}

_DECEPTIVE_KEYWORDS = {
    "verify", "secure", "login", "signin", "account", "accounts", "update",
    "billing", "support", "wallet", "confirm", "unlock", "recover", "auth",
    "kyc", "parcel", "redeliver", "claim", "bonus", "banking", "webmail",
}

_PROTECTED_BRANDS: Dict[str, Tuple[str, ...]] = {
    "paypal": ("paypal.com", "paypal.co.uk"),
    "netflix": ("netflix.com",),
    "amazon": ("amazon.com", "amazon.co.uk", "amazon.in", "amazon.de", "amazon.ca"),
    "apple": ("apple.com", "icloud.com"),
    "microsoft": ("microsoft.com", "live.com", "outlook.com", "office.com"),
    "google": ("google.com", "accounts.google.com", "gmail.com"),
    "whatsapp": ("whatsapp.com",),
    "instagram": ("instagram.com",),
    "facebook": ("facebook.com", "fb.com"),
    "fedex": ("fedex.com",),
    "dhl": ("dhl.com",),
    "ups": ("ups.com",),
    "nhs": ("nhs.uk",),
    "sbi": ("onlinesbi.sbi", "sbi.co.in"),
    "hdfc": ("hdfcbank.com",),
    "icici": ("icicibank.com",),
    "binance": ("binance.com",),
    "coinbase": ("coinbase.com",),
}

_TITLE_RE = re.compile(r"<title[^>]*>(.*?)</title>", re.IGNORECASE | re.DOTALL)


def _levenshtein(a: str, b: str) -> int:
    if len(a) < len(b):
        return _levenshtein(b, a)
    if len(b) == 0:
        return len(a)
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a):
        curr = [i + 1]
        for j, cb in enumerate(b):
            cost = 0 if ca == cb else 1
            curr.append(min(curr[j] + 1, prev[j + 1] + 1, prev[j] + cost))
        prev = curr
    return prev[-1]


@dataclass
class LexicalURLAnalysis:
    normalized_url: str
    hostname: str
    score: int
    is_shortener: bool = False
    is_ip_host: bool = False
    is_punycode: bool = False
    impersonated_brand: Optional[str] = None
    reasons: List[str] = field(default_factory=list)
    signals: List[Dict[str, Any]] = field(default_factory=list)


@dataclass
class WebsiteInspectionResult:
    target: ValidatedTarget
    lexical: LexicalURLAnalysis
    http_verified: bool
    verification_status: str  # "verified" | "unverified"
    http_status: Optional[int]
    final_url: str
    redirect_count: int
    redirect_chain: List[str]
    cross_domain_redirect: bool
    page_title: Optional[str]
    fetch_error: Optional[str]
    ssrf_redirect_blocked: bool
    score: int
    scam_category: str
    confidence: float
    signals: List[Dict[str, Any]]
    defanged_urls: List[str]


def _is_official_domain(hostname: str, official_domains: Tuple[str, ...]) -> bool:
    return any(hostname == dom or hostname.endswith(f".{dom}") for dom in official_domains)


def analyze_url_lexically(raw_url: str) -> LexicalURLAnalysis:
    """Inspect URL syntax, TLD, punycode, subdomains, shorteners, and brand impersonation."""
    cleaned = raw_url.strip()
    if not cleaned.lower().startswith(("http://", "https://")):
        cleaned = f"https://{cleaned}"
    parsed = urlparse(cleaned)
    hostname = (parsed.hostname or "").lower().rstrip(".")
    path_and_query = f"{parsed.path or ''}?{parsed.query or ''}".lower()

    score = 0
    reasons: List[str] = []
    signals: List[Dict[str, Any]] = []
    is_shortener = False
    is_ip_host = False
    is_punycode = False
    impersonated_brand: Optional[str] = None

    # 1. HTTP vs HTTPS
    if parsed.scheme.lower() == "http":
        score += 18
        msg = "Uses unencrypted HTTP instead of HTTPS"
        reasons.append(msg)
        signals.append({
            "id": "no_https",
            "icon": "alert",
            "title": "Unencrypted connection (HTTP)",
            "description": msg,
            "severity": "medium",
        })

    # 2. IP-based public URL
    try:
        ipaddress.ip_address(hostname)
        is_ip_host = True
        score += 48
        msg = "Uses a raw IP address instead of a registered domain name"
        reasons.append(msg)
        signals.append({
            "id": "ip_literal_url",
            "icon": "globe",
            "title": "IP-based website address",
            "description": msg,
            "severity": "high",
        })
    except ValueError:
        pass

    # 3. Punycode / IDN homograph risk
    if "xn--" in hostname:
        is_punycode = True
        score += 42
        msg = "Contains Punycode (xn--) characters often used in homograph lookalike attacks"
        reasons.append(msg)
        signals.append({
            "id": "punycode_homograph",
            "icon": "link",
            "title": "Internationalized lookalike domain",
            "description": msg,
            "severity": "high",
        })

    # 4. URL shortener
    if hostname in _SHORTENER_DOMAINS or any(hostname.endswith(f".{s}") for s in _SHORTENER_DOMAINS):
        is_shortener = True
        score += 36
        msg = f"URL shortener ({hostname}) conceals the final website destination"
        reasons.append(msg)
        signals.append({
            "id": "url_shortener",
            "icon": "link",
            "title": "Link shortener obscures target",
            "description": msg,
            "severity": "medium",
        })

    # 5. Risky TLD
    if any(hostname.endswith(tld) for tld in _RISKY_TLDS):
        score += 24
        msg = "Uses a top-level domain frequently abused in phishing campaigns"
        reasons.append(msg)
        signals.append({
            "id": "risky_tld",
            "icon": "globe",
            "title": "High-risk domain extension",
            "description": msg,
            "severity": "medium",
        })

    # 6. Subdomain depth & hyphen clutter
    labels = [lbl for lbl in hostname.split(".") if lbl]
    if len(labels) >= 4 and not is_ip_host:
        score += 22
        msg = f"Contains {len(labels)} domain levels, a pattern often used to mask the true host"
        reasons.append(msg)
        signals.append({
            "id": "deep_subdomains",
            "icon": "link",
            "title": "Excessive subdomain nesting",
            "description": msg,
            "severity": "medium",
        })

    # 7. Brand impersonation & typosquatting
    if not is_ip_host:
        domain_core = labels[-2] if len(labels) >= 2 else hostname
        domain_tokens = re.split(r"[-.]", hostname)
        for brand, official_domains in _PROTECTED_BRANDS.items():
            if _is_official_domain(hostname, official_domains):
                continue
            if brand in hostname:
                impersonated_brand = brand
                score += 54
                msg = f"Contains '{brand}' in domain '{hostname}' outside official {official_domains[0]}"
                reasons.append(msg)
                signals.append({
                    "id": "brand_impersonation",
                    "icon": "alert",
                    "title": f"Potential {brand.title()} impersonation",
                    "description": msg,
                    "severity": "high",
                })
                break
            # Check edit distance on tokens >= 4 chars (or leetspeak normalization)
            normalized_core = domain_core.replace("0", "o").replace("1", "l").replace("3", "e").replace("5", "s")
            if len(brand) >= 5 and (_levenshtein(normalized_core, brand) == 1 or any(_levenshtein(tok, brand) == 1 for tok in domain_tokens if len(tok) >= 4)):
                impersonated_brand = brand
                score += 52
                msg = f"Domain closely resembles '{brand}' (typosquatting pattern)"
                reasons.append(msg)
                signals.append({
                    "id": "typosquatting",
                    "icon": "link",
                    "title": "Lookalike typosquatted domain",
                    "description": msg,
                    "severity": "high",
                })
                break

    # 8. Stacked deceptive security/account keywords in domain
    matched_kw = [kw for kw in _DECEPTIVE_KEYWORDS if kw in hostname]
    if len(matched_kw) >= 2 and impersonated_brand is None:
        score += 48
        kw_list = ", ".join(matched_kw[:3])
        msg = f"Stacks trust/login words ({kw_list}) inside an unverified domain"
        reasons.append(msg)
        signals.append({
            "id": "deceptive_keywords",
            "icon": "link",
            "title": "Lookalike security domain",
            "description": msg,
            "severity": "high",
        })
    elif len(matched_kw) == 1 and any(k in path_and_query for k in ("login", "verify", "otp", "password", "wallet")):
        score += 22
        msg = "Combines trust terms in hostname with credential collection paths"
        reasons.append(msg)
        signals.append({
            "id": "credential_path",
            "icon": "card",
            "title": "Credential entry path pattern",
            "description": msg,
            "severity": "medium",
        })

    if len(cleaned) > 100:
        score += 10
        reasons.append("Unusually long URL path/query string")

    return LexicalURLAnalysis(
        normalized_url=cleaned,
        hostname=hostname,
        score=min(96, score),
        is_shortener=is_shortener,
        is_ip_host=is_ip_host,
        is_punycode=is_punycode,
        impersonated_brand=impersonated_brand,
        reasons=reasons,
        signals=signals,
    )


async def inspect_website_async(
    raw_url: str,
    http_client: Optional[httpx.AsyncClient] = None,
) -> WebsiteInspectionResult:
    """Validate URL for SSRF, perform lexical checks, and safely inspect live HTTP metadata."""
    settings = get_settings()
    target = validate_public_url(raw_url, max_length=settings.max_url_length)
    lexical = analyze_url_lexically(target.normalized_url)

    redirect_chain: List[str] = [target.normalized_url]
    current_url = target.normalized_url
    current_host = target.hostname
    http_verified = False
    http_status: Optional[int] = None
    page_title: Optional[str] = None
    fetch_error: Optional[str] = None
    cross_domain_redirect = False
    ssrf_redirect_blocked = False

    timeout = httpx.Timeout(settings.url_fetch_timeout_ms / 1000.0)
    headers = {
        "User-Agent": "AIScamShield-Inspector/1.0 (+safety-check; no-js)",
        "Accept": "text/html,application/xhtml+xml;q=0.9,*/*;q=0.1",
    }

    owns_client = http_client is None
    client = http_client or httpx.AsyncClient(
        timeout=timeout,
        follow_redirects=False,
        verify=True,
    )

    try:
        # Check DNS resolution before making network call unless test client is injected
        if owns_client and not target.dns_resolved:
            fetch_error = "Domain DNS could not be resolved."
        else:
            hop_target = target
            for hop in range(settings.url_max_redirects + 1):
                if hop > 0:
                    # Re-validate DNS and IP on every hop (SSRF & rebinding safeguard)
                    hop_target = validate_public_url(current_url, max_length=settings.max_url_length)
                    if owns_client and not hop_target.dns_resolved:
                        fetch_error = "Redirect target DNS could not be resolved."
                        break

                request_url = current_url
                req_headers = dict(headers)
                req_extensions: Dict[str, Any] = {}

                # Pin validated IP directly to mitigate DNS rebinding during live requests
                if owns_client and hop_target.resolved_ips:
                    pinned_ip = hop_target.resolved_ips[0]
                    ip_netloc = f"[{pinned_ip}]" if ":" in pinned_ip else pinned_ip
                    parsed_cur = urlparse(current_url)
                    req_headers["Host"] = parsed_cur.netloc
                    default_port = 443 if hop_target.scheme == "https" else 80
                    port_suffix = f":{hop_target.port}" if hop_target.port != default_port else ""
                    path_part = parsed_cur.path or "/"
                    query_part = f"?{parsed_cur.query}" if parsed_cur.query else ""
                    request_url = f"{hop_target.scheme}://{ip_netloc}{port_suffix}{path_part}{query_part}"
                    if hop_target.scheme == "https":
                        req_extensions["sni_hostname"] = hop_target.ascii_hostname

                async with client.stream(
                    "GET",
                    request_url,
                    headers=req_headers,
                    extensions=req_extensions or None,
                ) as resp:
                    http_status = resp.status_code

                    if resp.status_code in (301, 302, 303, 307, 308):
                        location = resp.headers.get("location")
                        if not location:
                            fetch_error = "Redirect response missing Location header."
                            break
                        next_url = urljoin(current_url, location)
                        try:
                            next_target = validate_public_url(next_url, max_length=settings.max_url_length)
                        except SSRFError as exc:
                            ssrf_redirect_blocked = True
                            fetch_error = f"Unsafe redirect blocked: {exc.message}"
                            break

                        if next_target.hostname != current_host:
                            cross_domain_redirect = True
                        current_url = next_target.normalized_url
                        current_host = next_target.hostname
                        redirect_chain.append(current_url)
                        if hop == settings.url_max_redirects:
                            fetch_error = f"Exceeded maximum redirect limit ({settings.url_max_redirects})."
                            break
                        continue

                    # Non-redirect response: read bounded slice only
                    chunks: List[bytes] = []
                    bytes_read = 0
                    async for chunk in resp.aiter_bytes():
                        chunks.append(chunk)
                        bytes_read += len(chunk)
                        if bytes_read >= settings.url_max_body_bytes:
                            break
                    raw_body = b"".join(chunks)[:settings.url_max_body_bytes]
                    content_type = resp.headers.get("content-type", "").lower()
                    if "html" in content_type or b"<title" in raw_body[:4096].lower():
                        decoded = raw_body.decode("utf-8", errors="ignore")
                        match = _TITLE_RE.search(decoded)
                        if match:
                            title_clean = re.sub(r"\s+", " ", html.unescape(match.group(1))).strip()
                            if title_clean:
                                page_title = title_clean[:140]

                    if 200 <= resp.status_code < 400:
                        http_verified = True
                    else:
                        fetch_error = f"Website returned HTTP {resp.status_code}."
                    break
    except SSRFError:
        raise
    except httpx.TimeoutException:
        fetch_error = "Website timed out during safe inspection."
    except httpx.HTTPError:
        fetch_error = "Unable to safely connect to website over HTTP/HTTPS."
    finally:
        if owns_client:
            await client.aclose()

    # Combine lexical + live HTTP findings
    signals = list(lexical.signals)
    score = lexical.score

    if ssrf_redirect_blocked:
        score = max(score, 85)
        signals.append({
            "id": "ssrf_redirect_blocked",
            "icon": "alert",
            "title": "Blocked redirect to private/internal address",
            "description": "Website attempted to redirect toward an internal or restricted IP range",
            "severity": "high",
        })

    if cross_domain_redirect:
        # Also run lexical checks against the final redirect destination
        dest_lexical = analyze_url_lexically(current_url)
        score = max(score + 22, dest_lexical.score + 16)
        existing_ids = {s["id"] for s in signals}
        for sig in dest_lexical.signals:
            if sig["id"] not in existing_ids:
                signals.append(sig)
                existing_ids.add(sig["id"])
        signals.append({
            "id": "cross_domain_redirect",
            "icon": "link",
            "title": "Redirects to a different domain",
            "description": f"Final destination ({current_host}) differs from submitted domain ({target.hostname})",
            "severity": "medium",
        })

    if current_url.startswith("http://") and not target.normalized_url.startswith("http://"):
        score = max(score, score + 18)

    if not http_verified:
        signals.append({
            "id": "unverified_website",
            "icon": "alert",
            "title": "Website could not be verified",
            "description": fetch_error or "Live verification could not complete; safety cannot be confirmed.",
            "severity": "medium",
        })

    # Check page title brand impersonation if fetched
    if page_title and not lexical.impersonated_brand:
        lowered_title = page_title.lower()
        for brand, official_domains in _PROTECTED_BRANDS.items():
            if brand in lowered_title and not _is_official_domain(current_host, official_domains):
                score = max(score, 78)
                signals.append({
                    "id": "title_brand_mismatch",
                    "icon": "alert",
                    "title": f"Page title references {brand.title()}",
                    "description": f"Page title mentions '{brand.title()}' on an unofficial domain ({current_host})",
                    "severity": "high",
                })
                break

    verification_status = "verified" if http_verified and not ssrf_redirect_blocked else "unverified"

    # Unverified websites MUST NEVER score as SAFE (< 30)
    if verification_status == "unverified":
        score = max(score, 44)
    elif score == 0:
        score = 8
        signals.append({
            "id": "https_reachable_clean",
            "icon": "check",
            "title": "HTTPS reachable with no phishing patterns",
            "description": "Domain resolved safely and responded over HTTPS with no lexical scam triggers",
            "severity": "low",
        })

    score = min(98, score)
    if score >= 70:
        scam_category = "phishing_credential" if (lexical.impersonated_brand or "verify" in target.hostname or "login" in target.hostname) else "malware_redirect"
        confidence = 0.88 if http_verified else 0.80
    elif verification_status == "unverified":
        scam_category = "uncertain"
        confidence = 0.48
    elif score >= 30:
        scam_category = "uncertain"
        confidence = 0.65
    else:
        scam_category = "none_detected"
        confidence = 0.82

    defanged_urls = [defang_url(u) for u in dict.fromkeys(redirect_chain)]

    return WebsiteInspectionResult(
        target=target,
        lexical=lexical,
        http_verified=http_verified,
        verification_status=verification_status,
        http_status=http_status,
        final_url=current_url,
        redirect_count=max(0, len(redirect_chain) - 1),
        redirect_chain=redirect_chain,
        cross_domain_redirect=cross_domain_redirect,
        page_title=page_title,
        fetch_error=fetch_error,
        ssrf_redirect_blocked=ssrf_redirect_blocked,
        score=score,
        scam_category=scam_category,
        confidence=confidence,
        signals=signals,
        defanged_urls=defanged_urls,
    )
