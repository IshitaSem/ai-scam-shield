"""Strict SSRF protection, DNS resolution validation, and URL scheme filtering."""

from __future__ import annotations

import ipaddress
import re
import socket
from dataclasses import dataclass
from typing import List, Optional, Tuple
from urllib.parse import urlparse


ALLOWED_SCHEMES = {"http", "https"}
_NON_CANONICAL_NUMERIC_HOST_RE = re.compile(
    r"^(?:0x[0-9a-f]+|0[0-7]+|\d+)(?:\.(?:0x[0-9a-f]+|0[0-7]+|\d+))*$",
    re.IGNORECASE,
)
BLOCKED_HOSTNAMES = {
    "localhost",
    "localhost.localdomain",
    "ip6-localhost",
    "ip6-loopback",
    "metadata.google.internal",
    "metadata",
    "169.254.169.254",
    "100.100.100.200",
}
BLOCKED_SUFFIXES = (".localhost", ".local", ".internal", ".arpa")

# Explicit CGNAT (100.64.0.0/10), NAT64, benchmark, and current-network ranges
EXTRA_BLOCKED_NETWORKS = (
    ipaddress.ip_network("0.0.0.0/8"),
    ipaddress.ip_network("100.64.0.0/10"),
    ipaddress.ip_network("169.254.0.0/16"),
    ipaddress.ip_network("192.0.0.0/24"),
    ipaddress.ip_network("192.0.2.0/24"),
    ipaddress.ip_network("198.18.0.0/15"),
    ipaddress.ip_network("198.51.100.0/24"),
    ipaddress.ip_network("203.0.113.0/24"),
    ipaddress.ip_network("224.0.0.0/4"),
    ipaddress.ip_network("240.0.0.0/4"),
    ipaddress.ip_network("::1/128"),
    ipaddress.ip_network("fc00::/7"),
    ipaddress.ip_network("fe80::/10"),
    ipaddress.ip_network("ff00::/8"),
)


class SSRFError(ValueError):
    """Raised when a URL violates SSRF, scheme, or hostname safety policy."""

    def __init__(self, message: str, code: str = "SSRF_BLOCKED") -> None:
        super().__init__(message)
        self.message = message
        self.code = code


@dataclass(frozen=True)
class ValidatedTarget:
    """Result of validating and DNS-resolving an outbound HTTP(S) target."""

    normalized_url: str
    scheme: str
    hostname: str
    ascii_hostname: str
    port: int
    resolved_ips: Tuple[str, ...]
    dns_resolved: bool


def is_forbidden_ip(ip_str: str) -> bool:
    """Return True if IP address is private, loopback, link-local, reserved, or non-routable."""
    try:
        ip_obj = ipaddress.ip_address(ip_str)
    except ValueError:
        return True

    # Unmap IPv4-mapped IPv6 addresses (e.g., ::ffff:127.0.0.1)
    if isinstance(ip_obj, ipaddress.IPv6Address) and ip_obj.ipv4_mapped is not None:
        ip_obj = ip_obj.ipv4_mapped

    if (
        ip_obj.is_private
        or ip_obj.is_loopback
        or ip_obj.is_link_local
        or ip_obj.is_multicast
        or ip_obj.is_reserved
        or ip_obj.is_unspecified
        or not ip_obj.is_global
    ):
        return True

    for network in EXTRA_BLOCKED_NETWORKS:
        if ip_obj.version == network.version and ip_obj in network:
            return True

    return False


def _strip_ipv6_brackets(host: str) -> str:
    if host.startswith("[") and host.endswith("]"):
        return host[1:-1]
    return host


def normalize_and_validate_url_syntax(raw_url: str, max_length: int = 2048) -> Tuple[str, str, str, int]:
    """Validate URL syntax, enforce HTTP/HTTPS only, and block local/internal hostnames."""
    if raw_url is None:
        raise SSRFError("URL cannot be empty.", code="INVALID_URL")

    cleaned = raw_url.strip()
    if not cleaned:
        raise SSRFError("Please enter a website URL to inspect.", code="INVALID_URL")
    if len(cleaned) > max_length:
        raise SSRFError(f"URL exceeds maximum length of {max_length} characters.", code="INVALID_URL")
    if any(ord(ch) < 32 or ord(ch) == 127 or ch.isspace() for ch in cleaned) or "\\" in cleaned:
        raise SSRFError("URL contains invalid whitespace, backslash, or control characters.", code="INVALID_URL")

    # Reject explicit non-http/https schemes immediately
    lowered = cleaned.lower()
    if "://" in lowered:
        scheme_part = lowered.split("://", 1)[0]
        if scheme_part not in ALLOWED_SCHEMES:
            raise SSRFError(
                f"Unsupported URL scheme '{scheme_part}'. Only http and https are allowed.",
                code="UNSUPPORTED_SCHEME",
            )
    elif ":" in lowered.split("/", 1)[0]:
        # Catch scheme-like payloads such as javascript:alert(1), data:text/html, file:/etc/passwd
        prefix = lowered.split(":", 1)[0]
        if prefix.isalpha() and prefix not in ALLOWED_SCHEMES:
            raise SSRFError(
                f"Unsupported URL scheme '{prefix}'. Only http and https are allowed.",
                code="UNSUPPORTED_SCHEME",
            )
        if not lowered.startswith("http"):
            # Could be host:port; prepend https:// carefully below only if valid port
            if not lowered.split(":", 1)[1].split("/", 1)[0].isdigit():
                raise SSRFError("Invalid URL format or unsupported scheme.", code="INVALID_URL")
            cleaned = f"https://{cleaned}"
    else:
        cleaned = f"https://{cleaned}"

    parsed = urlparse(cleaned)
    scheme = parsed.scheme.lower()
    if scheme not in ALLOWED_SCHEMES:
        raise SSRFError("Only http and https URLs are permitted.", code="UNSUPPORTED_SCHEME")

    if not parsed.netloc or not parsed.hostname:
        raise SSRFError("URL must include a valid domain name or host.", code="INVALID_URL")

    if parsed.username is not None or parsed.password is not None:
        raise SSRFError("URLs containing embedded credentials are blocked for security.", code="INVALID_URL")

    hostname = _strip_ipv6_brackets(parsed.hostname.strip().rstrip(".").lower())
    if not hostname:
        raise SSRFError("URL hostname is empty.", code="INVALID_URL")

    if hostname in BLOCKED_HOSTNAMES or any(hostname.endswith(sfx) for sfx in BLOCKED_SUFFIXES):
        raise SSRFError("Local, private, and internal hostnames are blocked.", code="SSRF_BLOCKED")

    try:
        ascii_hostname = hostname.encode("idna").decode("ascii")
    except UnicodeError as exc:
        raise SSRFError("Hostname contains invalid internationalized characters.", code="INVALID_URL") from exc

    # Check literal IP addresses before DNS lookup
    try:
        ipaddress.ip_address(ascii_hostname)
        if is_forbidden_ip(ascii_hostname):
            raise SSRFError("Private, loopback, link-local, and reserved IP addresses are blocked.", code="SSRF_BLOCKED")
    except ValueError:
        if _NON_CANONICAL_NUMERIC_HOST_RE.match(ascii_hostname):
            raise SSRFError("Non-standard numeric or octal/hex IPv4 hostnames are blocked.", code="SSRF_BLOCKED")
        # Not an IP literal -> require at least one dot for public domain names
        if "." not in ascii_hostname:
            raise SSRFError("URL must contain a valid public domain name.", code="INVALID_URL")

    try:
        port = parsed.port or (443 if scheme == "https" else 80)
    except ValueError as exc:
        raise SSRFError("Invalid port number in URL.", code="INVALID_URL") from exc

    if port not in (80, 443, 8080, 8443):
        # Allow standard HTTP/HTTPS web ports only to prevent internal service probing
        raise SSRFError(f"Port {port} is restricted; only standard web ports (80, 443, 8080, 8443) are allowed.", code="SSRF_BLOCKED")

    return cleaned, scheme, hostname, port


def resolve_and_validate_host(ascii_hostname: str, port: int) -> List[str]:
    """Resolve hostname via DNS and verify every resolved IP is globally routable."""
    # If IP literal, check directly
    try:
        ipaddress.ip_address(ascii_hostname)
        if is_forbidden_ip(ascii_hostname):
            raise SSRFError("Target IP belongs to a blocked internal/private range.", code="SSRF_BLOCKED")
        return [ascii_hostname]
    except ValueError:
        pass

    try:
        addr_info = socket.getaddrinfo(ascii_hostname, port, type=socket.SOCK_STREAM)
    except socket.gaierror:
        return []

    ips: List[str] = []
    for _family, _socktype, _proto, _canonname, sockaddr in addr_info:
        ip_str = sockaddr[0]
        # Strip IPv6 scope ID if present (e.g., fe80::1%eth0)
        if "%" in ip_str:
            ip_str = ip_str.split("%", 1)[0]
        if is_forbidden_ip(ip_str):
            raise SSRFError(
                "Target domain resolves to a private, loopback, link-local, or reserved IP address.",
                code="SSRF_BLOCKED",
            )
        if ip_str not in ips:
            ips.append(ip_str)
    return ips


def validate_public_url(raw_url: str, max_length: int = 2048) -> ValidatedTarget:
    """Validate URL syntax, enforce SSRF policy, and resolve DNS safely."""
    normalized_url, scheme, hostname, port = normalize_and_validate_url_syntax(raw_url, max_length=max_length)
    ascii_hostname = hostname.encode("idna").decode("ascii")
    resolved_ips = resolve_and_validate_host(ascii_hostname, port)
    return ValidatedTarget(
        normalized_url=normalized_url,
        scheme=scheme,
        hostname=hostname,
        ascii_hostname=ascii_hostname,
        port=port,
        resolved_ips=tuple(resolved_ips),
        dns_resolved=bool(resolved_ips),
    )
