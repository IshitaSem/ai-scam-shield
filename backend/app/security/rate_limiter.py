"""Sliding-window rate limiter with optional Redis multi-worker sharing and trusted proxy IP parsing."""

from __future__ import annotations

import ipaddress
import time
import uuid
from collections import defaultdict, deque
from threading import Lock
from typing import Any, Deque, Dict, List, Sequence

from fastapi import Request

from app.utils.logger import get_logger

logger = get_logger("rate_limiter")

_REDIS_SLIDING_WINDOW_LUA = """
local key = KEYS[1]
local now = tonumber(ARGV[1])
local window_ms = tonumber(ARGV[2])
local limit = tonumber(ARGV[3])
local member = ARGV[4]
local cutoff = now - window_ms

redis.call('ZREMRANGEBYSCORE', key, '-inf', cutoff)
local current = redis.call('ZCARD', key)
if current >= limit then
    local oldest = redis.call('ZRANGE', key, 0, 0, 'WITHSCORES')
    local retry_ms = window_ms
    if oldest and oldest[2] then
        retry_ms = math.max(1000, window_ms - (now - tonumber(oldest[2])))
    end
    return {0, math.ceil(retry_ms / 1000)}
end

redis.call('ZADD', key, now, member)
redis.call('PEXPIRE', key, window_ms + 1000)
return {1, 0}
"""


class RateLimitExceededError(Exception):
    """Raised when a client exceeds configured requests per minute."""

    def __init__(self, retry_after_seconds: int) -> None:
        super().__init__(f"Rate limit exceeded. Retry in {retry_after_seconds}s.")
        self.retry_after_seconds = retry_after_seconds


class RateLimitBackendUnavailableError(Exception):
    """Raised when a mandatory distributed Redis limiter cannot process security limits."""

    def __init__(self, message: str = "Rate-limit backend unavailable.") -> None:
        super().__init__(message)
        self.message = message


def _parse_trusted_networks(cidrs: Sequence[str] | None) -> List[ipaddress.IPv4Network | ipaddress.IPv6Network]:
    networks: List[ipaddress.IPv4Network | ipaddress.IPv6Network] = []
    for raw in cidrs or ():
        cleaned = raw.strip()
        if not cleaned:
            continue
        try:
            networks.append(ipaddress.ip_network(cleaned, strict=False))
        except ValueError:
            continue
    return networks


def _is_trusted_proxy(ip_str: str, networks: Sequence[ipaddress.IPv4Network | ipaddress.IPv6Network]) -> bool:
    if not networks:
        return False
    try:
        ip_obj = ipaddress.ip_address(ip_str)
    except ValueError:
        return False
    if isinstance(ip_obj, ipaddress.IPv6Address) and ip_obj.ipv4_mapped is not None:
        ip_obj = ip_obj.ipv4_mapped
    return any(ip_obj.version == net.version and ip_obj in net for net in networks)


def get_trusted_client_ip(request: Request, trusted_proxy_cidrs: Sequence[str] | None = None) -> str:
    """Resolve client IP safely without blindly trusting arbitrary X-Forwarded-For headers."""
    direct_host = (request.client.host if request.client else "") or "unknown"
    networks = _parse_trusted_networks(trusted_proxy_cidrs)

    # Never trust forwarded headers unless the direct TCP peer is an explicitly trusted proxy
    if not _is_trusted_proxy(direct_host, networks):
        return direct_host

    xff = request.headers.get("x-forwarded-for", "")
    if xff.strip():
        # Walk right-to-left skipping trusted proxy hops so client-prepended spoofed entries are ignored
        parts = [p.strip() for p in xff.split(",") if p.strip()]
        for hop in reversed(parts):
            try:
                parsed_hop = ipaddress.ip_address(hop)
            except ValueError:
                return direct_host
            canonical = str(parsed_hop.ipv4_mapped) if isinstance(parsed_hop, ipaddress.IPv6Address) and parsed_hop.ipv4_mapped else str(parsed_hop)
            if not _is_trusted_proxy(canonical, networks):
                return canonical

    x_real_ip = request.headers.get("x-real-ip", "").strip()
    if x_real_ip:
        try:
            parsed_real = ipaddress.ip_address(x_real_ip)
            canonical_real = str(parsed_real.ipv4_mapped) if isinstance(parsed_real, ipaddress.IPv6Address) and parsed_real.ipv4_mapped else str(parsed_real)
            if not _is_trusted_proxy(canonical_real, networks):
                return canonical_real
        except ValueError:
            return direct_host

    return direct_host


class SlidingWindowRateLimiter:
    """Thread-safe 60-second sliding-window rate limiter supporting in-memory or Redis backends."""

    def __init__(self, max_requests_per_minute: int = 30) -> None:
        self.max_requests = max_requests_per_minute
        self.window_seconds = 60.0
        self._buckets: Dict[str, Deque[float]] = defaultdict(deque)
        self._lock = Lock()
        self._backend: str = "memory"
        self._redis_client: Any = None
        self._redis_script: Any = None
        self._redis_key_prefix: str = "scam_shield:rl:"
        self._warned_fallback: bool = False

    def configure(
        self,
        max_requests_per_minute: int,
        *,
        backend: str = "auto",
        redis_url: str = "",
        redis_ssl_root_cert: str = "",
        redis_client: Any = None,
    ) -> None:
        with self._lock:
            self.max_requests = max_requests_per_minute
            self._backend = backend.lower().strip() or "auto"
            self._warned_fallback = False

            if redis_client is not None:
                self._redis_client = redis_client
                self._redis_script = self._build_script(redis_client)
                return

            if self._backend == "redis":
                if not redis_url or not redis_url.strip():
                    self._redis_client = None
                    self._redis_script = None
                    raise RateLimitBackendUnavailableError("RATE_LIMIT_BACKEND=redis requires a valid REDIS_URL.")

            if self._backend in ("auto", "redis") and redis_url and redis_url.strip():
                try:
                    import redis as redis_lib

                    redis_kwargs: Dict[str, Any] = {
                        "socket_connect_timeout": 1.5,
                        "socket_timeout": 1.5,
                        "decode_responses": True,
                        "protocol": 2,
                    }
                    cleaned_url = redis_url.strip()
                    if cleaned_url.lower().startswith("rediss://") and redis_ssl_root_cert and redis_ssl_root_cert.strip():
                        redis_kwargs["ssl_ca_certs"] = redis_ssl_root_cert.strip()
                        redis_kwargs["ssl_cert_reqs"] = "required"

                    client = redis_lib.Redis.from_url(
                        cleaned_url,
                        **redis_kwargs,
                    )
                    client.ping()
                    self._redis_client = client
                    self._redis_script = self._build_script(client)
                except Exception as exc:
                    self._redis_client = None
                    self._redis_script = None
                    if self._backend == "redis":
                        logger.error("Mandatory Redis rate limiter initialization failed (%s)", exc.__class__.__name__)
                        raise RateLimitBackendUnavailableError("Required Redis rate-limit backend unavailable at startup.") from exc
                    if not self._warned_fallback:
                        logger.warning(
                            "Redis unavailable (%s); falling back to single-process in-memory rate limiter.",
                            exc.__class__.__name__,
                        )
                        self._warned_fallback = True
            else:
                self._redis_client = None
                self._redis_script = None

    def _build_script(self, client: Any) -> Any:
        register = getattr(client, "register_script", None)
        if callable(register):
            return register(_REDIS_SLIDING_WINDOW_LUA)
        return None

    @property
    def active_backend(self) -> str:
        return "redis" if self._redis_client is not None else "memory"

    def reset(self) -> None:
        with self._lock:
            self._buckets.clear()

    def check(self, key: str) -> None:
        self.check_with_limit(key, self.max_requests)

    def _check_redis(self, key: str, limit: int) -> bool:
        client = self._redis_client
        if client is None:
            return False
        now_ms = int(time.time() * 1000)
        window_ms = int(self.window_seconds * 1000)
        namespaced = f"{self._redis_key_prefix}{key}"
        member = f"{now_ms}:{uuid.uuid4().hex[:8]}"

        if self._redis_script is not None:
            result = self._redis_script(
                keys=[namespaced],
                args=[now_ms, window_ms, limit, member],
            )
        else:
            result = client.eval(_REDIS_SLIDING_WINDOW_LUA, 1, namespaced, now_ms, window_ms, limit, member)

        if not isinstance(result, (list, tuple)) or len(result) < 2:
            raise ValueError("Invalid Redis sliding-window response payload.")

        allowed = int(result[0]) == 1
        if not allowed:
            retry_after = max(1, int(result[1]))
            raise RateLimitExceededError(retry_after)
        return True

    def check_with_limit(self, key: str, limit: int) -> None:
        if self._backend == "redis" and self._redis_client is None:
            raise RateLimitBackendUnavailableError("Required Redis rate-limit client is not initialized.")

        if self._redis_client is not None:
            try:
                if self._check_redis(key, limit):
                    return
            except RateLimitExceededError:
                raise
            except Exception as exc:
                if self._backend == "redis":
                    # Never silently disable or fall back to per-worker memory when Redis is mandatory
                    logger.error("Mandatory Redis rate limit check failed (%s); failing closed.", exc.__class__.__name__)
                    raise RateLimitBackendUnavailableError("Rate-limit backend temporarily unavailable.") from exc
                if not self._warned_fallback:
                    logger.warning("Redis check failed (%s); using in-memory fallback.", exc.__class__.__name__)
                    self._warned_fallback = True

        now = time.monotonic()
        cutoff = now - self.window_seconds
        with self._lock:
            # Opportunistic bounded-memory sweep if many distinct keys accumulate (e.g. spray attacks)
            if len(self._buckets) > 2048 and key not in self._buckets:
                stale_keys = [
                    k
                    for k, dq in self._buckets.items()
                    if not dq or dq[-1] < cutoff
                ]
                for k in stale_keys:
                    del self._buckets[k]
                # Hard cap fallback if active attack floods unique keys inside 60s window
                if len(self._buckets) >= 8192:
                    evict_count = len(self._buckets) - 4096
                    for k in list(self._buckets.keys())[:evict_count]:
                        del self._buckets[k]

            bucket = self._buckets[key]
            while bucket and bucket[0] < cutoff:
                bucket.popleft()
            if len(bucket) >= limit:
                oldest = bucket[0]
                retry_after = max(1, int(self.window_seconds - (now - oldest)) + 1)
                raise RateLimitExceededError(retry_after)
            bucket.append(now)


rate_limiter = SlidingWindowRateLimiter()
