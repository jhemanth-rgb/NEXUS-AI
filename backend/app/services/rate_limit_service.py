"""Configurable shared rate limiting, trusted proxy client IP extraction, and abuse protection."""

from __future__ import annotations

import ipaddress
import logging
import math
import sqlite3
import threading
import time
from dataclasses import dataclass
from typing import Any, Literal, Protocol

from fastapi import Request

from app.core.config import settings
from app.db.database import DatabaseError, connection_scope

logger = logging.getLogger("nexus.rate_limit")

RateLimitPolicyName = Literal["auth_login", "auth_sensitive", "analysis", "mutation"]


class RateLimitBackendUnavailable(Exception):
    """Raised when the active rate-limit backend store cannot be reached or fails atomically."""


@dataclass(frozen=True)
class RateLimitPolicy:
    """Rate limit threshold and window definition for an endpoint category."""

    name: RateLimitPolicyName
    max_requests: int
    window_seconds: int


@dataclass(frozen=True)
class RateLimitDecision:
    """Result of evaluating a single rate-limit bucket hit."""

    allowed: bool
    limit: int
    remaining: int
    retry_after_seconds: int
    reset_epoch_seconds: int


class RateLimitStore(Protocol):
    """Abstract atomic rate-limit storage interface."""

    def hit(self, bucket_key: str, *, limit: int, window_seconds: int, now: float) -> RateLimitDecision:
        """Record a hit in bucket_key and return whether the request is allowed."""
        ...


class SqliteRateLimitStore:
    """Atomic WAL-mode SQLite rate-limit store shared safely across multi-worker processes."""

    _cleanup_counter = 0
    _cleanup_lock = threading.Lock()

    def hit(self, bucket_key: str, *, limit: int, window_seconds: int, now: float) -> RateLimitDecision:
        new_reset = now + float(window_seconds)
        try:
            with connection_scope() as conn:
                row = conn.execute(
                    """
                    INSERT INTO rate_limit_buckets (bucket_key, count, window_reset_at)
                    VALUES (?, 1, ?)
                    ON CONFLICT(bucket_key) DO UPDATE SET
                        count = CASE
                            WHEN rate_limit_buckets.window_reset_at <= ? THEN 1
                            ELSE rate_limit_buckets.count + 1
                        END,
                        window_reset_at = CASE
                            WHEN rate_limit_buckets.window_reset_at <= ? THEN excluded.window_reset_at
                            ELSE rate_limit_buckets.window_reset_at
                        END
                    RETURNING count, window_reset_at
                    """,
                    (bucket_key, new_reset, now, now),
                ).fetchone()

                # Opportunistically prune expired buckets every 250 writes without delaying request path
                with self._cleanup_lock:
                    SqliteRateLimitStore._cleanup_counter += 1
                    should_prune = (SqliteRateLimitStore._cleanup_counter % 250) == 0
                if should_prune:
                    conn.execute(
                        "DELETE FROM rate_limit_buckets WHERE window_reset_at < ?",
                        (now - 60.0,),
                    )
        except (sqlite3.Error, DatabaseError) as exc:
            raise RateLimitBackendUnavailable("SQLite rate-limit store error.") from exc

        assert row is not None
        count = int(row["count"])
        reset_at = float(row["window_reset_at"])
        allowed = count <= limit
        remaining = max(0, limit - count)
        retry_after = max(1, math.ceil(reset_at - now)) if not allowed else 0
        return RateLimitDecision(
            allowed=allowed,
            limit=limit,
            remaining=remaining,
            retry_after_seconds=retry_after,
            reset_epoch_seconds=math.ceil(reset_at),
        )


class RedisRateLimitStore:
    """Atomic Lua-script Redis rate-limit store for horizontal multi-instance deployments."""

    _LUA_FIXED_WINDOW = """
    local current = redis.call('INCR', KEYS[1])
    if current == 1 then
        redis.call('PEXPIRE', KEYS[1], ARGV[1])
    end
    local pttl = redis.call('PTTL', KEYS[1])
    if pttl < 0 then
        redis.call('PEXPIRE', KEYS[1], ARGV[1])
        pttl = tonumber(ARGV[1])
    end
    return {current, pttl}
    """

    def __init__(self, redis_client: Any) -> None:
        self._client = redis_client

    @classmethod
    def from_url(cls, url: str) -> RedisRateLimitStore:
        try:
            import redis  # type: ignore[import-not-found]
        except ImportError as exc:
            raise RateLimitBackendUnavailable(
                "NEXUS_RATE_LIMIT_BACKEND='redis' requires the 'redis' Python package to be installed."
            ) from exc
        client = redis.Redis.from_url(
            url,
            socket_connect_timeout=1.5,
            socket_timeout=1.5,
            health_check_interval=30,
        )
        return cls(client)

    def close(self) -> None:
        close_fn = getattr(self._client, "close", None)
        if callable(close_fn):
            try:
                close_fn()
            except Exception:
                pass

    def ping(self) -> bool:
        try:
            return bool(self._client.ping())
        except Exception:
            return False

    def hit(self, bucket_key: str, *, limit: int, window_seconds: int, now: float) -> RateLimitDecision:
        window_ms = max(1, int(window_seconds) * 1000)
        try:
            raw = self._client.eval(self._LUA_FIXED_WINDOW, 1, f"nexus:rl:{bucket_key}", window_ms)
            count = int(raw[0])
            pttl_ms = max(1, int(raw[1]))
        except Exception as exc:
            raise RateLimitBackendUnavailable("Redis rate-limit store unavailable.") from exc

        allowed = count <= limit
        remaining = max(0, limit - count)
        retry_after = max(1, math.ceil(pttl_ms / 1000.0)) if not allowed else 0
        reset_epoch = math.ceil(now + (pttl_ms / 1000.0))
        return RateLimitDecision(
            allowed=allowed,
            limit=limit,
            remaining=remaining,
            retry_after_seconds=retry_after,
            reset_epoch_seconds=reset_epoch,
        )


class InMemoryRateLimitStore:
    """Process-local thread-safe store permitted ONLY when NEXUS_ENV=development."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._buckets: dict[str, tuple[int, float]] = {}

    def clear(self) -> None:
        with self._lock:
            self._buckets.clear()

    def hit(self, bucket_key: str, *, limit: int, window_seconds: int, now: float) -> RateLimitDecision:
        with self._lock:
            prev = self._buckets.get(bucket_key)
            if prev is None or prev[1] <= now:
                count = 1
                reset_at = now + float(window_seconds)
            else:
                count = prev[0] + 1
                reset_at = prev[1]
            self._buckets[bucket_key] = (count, reset_at)

        allowed = count <= limit
        remaining = max(0, limit - count)
        retry_after = max(1, math.ceil(reset_at - now)) if not allowed else 0
        return RateLimitDecision(
            allowed=allowed,
            limit=limit,
            remaining=remaining,
            retry_after_seconds=retry_after,
            reset_epoch_seconds=math.ceil(reset_at),
        )


_MEMORY_STORE = InMemoryRateLimitStore()
_SQLITE_STORE = SqliteRateLimitStore()
_REDIS_STORES: dict[str, RedisRateLimitStore] = {}
_REDIS_STORE_LOCK = threading.Lock()
_STORE_OVERRIDE: RateLimitStore | None = None


def set_rate_limit_store_override(store: RateLimitStore | None) -> None:
    """Allow controlled test injection of a shared or failing RateLimitStore."""
    global _STORE_OVERRIDE
    _STORE_OVERRIDE = store


def clear_rate_limit_caches() -> None:
    """Reset in-memory and cached Redis store handles cleanly for shutdown or tests."""
    _MEMORY_STORE.clear()
    with _REDIS_STORE_LOCK:
        for store in _REDIS_STORES.values():
            store.close()
        _REDIS_STORES.clear()


def _get_active_store() -> RateLimitStore:
    if _STORE_OVERRIDE is not None:
        return _STORE_OVERRIDE

    backend = settings.rate_limit_backend
    if backend == "memory":
        if not settings.is_development:
            raise RateLimitBackendUnavailable(
                "In-memory rate limiting is forbidden outside development mode."
            )
        return _MEMORY_STORE

    if backend == "redis":
        url = settings.redis_url
        if not url:
            raise RateLimitBackendUnavailable("NEXUS_REDIS_URL is not configured.")
        with _REDIS_STORE_LOCK:
            cached = _REDIS_STORES.get(url)
            if cached is None:
                cached = RedisRateLimitStore.from_url(url)
                _REDIS_STORES[url] = cached
            return cached

    return _SQLITE_STORE


def get_policy(policy_name: RateLimitPolicyName) -> RateLimitPolicy:
    """Resolve current configurable threshold and window for a policy category."""
    if policy_name == "auth_login":
        return RateLimitPolicy(
            name=policy_name,
            max_requests=settings.rate_limit_login_max,
            window_seconds=settings.rate_limit_login_window_seconds,
        )
    if policy_name == "auth_sensitive":
        return RateLimitPolicy(
            name=policy_name,
            max_requests=settings.rate_limit_auth_sensitive_max,
            window_seconds=settings.rate_limit_auth_sensitive_window_seconds,
        )
    if policy_name == "analysis":
        return RateLimitPolicy(
            name=policy_name,
            max_requests=settings.rate_limit_analysis_max,
            window_seconds=settings.rate_limit_analysis_window_seconds,
        )
    return RateLimitPolicy(
        name=policy_name,
        max_requests=settings.rate_limit_mutation_max,
        window_seconds=settings.rate_limit_mutation_window_seconds,
    )


def _normalize_ip_literal(raw: str) -> str | None:
    cleaned = raw.strip()
    if not cleaned:
        return None
    # Strip optional IPv4 :port or bracketed [IPv6]:port
    if cleaned.startswith("[") and "]" in cleaned:
        cleaned = cleaned[1 : cleaned.index("]")]
    elif cleaned.count(":") == 1 and "." in cleaned:
        cleaned = cleaned.split(":", 1)[0]
    try:
        return str(ipaddress.ip_address(cleaned))
    except ValueError:
        return None


def _is_trusted_proxy(ip_str: str, trusted_nets: tuple[ipaddress.IPv4Network | ipaddress.IPv6Network, ...]) -> bool:
    if not trusted_nets:
        return False
    try:
        addr = ipaddress.ip_address(ip_str)
    except ValueError:
        return False
    return any(addr in net for net in trusted_nets)


def resolve_client_ip(request: Request) -> str:
    """Resolve normalized client IP without blindly trusting X-Forwarded-For headers."""
    peer_raw = request.client.host if request.client and request.client.host else "unknown"
    peer_ip = _normalize_ip_literal(peer_raw)
    trusted_nets = settings.trusted_proxy_networks

    # Never honor X-Forwarded-For unless direct TCP peer is explicitly in NEXUS_TRUSTED_PROXIES.
    if peer_ip is None or not _is_trusted_proxy(peer_ip, trusted_nets):
        return peer_ip or peer_raw.strip().lower()[:64] or "unknown"

    xff = request.headers.get("x-forwarded-for", "")
    if xff:
        # Walk right-to-left stripping configured trusted proxies to locate true client hop.
        hops = [part.strip() for part in xff.split(",") if part.strip()]
        for hop in reversed(hops):
            hop_ip = _normalize_ip_literal(hop)
            if hop_ip is None:
                continue
            if not _is_trusted_proxy(hop_ip, trusted_nets):
                return hop_ip
        # If every hop in XFF is a trusted proxy, fall back to leftmost valid hop or peer_ip
        for hop in hops:
            hop_ip = _normalize_ip_literal(hop)
            if hop_ip is not None:
                return hop_ip

    x_real = request.headers.get("x-real-ip", "")
    real_ip = _normalize_ip_literal(x_real)
    if real_ip is not None:
        return real_ip

    return peer_ip


def check_rate_limit(
    policy_name: RateLimitPolicyName,
    *,
    subject_key: str,
    scope_kind: Literal["ip", "user"],
    now: float | None = None,
) -> RateLimitDecision:
    """Evaluate a rate-limit bucket, applying fail-closed production guarantees on backend faults."""
    policy = get_policy(policy_name)
    if not settings.rate_limit_enabled:
        if not settings.is_development:
            raise RateLimitBackendUnavailable(
                "Rate limiting cannot be disabled outside development mode."
            )
        ts = time.time() if now is None else now
        return RateLimitDecision(
            allowed=True,
            limit=policy.max_requests,
            remaining=policy.max_requests,
            retry_after_seconds=0,
            reset_epoch_seconds=math.ceil(ts + policy.window_seconds),
        )

    ts = time.time() if now is None else now
    bucket_key = f"{policy.name}:{scope_kind}:{subject_key}"
    try:
        store = _get_active_store()
        decision = store.hit(
            bucket_key,
            limit=policy.max_requests,
            window_seconds=policy.window_seconds,
            now=ts,
        )
    except RateLimitBackendUnavailable:
        logger.warning(
            "Rate-limit backend unavailable (policy=%s, scope=%s, backend=%s, fail_closed=%s)",
            policy.name,
            scope_kind,
            settings.rate_limit_backend,
            settings.rate_limit_fail_closed or (not settings.is_development),
        )
        if settings.rate_limit_fail_closed or not settings.is_development:
            raise
        return RateLimitDecision(
            allowed=True,
            limit=policy.max_requests,
            remaining=policy.max_requests,
            retry_after_seconds=0,
            reset_epoch_seconds=math.ceil(ts + policy.window_seconds),
        )

    if not decision.allowed:
        logger.warning(
            "Rate limit exceeded (policy=%s, scope=%s, limit=%d, retry_after=%ds)",
            policy.name,
            scope_kind,
            decision.limit,
            decision.retry_after_seconds,
        )
    return decision
