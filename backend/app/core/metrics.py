"""Prometheus-compatible bounded-cardinality metrics for NEXUS-AI."""

from __future__ import annotations

import os
from collections.abc import Iterator
from pathlib import Path
from typing import Any

from prometheus_client import (
    CONTENT_TYPE_LATEST,
    CollectorRegistry,
    Counter,
    Gauge,
    Histogram,
    ProcessCollector,
    generate_latest,
    multiprocess,
)
from prometheus_client.metrics_core import GaugeMetricFamily

from app.core.config import settings

_ALLOWED_METHODS = frozenset({"GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS", "HEAD"})
_ALLOWED_DIALECTS = frozenset({"sqlite", "postgresql"})
_ALLOWED_DB_ERROR_KINDS = frozenset({"duplicate", "integrity", "operational", "pool"})
_ALLOWED_RL_POLICIES = frozenset({"auth_login", "auth_sensitive", "analysis", "mutation"})
_ALLOWED_RL_OUTCOMES = frozenset({"allowed", "rejected", "backend_unavailable"})
_ALLOWED_TASK_NAMES = frozenset({"startup_init", "lifespan_cleanup", "db_migration", "backup_job", "other"})

_HTTP_DURATION_BUCKETS = (0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0, 10.0)

PROM_SINGLE_REGISTRY = CollectorRegistry(auto_describe=True)

HTTP_REQUESTS_TOTAL = Counter(
    "nexus_http_requests_total",
    "Total HTTP requests completed by NEXUS-AI backend.",
    ["method", "route", "status"],
    registry=PROM_SINGLE_REGISTRY,
)

HTTP_ERRORS_TOTAL = Counter(
    "nexus_http_errors_total",
    "Total HTTP 4xx and 5xx responses returned by NEXUS-AI backend.",
    ["method", "route", "error_category", "status"],
    registry=PROM_SINGLE_REGISTRY,
)

HTTP_REQUEST_DURATION_SECONDS = Histogram(
    "nexus_http_request_duration_seconds",
    "HTTP request latency in seconds grouped by HTTP method and FastAPI route template.",
    ["method", "route"],
    buckets=_HTTP_DURATION_BUCKETS,
    registry=PROM_SINGLE_REGISTRY,
)

HTTP_REQUESTS_IN_PROGRESS = Gauge(
    "nexus_http_requests_in_progress",
    "Number of HTTP requests currently in flight.",
    ["method"],
    multiprocess_mode="livesum",
    registry=PROM_SINGLE_REGISTRY,
)

DB_ERRORS_TOTAL = Counter(
    "nexus_db_errors_total",
    "Database execution and pool errors grouped by dialect and category.",
    ["dialect", "error_kind"],
    registry=PROM_SINGLE_REGISTRY,
)

RATE_LIMIT_DECISIONS_TOTAL = Counter(
    "nexus_rate_limit_decisions_total",
    "Rate-limiting enforcement outcomes grouped by policy and outcome.",
    ["policy", "outcome"],
    registry=PROM_SINGLE_REGISTRY,
)

BACKGROUND_TASK_FAILURES_TOTAL = Counter(
    "nexus_background_task_failures_total",
    "Startup, lifecycle cleanup, migration, and background task failures.",
    ["task_name"],
    registry=PROM_SINGLE_REGISTRY,
)


def normalize_http_method(method: str | None) -> str:
    """Normalize HTTP method to a strictly bounded set of values."""
    upper = (method or "").strip().upper()
    return upper if upper in _ALLOWED_METHODS else "OTHER"


def classify_error_category(status_code: int) -> str:
    """Map HTTP status codes into a compact, fixed taxonomy for logs and error metrics."""
    if status_code < 400:
        return "none"
    mapping = {
        401: "auth_error",
        403: "forbidden",
        404: "not_found",
        413: "payload_too_large",
        422: "validation_error",
        429: "rate_limited",
        503: "service_unavailable",
    }
    if status_code in mapping:
        return mapping[status_code]
    if 400 <= status_code < 500:
        return "client_error"
    return "server_error"


def extract_route_label(scope: dict[str, Any]) -> str:
    """Extract FastAPI route template path (preserving API prefix), never raw unmatched strings."""
    route = scope.get("route")
    if route is not None:
        template = getattr(route, "path", None)
        if isinstance(template, str) and template.startswith("/") and len(template) <= 128:
            api_prefix = settings.api_v1_prefix.rstrip("/")
            raw_path = str(scope.get("path", ""))
            if (
                api_prefix
                and template != api_prefix
                and not template.startswith(f"{api_prefix}/")
                and raw_path.startswith(f"{api_prefix}/")
            ):
                return f"{api_prefix}{template}"
            return template
    raw_path = scope.get("path")
    if raw_path == "/metrics":
        return "/metrics"
    return "unmatched"


def record_http_request(
    *,
    method: str,
    route: str,
    status_code: int,
    duration_seconds: float,
) -> None:
    """Record bounded HTTP request count, latency histogram, and error counters."""
    norm_method = normalize_http_method(method)
    status_str = str(max(0, int(status_code)))
    HTTP_REQUESTS_TOTAL.labels(method=norm_method, route=route, status=status_str).inc()
    HTTP_REQUEST_DURATION_SECONDS.labels(method=norm_method, route=route).observe(max(0.0, duration_seconds))
    if status_code >= 400:
        HTTP_ERRORS_TOTAL.labels(
            method=norm_method,
            route=route,
            error_category=classify_error_category(status_code),
            status=status_str,
        ).inc()


def record_db_error(dialect: str, error_kind: str) -> None:
    """Increment DB error counter using bounded dialect and category labels."""
    d_label = dialect if dialect in _ALLOWED_DIALECTS else "sqlite"
    k_label = error_kind if error_kind in _ALLOWED_DB_ERROR_KINDS else "operational"
    DB_ERRORS_TOTAL.labels(dialect=d_label, error_kind=k_label).inc()


def record_rate_limit_decision(policy: str, outcome: str) -> None:
    """Increment rate-limiter outcome counter using bounded policy and outcome labels."""
    p_label = policy if policy in _ALLOWED_RL_POLICIES else "other"
    o_label = outcome if outcome in _ALLOWED_RL_OUTCOMES else "rejected"
    RATE_LIMIT_DECISIONS_TOTAL.labels(policy=p_label, outcome=o_label).inc()


def record_background_task_failure(task_name: str) -> None:
    """Increment failure counter for startup, cleanup, migration, or scheduled tasks."""
    t_label = task_name if task_name in _ALLOWED_TASK_NAMES else "other"
    BACKGROUND_TASK_FAILURES_TOTAL.labels(task_name=t_label).inc()


def _is_multiprocess_enabled() -> bool:
    multiproc_dir = (
        os.environ.get("PROMETHEUS_MULTIPROC_DIR")
        or os.environ.get("prometheus_multiproc_dir")
        or ""
    ).strip()
    return bool(multiproc_dir and Path(multiproc_dir).is_dir())


class NexusRuntimeCollector:
    """On-scrape collector publishing readiness, DB pool, Redis, and service metadata gauges."""

    def collect(self) -> Iterator[GaugeMetricFamily]:
        from app.api.v1.health import _check_database_readiness, _check_redis_readiness
        from app.db.database import get_postgres_pool_stats

        try:
            db_backend = "postgresql" if settings.database_url is not None else "sqlite"
        except RuntimeError:
            db_backend = "invalid"

        try:
            rl_backend = settings.rate_limit_backend
        except RuntimeError:
            rl_backend = "invalid"

        try:
            service = settings.service_name
            env_name = settings.environment
        except RuntimeError:
            service = "nexus-ai-backend"
            env_name = "unknown"

        workers_mode = "multiprocess" if _is_multiprocess_enabled() else "single"

        info = GaugeMetricFamily(
            "nexus_backend_info",
            "Static build/runtime metadata for NEXUS-AI backend.",
            labels=["service", "environment", "db_backend", "rate_limit_backend", "workers_mode"],
        )
        info.add_metric([service, env_name, db_backend, rl_backend, workers_mode], 1.0)
        yield info

        db_status, _ = _check_database_readiness()
        redis_status = _check_redis_readiness(rl_backend)
        is_ready = db_status == "ok" and (rl_backend != "redis" or redis_status == "ok")

        ready_gauge = GaugeMetricFamily(
            "nexus_backend_ready",
            "1 when active database and configured rate-limit dependencies pass readiness checks, else 0.",
            labels=["db_backend"],
        )
        ready_gauge.add_metric([db_backend], 1.0 if is_ready else 0.0)
        yield ready_gauge

        redis_configured = GaugeMetricFamily(
            "nexus_redis_configured",
            "1 when distributed Redis rate limiting is configured, else 0.",
        )
        redis_configured.add_metric([], 1.0 if rl_backend == "redis" else 0.0)
        yield redis_configured

        redis_avail = GaugeMetricFamily(
            "nexus_redis_available",
            "1 when Redis ping succeeds, else 0.",
        )
        redis_avail.add_metric([], 1.0 if redis_status == "ok" else 0.0)
        yield redis_avail

        pool_stats = get_postgres_pool_stats()
        if pool_stats is not None:
            pool_gauge = GaugeMetricFamily(
                "nexus_db_pool_connections",
                "PostgreSQL psycopg_pool connection statistics for the serving worker.",
                labels=["state"],
            )
            size = float(pool_stats.get("pool_size", 0))
            avail = float(pool_stats.get("pool_available", 0))
            in_use = max(0.0, size - avail)
            pool_gauge.add_metric(["min"], float(pool_stats.get("pool_min", 0)))
            pool_gauge.add_metric(["max"], float(pool_stats.get("pool_max", 0)))
            pool_gauge.add_metric(["size"], size)
            pool_gauge.add_metric(["available"], avail)
            pool_gauge.add_metric(["in_use"], in_use)
            pool_gauge.add_metric(["waiting"], float(pool_stats.get("requests_waiting", 0)))
            yield pool_gauge


_RUNTIME_COLLECTOR = NexusRuntimeCollector()
PROM_SINGLE_REGISTRY.register(_RUNTIME_COLLECTOR)
ProcessCollector(registry=PROM_SINGLE_REGISTRY)


def render_prometheus_metrics() -> tuple[bytes, str]:
    """Serialize Prometheus metrics payload and content-type across single or multiprocess workers."""
    if _is_multiprocess_enabled():
        scrape_registry = CollectorRegistry(auto_describe=True)
        multiprocess.MultiProcessCollector(scrape_registry)
        scrape_registry.register(_RUNTIME_COLLECTOR)
        ProcessCollector(registry=scrape_registry)
        return generate_latest(scrape_registry), CONTENT_TYPE_LATEST

    return generate_latest(PROM_SINGLE_REGISTRY), CONTENT_TYPE_LATEST


def cleanup_worker_multiprocess_files() -> None:
    """Clean per-PID Prometheus gauge state when a Uvicorn worker exits."""
    if _is_multiprocess_enabled():
        try:
            multiprocess.mark_process_dead(os.getpid())
        except Exception:
            pass
