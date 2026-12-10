"""Health and readiness endpoints for the NEXUS AI backend."""

from __future__ import annotations

import sqlite3
from pathlib import Path
from typing import Literal

from fastapi import APIRouter, HTTPException, Request, status
from fastapi.responses import JSONResponse

from app.api.v1.deps import resolve_optional_bearer_user
from app.core.config import settings
from app.db.database import DatabaseError, PostgresConnection
from app.db.migrations import (
    LATEST_SCHEMA_VERSION,
    SchemaMigrationError,
    _verify_pg_versioned_schema,
    _verify_versioned_schema,
)
from app.models.architecture import HealthResponse, ReadinessResponse
from app.services.rate_limit_service import RedisRateLimitStore, _get_active_store

router = APIRouter(tags=["Health"])


def _check_postgres_readiness(
    dsn: str,
) -> tuple[Literal["ok", "unavailable", "schema_incompatible"], int | None]:
    try:
        import psycopg
        from psycopg.rows import dict_row
    except ImportError:
        return "unavailable", None

    raw_conn = None
    try:
        raw_conn = psycopg.connect(
            dsn,
            autocommit=False,
            row_factory=dict_row,
            connect_timeout=min(2, settings.db_connect_timeout_seconds),
        )
        conn = PostgresConnection(raw_conn)
        conn.execute("BEGIN ISOLATION LEVEL READ COMMITTED READ ONLY;")
        conn.execute("SELECT 1;").fetchone()
        tables = conn.execute(
            "SELECT tablename AS name FROM pg_tables WHERE schemaname = current_schema()"
        ).fetchall()
        table_names = {str(r["name"]) for r in tables}
        if "schema_migrations" not in table_names:
            conn.rollback()
            return "schema_incompatible", 0
        row = conn.execute(
            "SELECT COALESCE(MAX(version), 0) AS ver FROM schema_migrations"
        ).fetchone()
        version = int(row["ver"]) if row is not None else 0
        if version != LATEST_SCHEMA_VERSION:
            conn.rollback()
            return "schema_incompatible", version
        _verify_pg_versioned_schema(conn, version)
        conn.rollback()
        return "ok", version
    except SchemaMigrationError:
        return "schema_incompatible", None
    except (DatabaseError, Exception):
        return "unavailable", None
    finally:
        if raw_conn is not None:
            try:
                raw_conn.close()
            except Exception:
                pass


def _check_database_readiness() -> tuple[
    Literal["ok", "unavailable", "schema_incompatible"], int | None
]:
    try:
        pg_url = settings.database_url
    except RuntimeError:
        return "unavailable", None

    if pg_url is not None:
        return _check_postgres_readiness(pg_url)

    try:
        db_path = settings.database_path
    except RuntimeError:
        return "unavailable", None

    if str(db_path) == ":memory:":
        return ("schema_incompatible", 0) if settings.is_development else ("unavailable", None)

    resolved: Path = db_path.expanduser().resolve()
    if not resolved.exists() or not resolved.is_file():
        return "unavailable", None

    conn: sqlite3.Connection | None = None
    try:
        conn = sqlite3.connect(f"{resolved.as_uri()}?mode=ro", uri=True, timeout=2.0)
        conn.execute("SELECT 1;").fetchone()
        version = int(conn.execute("PRAGMA user_version;").fetchone()[0])
        if version != LATEST_SCHEMA_VERSION:
            return "schema_incompatible", version
        _verify_versioned_schema(conn, version)
        return "ok", version
    except SchemaMigrationError:
        return "schema_incompatible", None
    except sqlite3.Error:
        return "unavailable", None
    finally:
        if conn is not None:
            conn.close()


def _check_redis_readiness(backend: str) -> Literal["ok", "unavailable", "not_configured"]:
    if backend != "redis":
        return "not_configured"
    try:
        store = _get_active_store()
        if isinstance(store, RedisRateLimitStore):
            return "ok" if store.ping() else "unavailable"
        ping_fn = getattr(store, "ping", None)
        if callable(ping_fn):
            return "ok" if bool(ping_fn()) else "unavailable"
        return "ok"
    except Exception:
        return "unavailable"


@router.get(
    "/health",
    response_model=HealthResponse,
    summary="Service liveness check",
    description="Returns service liveness and active NetworkX graph intelligence engine metadata.",
)
def get_health() -> HealthResponse:
    """Return API liveness and graph engine version details."""
    return HealthResponse(
        status="ok",
        service=settings.app_name,
        version=settings.app_version,
        graph_engine="networkx",
    )


@router.get(
    "/health/ready",
    response_model=ReadinessResponse,
    summary="Service readiness check",
    description="Verifies read-only DB connectivity, schema compatibility, and Redis availability when configured.",
    responses={
        status.HTTP_503_SERVICE_UNAVAILABLE: {"model": ReadinessResponse},
    },
)
def get_readiness(
    request: Request,
) -> ReadinessResponse | JSONResponse:
    """Verify database, migration version, and active Redis dependencies without writing to storage."""
    current_user = resolve_optional_bearer_user(request)
    if current_user is not None and current_user.role == "DEMO":
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Internal dependency readiness diagnostics are disabled in demo mode.",
        )

    db_status, schema_ver = _check_database_readiness()
    try:
        backend = settings.rate_limit_backend
    except RuntimeError:
        backend = "invalid"
    redis_status = _check_redis_readiness(backend)

    is_ready = db_status == "ok" and (backend != "redis" or redis_status == "ok")
    if settings.demo_enabled and current_user is None:
        return JSONResponse(
            status_code=status.HTTP_200_OK if is_ready else status.HTTP_503_SERVICE_UNAVAILABLE,
            content={"status": "ready" if is_ready else "unready"},
        )

    payload = ReadinessResponse(
        status="ready" if is_ready else "unready",
        database=db_status,
        schema_version=schema_ver,
        rate_limit_backend=backend,
        redis=redis_status,
        detail=None if is_ready else "One or more required runtime dependencies are unavailable or incompatible.",
    )
    if not is_ready:
        return JSONResponse(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            content=payload.model_dump(),
        )
    return payload
