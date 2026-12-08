"""Unit & SQLite adapter regression tests for Stage 10D.4 database abstraction."""

from __future__ import annotations

import sqlite3
from pathlib import Path

import pytest

from app.core.config import settings
from app.db.auth_repository import UserRepository
from app.db.database import (
    DatabaseError,
    DuplicateRecordError,
    PostgresConnection,
    SqliteConnection,
    _CompatRow,
    _derive_lock_key,
    adapt_qmark_sql_for_postgres,
    connection_scope,
    immediate_transaction,
    init_db,
    redact_database_url,
)
from app.db.repositories import IncidentRepository, TelemetryRepository, WorkspaceRepository
from app.models.auth import CreateUserRequest
from app.services.auth_service import create_user_account


def test_adapt_qmark_sql_for_postgres_preserves_quotes_comments_and_dollar_blocks() -> None:
    sql = """
    -- comment with ? and 100% literal
    /* nested /* comment with ? and % */ ? still ignored */
    SELECT id, '?' AS literal_q, 'it''s ? 50%' AS escaped_q,
           "col?name" AS quoted_col, $tag$body ? 100%$tag$ AS dollar_blk
    FROM workspaces
    WHERE id = ? AND name LIKE ? AND environment != 'SANDBOX?'
    """
    converted = adapt_qmark_sql_for_postgres(sql, escape_percent=True)

    assert "comment with ? and 100%% literal" in converted
    assert "/* nested /* comment with ? and %% */ ? still ignored */" in converted
    assert "'?' AS literal_q" in converted
    assert "'it''s ? 50%%' AS escaped_q" in converted
    assert '"col?name" AS quoted_col' in converted
    assert "$tag$body ? 100%%$tag$ AS dollar_blk" in converted
    assert "'SANDBOX?'" in converted
    assert "WHERE id = %s AND name LIKE %s AND environment != 'SANDBOX?'" in converted


def test_compat_row_and_redact_database_url() -> None:
    row = _CompatRow({"id": "ws-1", "cnt": 42})
    assert row["id"] == "ws-1"
    assert row[0] == "ws-1"
    assert row[1] == 42
    assert dict(row) == {"id": "ws-1", "cnt": 42}

    redacted = redact_database_url("postgresql://nexus:super-secret-pass@db.internal:5432/nexus_ai?sslmode=require")
    assert "super-secret-pass" not in redacted
    assert "nexus:***@db.internal:5432/nexus_ai" in redacted


def test_advisory_lock_hierarchy_and_ordering() -> None:
    assert _derive_lock_key("global:schema_migration")[0] < _derive_lock_key("user:u1")[0]
    assert _derive_lock_key("user:u1")[0] < _derive_lock_key("workspace:ws-1")[0]

    with pytest.raises(ValueError):
        _derive_lock_key("invalid_scope")
    with pytest.raises(ValueError):
        _derive_lock_key("global:unknown_lock")

    pg_dummy = PostgresConnection.__new__(PostgresConnection)
    pg_dummy._held_locks = [_derive_lock_key("workspace:ws-1")]
    with pytest.raises(DatabaseError, match="Lock ordering|ordering violation"):
        pg_dummy.acquire_advisory_xact_lock("global:auth_admin")


def test_config_rejects_invalid_postgres_and_rate_limit_combinations(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("NEXUS_ENV", "production")
    monkeypatch.setenv("NEXUS_AUTH_SECRET", "stage10d4-test-secret-minimum-32-chars!!")
    monkeypatch.setenv("NEXUS_CORS_ORIGINS", "https://nexus.example.com")

    # Bad scheme must fail without echoing password
    monkeypatch.setenv("NEXUS_DB_URL", "mysql://user:secretpw@db:3306/nexus")
    with pytest.raises(RuntimeError) as exc_info:
        settings.validate_runtime_config()
    assert "secretpw" not in str(exc_info.value)

    # PostgreSQL + SQLite rate limit backend must fail
    monkeypatch.setenv("NEXUS_DB_URL", "postgresql://nexus:secretpw@127.0.0.1:5432/nexus_ai")
    monkeypatch.setenv("NEXUS_RATE_LIMIT_BACKEND", "sqlite")
    with pytest.raises(RuntimeError, match="cannot be used with PostgreSQL"):
        settings.validate_runtime_config()

    # PostgreSQL + pool max < min must fail
    monkeypatch.setenv("NEXUS_RATE_LIMIT_BACKEND", "redis")
    monkeypatch.setenv("NEXUS_REDIS_URL", "redis://127.0.0.1:6379/0")
    monkeypatch.setenv("NEXUS_DB_POOL_MIN_SIZE", "8")
    monkeypatch.setenv("NEXUS_DB_POOL_MAX_SIZE", "2")
    with pytest.raises(RuntimeError, match="NEXUS_DB_POOL_MAX_SIZE"):
        settings.validate_runtime_config()


def test_sqlite_adapter_duplicate_error_compatibility_and_telemetry_id(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    db_file = tmp_path / "adapter_sqlite.db"
    monkeypatch.setenv("NEXUS_ENV", "development")
    monkeypatch.setenv("NEXUS_DB_PATH", str(db_file))
    monkeypatch.delenv("NEXUS_DB_URL", raising=False)

    init_db(db_file)

    with connection_scope(db_file) as conn:
        assert isinstance(conn, SqliteConnection)
        assert conn.dialect == "sqlite"

        # Seed minimal workspace via raw SQL on adapter and verify FK & unique dual inheritance
        from app.services.sample_loader import load_sample_architecture

        arch = load_sample_architecture()
        WorkspaceRepository.upsert_workspace(conn, "ws-test", "Test", "DEV", arch)
        t1 = TelemetryRepository.record_event(conn, "ws-test", "prompt_injection", True, 12.5)
        t2 = TelemetryRepository.record_event(conn, "ws-test", "tool_hijack", False, 0.0)
        assert t2 > t1 >= 1

        create_user_account(
            conn,
            CreateUserRequest(
                email="dup@nexus.test",
                display_name="Dup User",
                password="StrongPassword!2026",
                role="VIEWER",
            ),
        )
        with pytest.raises(ValueError, match="already exists"):
            create_user_account(
                conn,
                CreateUserRequest(
                    email="dup@nexus.test",
                    display_name="Dup User 2",
                    password="StrongPassword!2026",
                    role="VIEWER",
                ),
            )

        with pytest.raises(sqlite3.IntegrityError) as dup_exc:
            UserRepository.create_user(conn, "dup@nexus.test", "Raw Dup", "hash", "VIEWER")
        assert isinstance(dup_exc.value, DuplicateRecordError)

        # Repository incident update method works cleanly inside transaction
        IncidentRepository.upsert_incident(
            conn,
            incident_id="INC-1",
            workspace_id="ws-test",
            severity="HIGH",
            title="Test",
            affected_component="API Gateway",
            affected_node_id="api-gateway",
            status="INVESTIGATING",
            vector="SPOF",
            source_type="structural",
        )
        with immediate_transaction(conn, lock_scope="workspace:ws-test"):
            IncidentRepository.update_incident_status(
                conn, "ws-test", "INC-1", "CONTAINED", "2026-12-08T00:00:00+00:00"
            )
        rows = IncidentRepository.list_incidents(conn, "ws-test")
        assert rows[0]["status"] == "CONTAINED"
