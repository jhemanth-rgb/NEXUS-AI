"""Versioned, transactional SQLite schema migration runner for NEXUS-AI.

Schema versioning relies on SQLite ``PRAGMA user_version`` combined with an
audit table ``schema_migrations``. All migration DDL/DML steps run inside an
atomic ``BEGIN IMMEDIATE`` write lock using single-statement execution (never
``executescript``), guaranteeing all-or-nothing commit/rollback and safe
multi-worker startup serialization.
"""

from __future__ import annotations

import logging
import sqlite3
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import TYPE_CHECKING, Any, Final

if TYPE_CHECKING:
    from app.db.database import DbConnection

logger = logging.getLogger("nexus.db.migrations")

LATEST_SCHEMA_VERSION: Final[int] = 3


class SchemaMigrationError(RuntimeError):
    """Raised cleanly with a sanitized message when schema verification or migration fails."""


@dataclass(frozen=True)
class MigrationSpec:
    """Definition of a single ordered schema migration step."""

    version: int
    name: str
    description: str
    apply: Callable[[sqlite3.Connection], None]


@dataclass(frozen=True)
class MigrationReport:
    """Outcome summary returned after verifying or upgrading a SQLite schema."""

    previous_version: int
    detected_baseline: int
    current_version: int
    applied_versions: tuple[int, ...]
    modified: bool


SCHEMA_MIGRATIONS_TABLE_SQL: Final[str] = """
CREATE TABLE IF NOT EXISTS schema_migrations (
    version INTEGER PRIMARY KEY,
    name TEXT NOT NULL,
    applied_at TEXT NOT NULL
)
"""

# ---------------------------------------------------------------------------
# Version 1: Core Workspace & Structural Posture Schema (Stages 1-9)
# ---------------------------------------------------------------------------
V1_DDL_STATEMENTS: Final[tuple[str, ...]] = (
    """
    CREATE TABLE IF NOT EXISTS workspaces (
        id TEXT PRIMARY KEY,
        name TEXT NOT NULL,
        environment TEXT NOT NULL,
        architecture_json TEXT NOT NULL,
        created_at TEXT NOT NULL,
        updated_at TEXT NOT NULL
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS node_quarantines (
        workspace_id TEXT NOT NULL,
        node_id TEXT NOT NULL,
        reason TEXT NOT NULL DEFAULT '',
        isolated_at TEXT NOT NULL,
        PRIMARY KEY (workspace_id, node_id),
        FOREIGN KEY (workspace_id) REFERENCES workspaces(id) ON DELETE CASCADE
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS analysis_runs (
        id TEXT PRIMARY KEY,
        workspace_id TEXT NOT NULL,
        architecture_id TEXT NOT NULL,
        analysis_json TEXT NOT NULL,
        created_at TEXT NOT NULL,
        FOREIGN KEY (workspace_id) REFERENCES workspaces(id) ON DELETE CASCADE
    )
    """,
    """
    CREATE INDEX IF NOT EXISTS idx_analysis_runs_workspace_created
        ON analysis_runs (workspace_id, created_at DESC)
    """,
    """
    CREATE TABLE IF NOT EXISTS defense_layers (
        id TEXT NOT NULL,
        workspace_id TEXT NOT NULL,
        name TEXT NOT NULL,
        code TEXT NOT NULL,
        status TEXT NOT NULL,
        policy_note TEXT NOT NULL,
        inspected_count INTEGER NOT NULL DEFAULT 0,
        blocked_count INTEGER NOT NULL DEFAULT 0,
        effectiveness REAL NOT NULL DEFAULT 0.0,
        updated_at TEXT NOT NULL,
        PRIMARY KEY (id, workspace_id),
        FOREIGN KEY (workspace_id) REFERENCES workspaces(id) ON DELETE CASCADE
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS telemetry_events (
        id INTEGER PRIMARY KEY AUTOINCREMENT,
        workspace_id TEXT NOT NULL,
        timestamp TEXT NOT NULL,
        category TEXT NOT NULL,
        blocked INTEGER NOT NULL,
        containment_ms REAL NOT NULL DEFAULT 0.0,
        source_node_id TEXT,
        target_node_id TEXT,
        defense_layer_id TEXT,
        FOREIGN KEY (workspace_id) REFERENCES workspaces(id) ON DELETE CASCADE
    )
    """,
    """
    CREATE INDEX IF NOT EXISTS idx_telemetry_events_workspace_ts
        ON telemetry_events (workspace_id, timestamp DESC)
    """,
    """
    CREATE TABLE IF NOT EXISTS incidents (
        id TEXT PRIMARY KEY,
        workspace_id TEXT NOT NULL,
        severity TEXT NOT NULL,
        title TEXT NOT NULL,
        affected_component TEXT NOT NULL,
        affected_node_id TEXT NOT NULL,
        status TEXT NOT NULL,
        vector TEXT NOT NULL,
        source_type TEXT NOT NULL,
        created_at TEXT NOT NULL,
        resolved_at TEXT,
        FOREIGN KEY (workspace_id) REFERENCES workspaces(id) ON DELETE CASCADE
    )
    """,
    """
    CREATE INDEX IF NOT EXISTS idx_incidents_workspace_created
        ON incidents (workspace_id, created_at DESC)
    """,
    """
    CREATE TABLE IF NOT EXISTS shadowleak_scans (
        id TEXT PRIMARY KEY,
        workspace_id TEXT NOT NULL,
        overall_exposure_percent REAL NOT NULL,
        vectors_json TEXT NOT NULL,
        created_at TEXT NOT NULL,
        FOREIGN KEY (workspace_id) REFERENCES workspaces(id) ON DELETE CASCADE
    )
    """,
    """
    CREATE INDEX IF NOT EXISTS idx_shadowleak_workspace_created
        ON shadowleak_scans (workspace_id, created_at DESC)
    """,
    """
    CREATE TABLE IF NOT EXISTS whatif_simulations (
        id TEXT PRIMARY KEY,
        workspace_id TEXT NOT NULL,
        scenario_id TEXT NOT NULL,
        scenario_code TEXT NOT NULL,
        target_node_id TEXT NOT NULL,
        result_json TEXT NOT NULL,
        is_active INTEGER NOT NULL DEFAULT 0,
        created_at TEXT NOT NULL,
        FOREIGN KEY (workspace_id) REFERENCES workspaces(id) ON DELETE CASCADE
    )
    """,
    """
    CREATE INDEX IF NOT EXISTS idx_whatif_workspace_created
        ON whatif_simulations (workspace_id, created_at DESC)
    """,
)

# ---------------------------------------------------------------------------
# Version 2: Authentication, RBAC, Sessions & Rate Limiting (Stage 10B)
# ---------------------------------------------------------------------------
V2_DDL_STATEMENTS: Final[tuple[str, ...]] = (
    """
    CREATE TABLE IF NOT EXISTS users (
        id TEXT PRIMARY KEY,
        email TEXT NOT NULL UNIQUE,
        display_name TEXT NOT NULL,
        password_hash TEXT NOT NULL,
        role TEXT NOT NULL CHECK (role IN ('ADMIN', 'OWNER', 'VIEWER')),
        is_active INTEGER NOT NULL DEFAULT 1,
        created_at TEXT NOT NULL,
        updated_at TEXT NOT NULL
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS workspace_memberships (
        workspace_id TEXT NOT NULL,
        user_id TEXT NOT NULL,
        role TEXT NOT NULL CHECK (role IN ('OWNER', 'VIEWER')),
        assigned_by TEXT,
        created_at TEXT NOT NULL,
        PRIMARY KEY (workspace_id, user_id),
        FOREIGN KEY (workspace_id) REFERENCES workspaces(id) ON DELETE CASCADE,
        FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS auth_sessions (
        jti TEXT PRIMARY KEY,
        user_id TEXT NOT NULL,
        issued_at TEXT NOT NULL,
        expires_at TEXT NOT NULL,
        revoked_at TEXT,
        FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
    )
    """,
    """
    CREATE INDEX IF NOT EXISTS idx_auth_sessions_user
        ON auth_sessions (user_id)
    """,
    """
    CREATE TABLE IF NOT EXISTS rate_limit_buckets (
        bucket_key TEXT PRIMARY KEY,
        count INTEGER NOT NULL,
        window_reset_at REAL NOT NULL
    )
    """,
    """
    CREATE INDEX IF NOT EXISTS idx_rate_limit_reset
        ON rate_limit_buckets (window_reset_at)
    """,
)

# ---------------------------------------------------------------------------
# Version 3: Active WhatIf Uniqueness Invariant (Stage 10C.3)
# ---------------------------------------------------------------------------
V3_DDL_STATEMENTS: Final[tuple[str, ...]] = (
    """
    CREATE UNIQUE INDEX IF NOT EXISTS idx_whatif_one_active_per_workspace
        ON whatif_simulations (workspace_id)
        WHERE is_active = 1
    """,
)

# Expected columns used to verify existing schema compatibility rather than blindly stamping.
V1_EXPECTED_COLUMNS: Final[dict[str, frozenset[str]]] = {
    "workspaces": frozenset({"id", "name", "environment", "architecture_json", "created_at", "updated_at"}),
    "node_quarantines": frozenset({"workspace_id", "node_id", "reason", "isolated_at"}),
    "analysis_runs": frozenset({"id", "workspace_id", "architecture_id", "analysis_json", "created_at"}),
    "defense_layers": frozenset(
        {
            "id",
            "workspace_id",
            "name",
            "code",
            "status",
            "policy_note",
            "inspected_count",
            "blocked_count",
            "effectiveness",
            "updated_at",
        }
    ),
    "telemetry_events": frozenset(
        {
            "id",
            "workspace_id",
            "timestamp",
            "category",
            "blocked",
            "containment_ms",
            "source_node_id",
            "target_node_id",
            "defense_layer_id",
        }
    ),
    "incidents": frozenset(
        {
            "id",
            "workspace_id",
            "severity",
            "title",
            "affected_component",
            "affected_node_id",
            "status",
            "vector",
            "source_type",
            "created_at",
            "resolved_at",
        }
    ),
    "shadowleak_scans": frozenset(
        {"id", "workspace_id", "overall_exposure_percent", "vectors_json", "created_at"}
    ),
    "whatif_simulations": frozenset(
        {
            "id",
            "workspace_id",
            "scenario_id",
            "scenario_code",
            "target_node_id",
            "result_json",
            "is_active",
            "created_at",
        }
    ),
}

V2_EXPECTED_COLUMNS: Final[dict[str, frozenset[str]]] = {
    "users": frozenset(
        {
            "id",
            "email",
            "display_name",
            "password_hash",
            "role",
            "is_active",
            "created_at",
            "updated_at",
        }
    ),
    "workspace_memberships": frozenset(
        {"workspace_id", "user_id", "role", "assigned_by", "created_at"}
    ),
    "auth_sessions": frozenset({"jti", "user_id", "issued_at", "expires_at", "revoked_at"}),
    "rate_limit_buckets": frozenset({"bucket_key", "count", "window_reset_at"}),
}

V3_REQUIRED_INDEXES: Final[frozenset[str]] = frozenset({"idx_whatif_one_active_per_workspace"})


def _execute_statements(conn: Any, statements: tuple[str, ...]) -> None:
    for stmt in statements:
        conn.execute(stmt)


# ---------------------------------------------------------------------------
# PostgreSQL DDL & Migration Registry (Versions 1-3, parity with SQLite)
# ---------------------------------------------------------------------------
V1_POSTGRES_DDL_STATEMENTS: Final[tuple[str, ...]] = (
    """
    CREATE TABLE IF NOT EXISTS workspaces (
        id TEXT PRIMARY KEY,
        name TEXT NOT NULL,
        environment TEXT NOT NULL,
        architecture_json TEXT NOT NULL,
        created_at TEXT NOT NULL,
        updated_at TEXT NOT NULL
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS node_quarantines (
        workspace_id TEXT NOT NULL,
        node_id TEXT NOT NULL,
        reason TEXT NOT NULL DEFAULT '',
        isolated_at TEXT NOT NULL,
        PRIMARY KEY (workspace_id, node_id),
        FOREIGN KEY (workspace_id) REFERENCES workspaces(id) ON DELETE CASCADE
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS analysis_runs (
        id TEXT PRIMARY KEY,
        workspace_id TEXT NOT NULL,
        architecture_id TEXT NOT NULL,
        analysis_json TEXT NOT NULL,
        created_at TEXT NOT NULL,
        FOREIGN KEY (workspace_id) REFERENCES workspaces(id) ON DELETE CASCADE
    )
    """,
    """
    CREATE INDEX IF NOT EXISTS idx_analysis_runs_workspace_created
        ON analysis_runs (workspace_id, created_at DESC)
    """,
    """
    CREATE TABLE IF NOT EXISTS defense_layers (
        id TEXT NOT NULL,
        workspace_id TEXT NOT NULL,
        name TEXT NOT NULL,
        code TEXT NOT NULL,
        status TEXT NOT NULL,
        policy_note TEXT NOT NULL,
        inspected_count INTEGER NOT NULL DEFAULT 0,
        blocked_count INTEGER NOT NULL DEFAULT 0,
        effectiveness DOUBLE PRECISION NOT NULL DEFAULT 0.0,
        updated_at TEXT NOT NULL,
        PRIMARY KEY (id, workspace_id),
        FOREIGN KEY (workspace_id) REFERENCES workspaces(id) ON DELETE CASCADE
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS telemetry_events (
        id BIGINT GENERATED BY DEFAULT AS IDENTITY PRIMARY KEY,
        workspace_id TEXT NOT NULL,
        timestamp TEXT NOT NULL,
        category TEXT NOT NULL,
        blocked INTEGER NOT NULL,
        containment_ms DOUBLE PRECISION NOT NULL DEFAULT 0.0,
        source_node_id TEXT,
        target_node_id TEXT,
        defense_layer_id TEXT,
        FOREIGN KEY (workspace_id) REFERENCES workspaces(id) ON DELETE CASCADE
    )
    """,
    """
    CREATE INDEX IF NOT EXISTS idx_telemetry_events_workspace_ts
        ON telemetry_events (workspace_id, timestamp DESC)
    """,
    """
    CREATE TABLE IF NOT EXISTS incidents (
        id TEXT PRIMARY KEY,
        workspace_id TEXT NOT NULL,
        severity TEXT NOT NULL,
        title TEXT NOT NULL,
        affected_component TEXT NOT NULL,
        affected_node_id TEXT NOT NULL,
        status TEXT NOT NULL,
        vector TEXT NOT NULL,
        source_type TEXT NOT NULL,
        created_at TEXT NOT NULL,
        resolved_at TEXT,
        FOREIGN KEY (workspace_id) REFERENCES workspaces(id) ON DELETE CASCADE
    )
    """,
    """
    CREATE INDEX IF NOT EXISTS idx_incidents_workspace_created
        ON incidents (workspace_id, created_at DESC)
    """,
    """
    CREATE TABLE IF NOT EXISTS shadowleak_scans (
        id TEXT PRIMARY KEY,
        workspace_id TEXT NOT NULL,
        overall_exposure_percent DOUBLE PRECISION NOT NULL,
        vectors_json TEXT NOT NULL,
        created_at TEXT NOT NULL,
        FOREIGN KEY (workspace_id) REFERENCES workspaces(id) ON DELETE CASCADE
    )
    """,
    """
    CREATE INDEX IF NOT EXISTS idx_shadowleak_workspace_created
        ON shadowleak_scans (workspace_id, created_at DESC)
    """,
    """
    CREATE TABLE IF NOT EXISTS whatif_simulations (
        id TEXT PRIMARY KEY,
        workspace_id TEXT NOT NULL,
        scenario_id TEXT NOT NULL,
        scenario_code TEXT NOT NULL,
        target_node_id TEXT NOT NULL,
        result_json TEXT NOT NULL,
        is_active INTEGER NOT NULL DEFAULT 0,
        created_at TEXT NOT NULL,
        FOREIGN KEY (workspace_id) REFERENCES workspaces(id) ON DELETE CASCADE
    )
    """,
    """
    CREATE INDEX IF NOT EXISTS idx_whatif_workspace_created
        ON whatif_simulations (workspace_id, created_at DESC)
    """,
)

V2_POSTGRES_DDL_STATEMENTS: Final[tuple[str, ...]] = (
    """
    CREATE TABLE IF NOT EXISTS users (
        id TEXT PRIMARY KEY,
        email TEXT NOT NULL UNIQUE,
        display_name TEXT NOT NULL,
        password_hash TEXT NOT NULL,
        role TEXT NOT NULL CHECK (role IN ('ADMIN', 'OWNER', 'VIEWER')),
        is_active INTEGER NOT NULL DEFAULT 1,
        created_at TEXT NOT NULL,
        updated_at TEXT NOT NULL
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS workspace_memberships (
        workspace_id TEXT NOT NULL,
        user_id TEXT NOT NULL,
        role TEXT NOT NULL CHECK (role IN ('OWNER', 'VIEWER')),
        assigned_by TEXT,
        created_at TEXT NOT NULL,
        PRIMARY KEY (workspace_id, user_id),
        FOREIGN KEY (workspace_id) REFERENCES workspaces(id) ON DELETE CASCADE,
        FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
    )
    """,
    """
    CREATE TABLE IF NOT EXISTS auth_sessions (
        jti TEXT PRIMARY KEY,
        user_id TEXT NOT NULL,
        issued_at TEXT NOT NULL,
        expires_at TEXT NOT NULL,
        revoked_at TEXT,
        FOREIGN KEY (user_id) REFERENCES users(id) ON DELETE CASCADE
    )
    """,
    """
    CREATE INDEX IF NOT EXISTS idx_auth_sessions_user
        ON auth_sessions (user_id)
    """,
    """
    CREATE TABLE IF NOT EXISTS rate_limit_buckets (
        bucket_key TEXT PRIMARY KEY,
        count INTEGER NOT NULL,
        window_reset_at DOUBLE PRECISION NOT NULL
    )
    """,
    """
    CREATE INDEX IF NOT EXISTS idx_rate_limit_reset
        ON rate_limit_buckets (window_reset_at)
    """,
)

V3_POSTGRES_DDL_STATEMENTS: Final[tuple[str, ...]] = (
    """
    CREATE UNIQUE INDEX IF NOT EXISTS idx_whatif_one_active_per_workspace
        ON whatif_simulations (workspace_id)
        WHERE is_active = 1
    """,
)


def _apply_v1_pg_core_schema(conn: Any) -> None:
    _execute_statements(conn, V1_POSTGRES_DDL_STATEMENTS)


def _apply_v2_pg_auth_and_rate_limits(conn: Any) -> None:
    _execute_statements(conn, V2_POSTGRES_DDL_STATEMENTS)


def _apply_v3_pg_whatif_active_unique_index(conn: Any) -> None:
    has_duplicates = conn.execute(
        """
        SELECT 1
        FROM whatif_simulations
        WHERE is_active = 1
        GROUP BY workspace_id
        HAVING COUNT(*) > 1
        LIMIT 1
        """
    ).fetchone()
    if has_duplicates is not None:
        conn.execute(
            """
            UPDATE whatif_simulations
            SET is_active = 0
            WHERE is_active = 1
              AND ctid NOT IN (
                  SELECT (
                      SELECT w2.ctid
                      FROM whatif_simulations w2
                      WHERE w2.workspace_id = w1.workspace_id AND w2.is_active = 1
                      ORDER BY w2.created_at DESC, w2.id DESC, w2.ctid DESC
                      LIMIT 1
                  )
                  FROM (SELECT DISTINCT workspace_id FROM whatif_simulations WHERE is_active = 1) w1
              )
            """
        )
    _execute_statements(conn, V3_POSTGRES_DDL_STATEMENTS)


POSTGRES_MIGRATIONS: Final[tuple[MigrationSpec, ...]] = (
    MigrationSpec(
        version=1,
        name="0001_core_workspace_schema",
        description="Core workspace, quarantine, analysis, defense, telemetry, incident, ShadowLeak, and WhatIf tables.",
        apply=_apply_v1_pg_core_schema,
    ),
    MigrationSpec(
        version=2,
        name="0002_auth_rbac_and_rate_limits",
        description="Users, workspace memberships, server-side auth sessions, and persistent rate-limit buckets.",
        apply=_apply_v2_pg_auth_and_rate_limits,
    ),
    MigrationSpec(
        version=3,
        name="0003_whatif_active_unique_index",
        description="Partial unique index enforcing at most one active WhatIf simulation per workspace.",
        apply=_apply_v3_pg_whatif_active_unique_index,
    ),
)


def _apply_v1_core_schema(conn: sqlite3.Connection) -> None:
    _execute_statements(conn, V1_DDL_STATEMENTS)


def _apply_v2_auth_and_rate_limits(conn: sqlite3.Connection) -> None:
    _execute_statements(conn, V2_DDL_STATEMENTS)


def _apply_v3_whatif_active_unique_index(conn: sqlite3.Connection) -> None:
    """Deactivate stale duplicate active simulations (if any) and enforce <=1 active row per workspace."""
    has_duplicates = conn.execute(
        """
        SELECT 1
        FROM whatif_simulations
        WHERE is_active = 1
        GROUP BY workspace_id
        HAVING COUNT(*) > 1
        LIMIT 1
        """
    ).fetchone()
    if has_duplicates is not None:
        conn.execute(
            """
            UPDATE whatif_simulations
            SET is_active = 0
            WHERE is_active = 1
              AND rowid NOT IN (
                  SELECT (
                      SELECT w2.rowid
                      FROM whatif_simulations w2
                      WHERE w2.workspace_id = w1.workspace_id AND w2.is_active = 1
                      ORDER BY w2.created_at DESC, w2.rowid DESC
                      LIMIT 1
                  )
                  FROM (SELECT DISTINCT workspace_id FROM whatif_simulations WHERE is_active = 1) w1
              )
            """
        )
    _execute_statements(conn, V3_DDL_STATEMENTS)


MIGRATIONS: Final[tuple[MigrationSpec, ...]] = (
    MigrationSpec(
        version=1,
        name="0001_core_workspace_schema",
        description="Core workspace, quarantine, analysis, defense, telemetry, incident, ShadowLeak, and WhatIf tables.",
        apply=_apply_v1_core_schema,
    ),
    MigrationSpec(
        version=2,
        name="0002_auth_rbac_and_rate_limits",
        description="Users, workspace memberships, server-side auth sessions, and persistent rate-limit buckets.",
        apply=_apply_v2_auth_and_rate_limits,
    ),
    MigrationSpec(
        version=3,
        name="0003_whatif_active_unique_index",
        description="Partial unique index enforcing at most one active WhatIf simulation per workspace.",
        apply=_apply_v3_whatif_active_unique_index,
    ),
)


def _list_tables(conn: sqlite3.Connection) -> set[str]:
    rows = conn.execute(
        "SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%'"
    ).fetchall()
    return {str(row[0]) for row in rows}


def _list_indexes(conn: sqlite3.Connection) -> set[str]:
    rows = conn.execute(
        "SELECT name FROM sqlite_master WHERE type = 'index' AND name NOT LIKE 'sqlite_%'"
    ).fetchall()
    return {str(row[0]) for row in rows}


def _table_columns(conn: sqlite3.Connection, table_name: str) -> set[str]:
    rows = conn.execute(f"PRAGMA table_info({table_name});").fetchall()
    return {str(row[1]) for row in rows}


def _verify_table_columns(
    conn: sqlite3.Connection,
    expected: dict[str, frozenset[str]],
    *,
    existing_tables: set[str],
    context_label: str,
) -> None:
    missing_tables = sorted(t for t in expected if t not in existing_tables)
    if missing_tables:
        raise SchemaMigrationError(
            f"Incompatible or incomplete {context_label}: missing expected table(s) {missing_tables}."
        )
    for table_name, req_cols in sorted(expected.items()):
        actual_cols = _table_columns(conn, table_name)
        missing_cols = sorted(req_cols - actual_cols)
        if missing_cols:
            raise SchemaMigrationError(
                f"Incompatible schema in table '{table_name}' ({context_label}): missing column(s) {missing_cols}."
            )


def _detect_unversioned_baseline(conn: sqlite3.Connection) -> int:
    """Verify an unversioned (user_version == 0) database and determine its safe baseline version."""
    existing_tables = _list_tables(conn)
    if not existing_tables or existing_tables == {"schema_migrations"}:
        return 0

    _verify_table_columns(
        conn,
        V1_EXPECTED_COLUMNS,
        existing_tables=existing_tables,
        context_label="legacy core schema at version 0",
    )

    v2_present = [t for t in V2_EXPECTED_COLUMNS if t in existing_tables]
    if not v2_present:
        return 1

    if len(v2_present) < len(V2_EXPECTED_COLUMNS):
        missing_v2 = sorted(t for t in V2_EXPECTED_COLUMNS if t not in existing_tables)
        raise SchemaMigrationError(
            f"Incomplete legacy auth schema at version 0: missing table(s) {missing_v2}."
        )

    _verify_table_columns(
        conn,
        V2_EXPECTED_COLUMNS,
        existing_tables=existing_tables,
        context_label="legacy auth schema at version 0",
    )
    return 2


def _verify_versioned_schema(conn: sqlite3.Connection, version: int) -> None:
    existing_tables = _list_tables(conn)
    if version >= 1:
        _verify_table_columns(
            conn,
            V1_EXPECTED_COLUMNS,
            existing_tables=existing_tables,
            context_label=f"version {version} core schema",
        )
    if version >= 2:
        _verify_table_columns(
            conn,
            V2_EXPECTED_COLUMNS,
            existing_tables=existing_tables,
            context_label=f"version {version} auth schema",
        )
    if version >= 3:
        indexes = _list_indexes(conn)
        missing_idx = sorted(V3_REQUIRED_INDEXES - indexes)
        if missing_idx:
            raise SchemaMigrationError(
                f"Corrupted version {version} schema: missing required index(es) {missing_idx}."
            )


def _validate_migration_registry(migrations: tuple[MigrationSpec, ...]) -> int:
    if not migrations:
        raise SchemaMigrationError("Migration registry is empty.")
    versions = [m.version for m in migrations]
    if len(versions) != len(set(versions)):
        raise SchemaMigrationError("Duplicate migration version detected in migration registry.")
    expected = list(range(1, len(versions) + 1))
    if versions != expected:
        raise SchemaMigrationError(
            f"Migration versions must form contiguous sequence {expected}, got {versions}."
        )
    return migrations[-1].version


def _verify_table_columns_using(
    conn: Any,
    expected: dict[str, frozenset[str]],
    *,
    existing_tables: set[str],
    column_loader: Callable[[Any, str], set[str]],
    context_label: str,
) -> None:
    missing_tables = sorted(t for t in expected if t not in existing_tables)
    if missing_tables:
        raise SchemaMigrationError(
            f"Incompatible or incomplete {context_label}: missing expected table(s) {missing_tables}."
        )
    for table_name, req_cols in sorted(expected.items()):
        actual_cols = column_loader(conn, table_name)
        missing_cols = sorted(req_cols - actual_cols)
        if missing_cols:
            raise SchemaMigrationError(
                f"Incompatible schema in table '{table_name}' ({context_label}): missing column(s) {missing_cols}."
            )


def _list_pg_tables(conn: Any) -> set[str]:
    rows = conn.execute(
        "SELECT tablename AS name FROM pg_tables WHERE schemaname = current_schema()"
    ).fetchall()
    return {str(row["name"]) for row in rows}


def _list_pg_indexes(conn: Any) -> set[str]:
    rows = conn.execute(
        "SELECT indexname AS name FROM pg_indexes WHERE schemaname = current_schema()"
    ).fetchall()
    return {str(row["name"]) for row in rows}


def _table_pg_columns(conn: Any, table_name: str) -> set[str]:
    rows = conn.execute(
        """
        SELECT column_name AS name
        FROM information_schema.columns
        WHERE table_schema = current_schema() AND table_name = ?
        """,
        (table_name,),
    ).fetchall()
    return {str(row["name"]) for row in rows}


def _verify_pg_versioned_schema(conn: Any, version: int) -> None:
    existing_tables = _list_pg_tables(conn)
    if version >= 1:
        _verify_table_columns_using(
            conn,
            V1_EXPECTED_COLUMNS,
            existing_tables=existing_tables,
            column_loader=_table_pg_columns,
            context_label=f"PostgreSQL version {version} core schema",
        )
    if version >= 2:
        _verify_table_columns_using(
            conn,
            V2_EXPECTED_COLUMNS,
            existing_tables=existing_tables,
            column_loader=_table_pg_columns,
            context_label=f"PostgreSQL version {version} auth schema",
        )
    if version >= 3:
        indexes = _list_pg_indexes(conn)
        missing_idx = sorted(V3_REQUIRED_INDEXES - indexes)
        if missing_idx:
            raise SchemaMigrationError(
                f"Corrupted PostgreSQL version {version} schema: missing required index(es) {missing_idx}."
            )


def _read_pg_schema_version(conn: Any) -> int:
    tables = _list_pg_tables(conn)
    if "schema_migrations" not in tables:
        return 0
    row = conn.execute("SELECT COALESCE(MAX(version), 0) AS ver FROM schema_migrations").fetchone()
    return int(row["ver"]) if row is not None else 0


def apply_postgres_migrations(
    conn: DbConnection,
    *,
    migrations: tuple[MigrationSpec, ...] = POSTGRES_MIGRATIONS,
) -> MigrationReport:
    """Verify PostgreSQL schema compatibility and apply pending migrations under advisory lock."""
    from app.db.database import immediate_transaction

    latest_version = _validate_migration_registry(migrations)

    with immediate_transaction(conn, lock_scope="global:schema_migration"):
        previous_version = _read_pg_schema_version(conn)

        if previous_version < 0:
            raise SchemaMigrationError(
                f"Invalid negative PostgreSQL schema version {previous_version}."
            )
        if previous_version > latest_version:
            raise SchemaMigrationError(
                f"Unsupported future PostgreSQL schema version {previous_version}; "
                f"application supports up to version {latest_version}."
            )

        if previous_version == latest_version:
            _verify_pg_versioned_schema(conn, latest_version)
            return MigrationReport(
                previous_version=previous_version,
                detected_baseline=latest_version,
                current_version=latest_version,
                applied_versions=(),
                modified=False,
            )

        if previous_version > 0:
            _verify_pg_versioned_schema(conn, previous_version)
        else:
            existing_tables = _list_pg_tables(conn) - {"schema_migrations"}
            if existing_tables:
                raise SchemaMigrationError(
                    "Unversioned non-empty PostgreSQL schema without schema_migrations tracking; "
                    "refusing automatic migration."
                )

        conn.execute(SCHEMA_MIGRATIONS_TABLE_SQL)
        applied: list[int] = []
        for spec in migrations:
            if spec.version <= previous_version:
                continue
            spec.apply(conn)
            conn.execute(
                """
                INSERT INTO schema_migrations (version, name, applied_at)
                VALUES (?, ?, ?)
                ON CONFLICT (version) DO UPDATE SET
                    name = excluded.name,
                    applied_at = excluded.applied_at
                """,
                (spec.version, spec.name, datetime.now(UTC).isoformat()),
            )
            applied.append(spec.version)

        _verify_pg_versioned_schema(conn, latest_version)
        logger.info(
            "PostgreSQL schema ready at version %s (previous=%s applied=%s).",
            latest_version,
            previous_version,
            applied,
        )
        return MigrationReport(
            previous_version=previous_version,
            detected_baseline=previous_version,
            current_version=latest_version,
            applied_versions=tuple(applied),
            modified=bool(applied),
        )


def apply_migrations(
    conn: Any,
    *,
    migrations: tuple[MigrationSpec, ...] | None = None,
) -> MigrationReport:
    """Verify schema compatibility and apply pending migrations atomically for SQLite or PostgreSQL."""
    if getattr(conn, "dialect", "sqlite") == "postgresql":
        return apply_postgres_migrations(
            conn,
            migrations=migrations if migrations is not None else POSTGRES_MIGRATIONS,
        )

    from app.db.database import immediate_transaction

    sqlite_migrations = migrations if migrations is not None else MIGRATIONS
    latest_version = _validate_migration_registry(sqlite_migrations)
    by_version = {m.version: m for m in sqlite_migrations}

    with immediate_transaction(conn):
        previous_version = int(conn.execute("PRAGMA user_version;").fetchone()[0])

        if previous_version < 0:
            raise SchemaMigrationError(
                f"Invalid negative database schema version {previous_version}."
            )
        if previous_version > latest_version:
            raise SchemaMigrationError(
                f"Unsupported future database schema version {previous_version}; "
                f"application supports up to version {latest_version}."
            )

        if previous_version == latest_version:
            _verify_versioned_schema(conn, latest_version)
            return MigrationReport(
                previous_version=previous_version,
                detected_baseline=latest_version,
                current_version=latest_version,
                applied_versions=(),
                modified=False,
            )

        if previous_version == 0:
            baseline = _detect_unversioned_baseline(conn)
        else:
            _verify_versioned_schema(conn, previous_version)
            baseline = previous_version

        conn.execute(SCHEMA_MIGRATIONS_TABLE_SQL)
        now_iso = datetime.now(UTC).isoformat()

        # Record already-present legacy baseline versions cleanly before advancing.
        if previous_version == 0 and baseline > 0:
            for base_ver in range(1, baseline + 1):
                spec = by_version[base_ver]
                conn.execute(
                    """
                    INSERT OR IGNORE INTO schema_migrations (version, name, applied_at)
                    VALUES (?, ?, ?)
                    """,
                    (spec.version, f"{spec.name} (verified legacy baseline)", now_iso),
                )

        applied: list[int] = []
        for spec in sqlite_migrations:
            if spec.version <= baseline:
                continue
            spec.apply(conn)
            conn.execute(
                """
                INSERT OR REPLACE INTO schema_migrations (version, name, applied_at)
                VALUES (?, ?, ?)
                """,
                (spec.version, spec.name, datetime.now(UTC).isoformat()),
            )
            conn.execute(f"PRAGMA user_version = {int(spec.version)};")
            applied.append(spec.version)

        # If a legacy DB already matched latest_version tables without user_version set, record version.
        if not applied and previous_version < latest_version:
            conn.execute(f"PRAGMA user_version = {int(latest_version)};")

        _verify_versioned_schema(conn, latest_version)
        logger.info(
            "SQLite schema ready at version %s (previous=%s baseline=%s applied=%s).",
            latest_version,
            previous_version,
            baseline,
            applied,
        )
        return MigrationReport(
            previous_version=previous_version,
            detected_baseline=baseline,
            current_version=latest_version,
            applied_versions=tuple(applied),
            modified=True,
        )


def migrate_database(
    db_path: Path | None = None,
    *,
    database_url: str | None = None,
) -> MigrationReport:
    """Open a configured SQLite or PostgreSQL connection, run pending migrations, and return report."""
    from app.db.database import DatabaseError, connection_scope, resolve_db_path

    if database_url is not None:
        try:
            with connection_scope(database_url=database_url) as conn:
                return apply_migrations(conn)
        except SchemaMigrationError:
            raise
        except (DatabaseError, RuntimeError) as exc:
            logger.error("PostgreSQL migration execution failed: %s", type(exc).__name__)
            raise SchemaMigrationError(
                "PostgreSQL schema migration failed; transaction rolled back."
            ) from exc

    resolved = resolve_db_path(db_path)
    try:
        with connection_scope(resolved) as conn:
            return apply_migrations(conn)
    except SchemaMigrationError:
        raise
    except (sqlite3.Error, DatabaseError) as exc:
        logger.error("SQLite migration execution failed: %s", type(exc).__name__)
        raise SchemaMigrationError(
            "Database schema migration failed due to an internal SQLite error; changes were rolled back."
        ) from exc
