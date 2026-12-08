"""Stage 10C.4 Isolated Versioned Database Migration Tests.

All tests operate strictly on temporary databases inside ``tmp_path`` and never
touch ``backend/data/nexus.db``.
"""

from __future__ import annotations

import sqlite3
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from app.core.config import WORKSPACE_SEED_CATALOG
from app.db.database import connection_scope, init_db
from app.db.migrations import (
    LATEST_SCHEMA_VERSION,
    MIGRATIONS,
    MigrationSpec,
    SchemaMigrationError,
    V1_DDL_STATEMENTS,
    V2_DDL_STATEMENTS,
    V3_DDL_STATEMENTS,
    apply_migrations,
    migrate_database,
)
from app.db.repositories import QuarantineRepository, WorkspaceRepository
from app.db.seed import initialize_and_seed_database, seed_workspaces
from app.main import create_app
from app.services.sample_loader import load_sample_architecture


def _seed_raw_sample_workspace(conn: sqlite3.Connection, ws_id: str = "ws-enterprise-mesh") -> None:
    spec = next(item for item in WORKSPACE_SEED_CATALOG if item.id == ws_id)
    arch_json = load_sample_architecture(spec.architecture_file).model_dump_json()
    conn.execute(
        """
        INSERT INTO workspaces (id, name, environment, architecture_json, created_at, updated_at)
        VALUES (?, 'Legacy Enterprise Mesh', 'production', ?, '2025-01-01T00:00:00Z', '2025-01-01T00:00:00Z')
        """,
        (ws_id, arch_json),
    )


def test_fresh_database_migration_creates_versioned_schema(tmp_path: Path) -> None:
    """Fresh DB runs migrations 1->2->3 cleanly and records user_version and schema_migrations."""
    db_file = tmp_path / "fresh_migrated.db"
    report = migrate_database(db_file)

    assert report.previous_version == 0
    assert report.detected_baseline == 0
    assert report.current_version == LATEST_SCHEMA_VERSION
    assert report.applied_versions == (1, 2, 3)
    assert report.modified is True

    with connection_scope(db_file) as conn:
        assert int(conn.execute("PRAGMA user_version;").fetchone()[0]) == LATEST_SCHEMA_VERSION
        assert int(conn.execute("PRAGMA foreign_keys;").fetchone()[0]) == 1
        assert conn.execute("PRAGMA integrity_check;").fetchone()[0] == "ok"

        mig_rows = conn.execute(
            "SELECT version, name FROM schema_migrations ORDER BY version ASC"
        ).fetchall()
        assert [(int(r["version"]), str(r["name"])) for r in mig_rows] == [
            (1, "0001_core_workspace_schema"),
            (2, "0002_auth_rbac_and_rate_limits"),
            (3, "0003_whatif_active_unique_index"),
        ]

        idx_names = {
            str(r[0])
            for r in conn.execute(
                "SELECT name FROM sqlite_master WHERE type='index' AND name NOT LIKE 'sqlite_%'"
            ).fetchall()
        }
        assert "idx_whatif_one_active_per_workspace" in idx_names


def test_legacy_stage1_to_9_database_upgrade_preserves_records(tmp_path: Path) -> None:
    """Legacy Stage 1-9 DB (8 core tables, user_version=0) upgrades 2->3 without data loss."""
    db_file = tmp_path / "legacy_stage9.db"
    raw_conn = sqlite3.connect(str(db_file))
    for stmt in V1_DDL_STATEMENTS:
        raw_conn.execute(stmt)
    _seed_raw_sample_workspace(raw_conn)
    raw_conn.execute(
        "INSERT INTO node_quarantines (workspace_id, node_id, reason, isolated_at) VALUES ('ws-enterprise-mesh', 'support-agent', 'legacy isolation', '2025-02-01T00:00:00Z')"
    )
    raw_conn.commit()
    assert int(raw_conn.execute("PRAGMA user_version;").fetchone()[0]) == 0
    raw_conn.close()

    report = migrate_database(db_file)
    assert report.previous_version == 0
    assert report.detected_baseline == 1
    assert report.current_version == LATEST_SCHEMA_VERSION
    assert report.applied_versions == (2, 3)
    assert report.modified is True

    with connection_scope(db_file) as conn:
        assert int(conn.execute("PRAGMA user_version;").fetchone()[0]) == LATEST_SCHEMA_VERSION
        ws = WorkspaceRepository.get_workspace(conn, "ws-enterprise-mesh")
        assert ws is not None and ws.name == "Legacy Enterprise Mesh"
        assert QuarantineRepository.list_quarantined_nodes(conn, "ws-enterprise-mesh") == [
            "support-agent"
        ]
        # Auth & rate-limit tables added cleanly with FKs active
        with pytest.raises(sqlite3.IntegrityError):
            conn.execute(
                "INSERT INTO workspace_memberships (workspace_id, user_id, role, created_at) VALUES ('ws-enterprise-mesh', 'missing-user', 'OWNER', '2026-01-01T00:00:00Z')"
            )
        assert conn.execute("PRAGMA integrity_check;").fetchone()[0] == "ok"


def test_legacy_stage10b_and_stage10c3_databases_upgrade_preserving_users_and_unique_index(
    tmp_path: Path,
) -> None:
    """Both Stage 10B (no partial index) and Stage 10C.3 (with partial index, user_version=0) upgrade safely."""
    # Case A: Stage 10B schema (12 tables, no partial unique index, duplicate active WhatIf rows + user)
    db_10b = tmp_path / "legacy_10b.db"
    c1 = sqlite3.connect(str(db_10b))
    for stmt in (*V1_DDL_STATEMENTS, *V2_DDL_STATEMENTS):
        c1.execute(stmt)
    _seed_raw_sample_workspace(c1)
    c1.execute(
        """
        INSERT INTO users (id, email, display_name, password_hash, role, is_active, created_at, updated_at)
        VALUES ('usr-legacy', 'legacy@nexus.test', 'Legacy Admin', 'hash', 'ADMIN', 1, '2026-01-01T00:00:00Z', '2026-01-01T00:00:00Z')
        """
    )
    c1.execute(
        """
        INSERT INTO whatif_simulations (id, workspace_id, scenario_id, scenario_code, target_node_id, result_json, is_active, created_at)
        VALUES
          ('whatif-old', 'ws-enterprise-mesh', 's1', 'C1', 'support-agent', '{}', 1, '2025-01-01T00:00:00Z'),
          ('whatif-new', 'ws-enterprise-mesh', 's2', 'C2', 'support-agent', '{}', 1, '2026-01-01T00:00:00Z')
        """
    )
    c1.commit()
    c1.close()

    rep_10b = migrate_database(db_10b)
    assert rep_10b.detected_baseline == 2
    assert rep_10b.applied_versions == (3,)
    assert rep_10b.current_version == 3

    with connection_scope(db_10b) as conn:
        active_ids = [
            str(r[0])
            for r in conn.execute(
                "SELECT id FROM whatif_simulations WHERE workspace_id='ws-enterprise-mesh' AND is_active=1"
            ).fetchall()
        ]
        assert active_ids == ["whatif-new"]
        assert conn.execute("SELECT email FROM users WHERE id='usr-legacy'").fetchone()[0] == "legacy@nexus.test"
        with pytest.raises(sqlite3.IntegrityError):
            conn.execute(
                """
                INSERT INTO whatif_simulations (id, workspace_id, scenario_id, scenario_code, target_node_id, result_json, is_active, created_at)
                VALUES ('whatif-dup', 'ws-enterprise-mesh', 's3', 'C3', 'support-agent', '{}', 1, '2026-02-01T00:00:00Z')
                """
            )
        assert conn.execute("PRAGMA integrity_check;").fetchone()[0] == "ok"

    # Case B: Stage 10C.3 schema (already has partial unique index, user_version=0)
    db_10c3 = tmp_path / "legacy_10c3.db"
    c2 = sqlite3.connect(str(db_10c3))
    for stmt in (*V1_DDL_STATEMENTS, *V2_DDL_STATEMENTS, *V3_DDL_STATEMENTS):
        c2.execute(stmt)
    _seed_raw_sample_workspace(c2)
    c2.execute(
        """
        INSERT INTO whatif_simulations (id, workspace_id, scenario_id, scenario_code, target_node_id, result_json, is_active, created_at)
        VALUES ('whatif-keep', 'ws-enterprise-mesh', 's1', 'C1', 'support-agent', '{}', 1, '2026-01-01T00:00:00Z')
        """
    )
    c2.commit()
    c2.close()

    rep_10c3 = migrate_database(db_10c3)
    assert rep_10c3.current_version == 3
    with connection_scope(db_10c3) as conn:
        assert int(conn.execute("PRAGMA user_version;").fetchone()[0]) == 3
        kept = conn.execute("SELECT id FROM whatif_simulations WHERE is_active = 1").fetchone()
        assert kept is not None and kept[0] == "whatif-keep"
        assert conn.execute("PRAGMA integrity_check;").fetchone()[0] == "ok"


def test_repeated_migration_is_noop_and_preserves_data(tmp_path: Path) -> None:
    """Running migrations again on an up-to-date database modifies nothing."""
    db_file = tmp_path / "repeat.db"
    initialize_and_seed_database(db_file)

    with connection_scope(db_file) as conn:
        before_applied = conn.execute(
            "SELECT applied_at FROM schema_migrations WHERE version = 3"
        ).fetchone()[0]
        before_ws_count = WorkspaceRepository.count_workspaces(conn)

    second_report = migrate_database(db_file)
    assert second_report.previous_version == LATEST_SCHEMA_VERSION
    assert second_report.current_version == LATEST_SCHEMA_VERSION
    assert second_report.applied_versions == ()
    assert second_report.modified is False

    with connection_scope(db_file) as conn:
        after_applied = conn.execute(
            "SELECT applied_at FROM schema_migrations WHERE version = 3"
        ).fetchone()[0]
        assert after_applied == before_applied
        assert WorkspaceRepository.count_workspaces(conn) == before_ws_count


def test_unknown_future_schema_version_and_incomplete_legacy_schemas_fail_safely(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Future schema versions or incomplete/missing legacy schemas fail closed on startup."""
    # 1. Unknown future version rejects migration and fails FastAPI lifespan startup cleanly.
    future_db = tmp_path / "future_v99.db"
    init_db(future_db)
    with connection_scope(future_db) as conn:
        conn.execute("PRAGMA user_version = 99;")

    with pytest.raises(SchemaMigrationError, match="newer|future|supports up to version"):
        migrate_database(future_db)

    monkeypatch.setenv("NEXUS_ENV", "development")
    monkeypatch.setenv("NEXUS_DB_PATH", str(future_db))
    app = create_app()
    with pytest.raises(SchemaMigrationError, match="version 99"):
        with TestClient(app):
            pass

    # 2. Incomplete legacy DB (has workspaces, missing incidents table) refused cleanly.
    incomplete_db = tmp_path / "incomplete_legacy.db"
    c_inc = sqlite3.connect(str(incomplete_db))
    c_inc.execute(V1_DDL_STATEMENTS[0])  # only workspaces table
    c_inc.commit()
    c_inc.close()

    with pytest.raises(SchemaMigrationError, match="missing expected table.*incidents"):
        migrate_database(incomplete_db)

    # 3. Missing required column inside existing legacy table refused cleanly.
    bad_col_db = tmp_path / "bad_column_legacy.db"
    c_col = sqlite3.connect(str(bad_col_db))
    for stmt in V1_DDL_STATEMENTS:
        c_col.execute(stmt)
    c_col.execute("DROP TABLE workspaces;")
    c_col.execute("CREATE TABLE workspaces (id TEXT PRIMARY KEY, name TEXT NOT NULL);")
    c_col.commit()
    c_col.close()

    with pytest.raises(SchemaMigrationError, match="workspaces.*missing column.*architecture_json"):
        migrate_database(bad_col_db)


def test_failed_migration_rolls_back_atomically_without_partial_schema(tmp_path: Path) -> None:
    """If a migration raises mid-step, DDL/DML and PRAGMA user_version roll back cleanly."""
    db_file = tmp_path / "rollback_mig.db"
    # Pre-seed at valid v1 schema + user_version = 1 with existing workspace data.
    with connection_scope(db_file) as conn:
        for stmt in V1_DDL_STATEMENTS:
            conn.execute(stmt)
        _seed_raw_sample_workspace(conn)
        conn.execute("PRAGMA user_version = 1;")

    def broken_v2(conn: sqlite3.Connection) -> None:
        conn.execute("CREATE TABLE partial_should_rollback (id TEXT PRIMARY KEY);")
        raise sqlite3.OperationalError("simulated migration failure mid-upgrade")

    custom_migrations = (
        MIGRATIONS[0],
        MigrationSpec(
            version=2,
            name="0002_broken_step",
            description="Simulated partial migration failure.",
            apply=broken_v2,
        ),
    )

    with pytest.raises(sqlite3.OperationalError, match="simulated migration failure"):
        with connection_scope(db_file) as conn:
            apply_migrations(conn, migrations=custom_migrations)

    with connection_scope(db_file) as conn:
        assert int(conn.execute("PRAGMA user_version;").fetchone()[0]) == 1
        tables = {
            str(r[0])
            for r in conn.execute(
                "SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%'"
            ).fetchall()
        }
        assert "partial_should_rollback" not in tables
        ws = WorkspaceRepository.get_workspace(conn, "ws-enterprise-mesh")
        assert ws is not None and ws.name == "Legacy Enterprise Mesh"
        assert conn.execute("PRAGMA integrity_check;").fetchone()[0] == "ok"


def test_concurrent_migration_and_startup_execution_safe(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Concurrent migration & startup initialization across worker threads preserve integrity."""
    db_file = tmp_path / "concurrent_migrate.db"

    def run_init(_: int) -> int:
        report = migrate_database(db_file)
        return report.current_version

    with ThreadPoolExecutor(max_workers=8) as pool:
        versions = list(pool.map(run_init, range(8)))

    assert versions == [LATEST_SCHEMA_VERSION] * 8

    # Seed workspaces and verify TestClient startup + DB integrity + seeded count.
    seed_workspaces(db_file)
    monkeypatch.setenv("NEXUS_ENV", "production")
    monkeypatch.setenv("NEXUS_DB_PATH", str(db_file))
    monkeypatch.setenv("NEXUS_AUTH_SECRET", "stage10c4-migration-startup-signing-key!")
    monkeypatch.setenv("NEXUS_CORS_ORIGINS", "https://nexus.internal.example")

    with TestClient(create_app()) as client:
        assert client.get("/api/v1/health").status_code == 200

    with connection_scope(db_file) as conn:
        assert WorkspaceRepository.count_workspaces(conn) == len(WORKSPACE_SEED_CATALOG)
        assert int(conn.execute("PRAGMA user_version;").fetchone()[0]) == LATEST_SCHEMA_VERSION
        assert conn.execute("PRAGMA integrity_check;").fetchone()[0] == "ok"
