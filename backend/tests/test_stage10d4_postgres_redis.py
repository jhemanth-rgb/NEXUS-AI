"""Live PostgreSQL 16 + Redis 7 integration, concurrency, parity, and data-migration tests (Stage 10D.4).

Set NEXUS_TEST_PG_URL and NEXUS_TEST_REDIS_URL to execute against live Docker containers:
    NEXUS_TEST_PG_URL=postgresql://nexus:nexus_stage10d4_pw@127.0.0.1:55432/nexus_test
    NEXUS_TEST_REDIS_URL=redis://127.0.0.1:56379/0
"""

from __future__ import annotations

import hashlib
import os
import sqlite3
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import psycopg
import pytest
from fastapi.testclient import TestClient

from app.db.auth_repository import SessionRepository, UserRepository, WorkspaceMembershipRepository
from app.db.database import (
    DuplicateRecordError,
    PostgresConnection,
    close_postgres_pool,
    connection_scope,
    init_db,
)
from app.db.migrate_to_postgres import (
    REPLACE_CONFIRMATION_TOKEN,
    TRANSFER_TABLE_ORDER,
    DataMigrationError,
    migrate_sqlite_to_postgres,
)
from app.db.migrations import (
    LATEST_SCHEMA_VERSION,
    MigrationSpec,
    POSTGRES_MIGRATIONS,
    SchemaMigrationError,
    apply_migrations,
    apply_postgres_migrations,
)
from app.db.repositories import (
    AnalysisRunRepository,
    DefenseLayerRepository,
    IncidentRepository,
    QuarantineRepository,
    ShadowLeakRepository,
    TelemetryRepository,
    WhatIfRepository,
    WorkspaceRepository,
)
from app.db.seed import initialize_and_seed_database, seed_workspaces
from app.main import app
from app.models.auth import AdminUpdateUserRequest, CreateUserRequest
from app.services.auth_service import (
    authenticate_user,
    bootstrap_admin_from_env,
    create_user_account,
    update_user_lifecycle,
)
from app.services.defense_service import evaluate_defense_layers, update_defense_layer_policy
from app.services.rate_limit_service import (
    RateLimitBackendUnavailable,
    RedisRateLimitStore,
    clear_rate_limit_caches,
)
from app.services.sample_loader import load_sample_architecture
from app.services.whatif_engine import clear_whatif_simulation, run_whatif_simulation

TEST_PG_URL = os.getenv("NEXUS_TEST_PG_URL", "").strip()
TEST_REDIS_URL = os.getenv("NEXUS_TEST_REDIS_URL", "").strip()

pytestmark = pytest.mark.skipif(
    not (TEST_PG_URL and TEST_REDIS_URL),
    reason="Live PostgreSQL (NEXUS_TEST_PG_URL) and Redis (NEXUS_TEST_REDIS_URL) required.",
)


def _reset_postgres_schema(dsn: str) -> None:
    close_postgres_pool()
    with psycopg.connect(dsn, autocommit=True) as conn:
        conn.execute("DROP SCHEMA IF EXISTS public CASCADE;")
        conn.execute("CREATE SCHEMA public;")


@pytest.fixture()
def pg_env(monkeypatch: pytest.MonkeyPatch):
    """Provide a clean, isolated PostgreSQL schema and configured Redis env per test."""
    _reset_postgres_schema(TEST_PG_URL)
    clear_rate_limit_caches()
    try:
        from redis import Redis

        Redis.from_url(TEST_REDIS_URL).flushdb()
    except Exception:
        pass

    monkeypatch.setenv("NEXUS_ENV", "production")
    monkeypatch.setenv("NEXUS_AUTH_SECRET", "stage10d4-pg-integration-secret-32chars!")
    monkeypatch.setenv("NEXUS_AUTH_KEY_ID", "pg-test-kid-1")
    monkeypatch.setenv("NEXUS_CORS_ORIGINS", "http://127.0.0.1:8090")
    monkeypatch.setenv("NEXUS_DB_URL", TEST_PG_URL)
    monkeypatch.setenv("NEXUS_DB_POOL_MIN_SIZE", "2")
    monkeypatch.setenv("NEXUS_DB_POOL_MAX_SIZE", "12")
    monkeypatch.setenv("NEXUS_RATE_LIMIT_BACKEND", "redis")
    monkeypatch.setenv("NEXUS_REDIS_URL", TEST_REDIS_URL)
    monkeypatch.setenv("NEXUS_RATE_LIMIT_FAIL_CLOSED", "true")
    monkeypatch.delenv("NEXUS_BOOTSTRAP_ADMIN_EMAIL", raising=False)
    monkeypatch.delenv("NEXUS_BOOTSTRAP_ADMIN_PASSWORD", raising=False)
    yield
    clear_rate_limit_caches()
    close_postgres_pool()


def test_postgres_migrations_rollback_and_concurrent_startup(pg_env: None) -> None:
    # 1. Failing migration step must roll back cleanly without leaving partial DDL
    def _broken_step(conn: object) -> None:
        conn.execute("CREATE TABLE should_rollback (id TEXT PRIMARY KEY)")  # type: ignore[attr-defined]
        raise RuntimeError("simulated ddl failure")

    bad_registry = (
        POSTGRES_MIGRATIONS[0],
        MigrationSpec(version=2, name="0002_broken", description="boom", apply=_broken_step),
    )
    with connection_scope(database_url=TEST_PG_URL) as conn:
        with pytest.raises(RuntimeError, match="simulated ddl failure"):
            apply_postgres_migrations(conn, migrations=bad_registry)

    with connection_scope(database_url=TEST_PG_URL) as conn:
        rows = conn.execute(
            "SELECT tablename FROM pg_tables WHERE schemaname = 'public'"
        ).fetchall()
        assert {str(r["tablename"]) for r in rows} == set()

    # 2. Concurrent startup initialization across 6 worker threads must converge cleanly
    def _worker_boot() -> int:
        initialize_and_seed_database(database_url=TEST_PG_URL)
        with connection_scope(database_url=TEST_PG_URL) as c:
            rep = apply_migrations(c)
            return rep.current_version

    with ThreadPoolExecutor(max_workers=6) as pool:
        versions = list(pool.map(lambda _: _worker_boot(), range(6)))

    assert versions == [LATEST_SCHEMA_VERSION] * 6

    with connection_scope(database_url=TEST_PG_URL) as conn:
        assert WorkspaceRepository.count_workspaces(conn) == 3
        mig_rows = conn.execute("SELECT version FROM schema_migrations ORDER BY version").fetchall()
        assert [int(r["version"]) for r in mig_rows] == [1, 2, 3]
        noop_report = apply_migrations(conn)
        assert noop_report.modified is False
        assert noop_report.applied_versions == ()


def test_postgres_readiness_endpoint_and_rbac_parity(
    pg_env: None, monkeypatch: pytest.MonkeyPatch
) -> None:
    initialize_and_seed_database(database_url=TEST_PG_URL)
    with connection_scope(database_url=TEST_PG_URL) as conn:
        admin = create_user_account(
            conn,
            CreateUserRequest(
                email="pg-admin@nexus.test",
                display_name="PG Admin",
                password="AdminPassword!2026",
                role="ADMIN",
            ),
        )
        owner = create_user_account(
            conn,
            CreateUserRequest(
                email="pg-owner@nexus.test",
                display_name="PG Owner",
                password="OwnerPassword!2026",
                role="OWNER",
            ),
        )
        viewer = create_user_account(
            conn,
            CreateUserRequest(
                email="pg-viewer@nexus.test",
                display_name="PG Viewer",
                password="ViewerPassword!2026",
                role="VIEWER",
            ),
        )
        WorkspaceMembershipRepository.assign_role(
            conn, "ws-enterprise-mesh", owner.id, "OWNER", admin.id
        )
        WorkspaceMembershipRepository.assign_role(
            conn, "ws-enterprise-mesh", viewer.id, "VIEWER", admin.id
        )
        assert admin.role == "ADMIN"

    with TestClient(app) as client:
        ready = client.get("/api/v1/health/ready")
        assert ready.status_code == 200
        body = ready.json()
        assert body["status"] == "ready"
        assert body["database"] == "ok"
        assert body["schema_version"] == LATEST_SCHEMA_VERSION
        assert body["rate_limit_backend"] == "redis"
        assert body["redis"] == "ok"

        # Login & duplicate user handling
        admin_tok = client.post(
            "/api/v1/auth/login",
            json={"email": "pg-admin@nexus.test", "password": "AdminPassword!2026"},
        ).json()["access_token"]
        owner_tok = client.post(
            "/api/v1/auth/login",
            json={"email": "pg-owner@nexus.test", "password": "OwnerPassword!2026"},
        ).json()["access_token"]
        viewer_tok = client.post(
            "/api/v1/auth/login",
            json={"email": "pg-viewer@nexus.test", "password": "ViewerPassword!2026"},
        ).json()["access_token"]

        dup_res = client.post(
            "/api/v1/auth/users",
            headers={"Authorization": f"Bearer {admin_tok}"},
            json={
                "email": "pg-owner@nexus.test",
                "display_name": "Duplicate",
                "password": "AnotherPassword!2026",
                "role": "VIEWER",
            },
        )
        assert dup_res.status_code == 400

        # RBAC cross-workspace and read/write enforcement
        assert client.get(
            "/api/v1/workspaces/ws-finops-swarm/overview",
            headers={"Authorization": f"Bearer {viewer_tok}"},
        ).status_code == 403
        assert client.post(
            "/api/v1/workspaces/ws-enterprise-mesh/nodes/research-agent/quarantine",
            headers={"Authorization": f"Bearer {viewer_tok}"},
            json={"isolated": True, "reason": "Viewer blocked"},
        ).status_code == 403
        assert client.post(
            "/api/v1/workspaces/ws-enterprise-mesh/nodes/research-agent/quarantine",
            headers={"Authorization": f"Bearer {owner_tok}"},
            json={"isolated": True, "reason": "Owner quarantine"},
        ).status_code == 200

        tel_res = client.post(
            "/api/v1/workspaces/ws-enterprise-mesh/telemetry/events",
            headers={"Authorization": f"Bearer {owner_tok}"},
            json={"category": "prompt_injection", "blocked": True, "containment_ms": 14.2},
        )
        assert tel_res.status_code == 201
        assert tel_res.json()["event_id"] >= 1

        ov_res = client.get(
            "/api/v1/workspaces/ws-enterprise-mesh/overview",
            headers={"Authorization": f"Bearer {viewer_tok}"},
        )
        assert ov_res.status_code == 200
        assert "research-agent" in ov_res.json()["quarantined_node_ids"]

    # Verify /health/ready fails closed (503) when Redis is unreachable without leaking URL secrets
    with monkeypatch.context() as m:
        m.setenv("NEXUS_REDIS_URL", "redis://127.0.0.1:59999/0")
        clear_rate_limit_caches()
        with TestClient(app) as client:
            unready = client.get("/api/v1/health/ready")
            assert unready.status_code == 503
            u_body = unready.json()
            assert u_body["status"] == "unready"
            assert u_body["database"] == "ok"
            assert u_body["redis"] == "unavailable"
            assert "59999" not in str(u_body)
            assert "nexus_stage10d4_pw" not in str(u_body)


def test_postgres_concurrency_invariants_last_admin_whatif_defense_and_bootstrap(
    pg_env: None, monkeypatch: pytest.MonkeyPatch
) -> None:
    # A. Concurrent bootstrap_admin_from_env creates exactly 1 admin
    init_db(database_url=TEST_PG_URL)
    seed_workspaces(database_url=TEST_PG_URL)
    monkeypatch.setenv("NEXUS_BOOTSTRAP_ADMIN_EMAIL", "boot-admin@nexus.test")
    monkeypatch.setenv("NEXUS_BOOTSTRAP_ADMIN_PASSWORD", "BootstrapAdmin!2026")

    def _boot_call() -> str | None:
        with connection_scope(database_url=TEST_PG_URL) as c:
            return bootstrap_admin_from_env(c)

    with ThreadPoolExecutor(max_workers=6) as pool:
        boot_ids = list(pool.map(lambda _: _boot_call(), range(6)))

    with connection_scope(database_url=TEST_PG_URL) as conn:
        assert UserRepository.count_admins(conn) == 1
        assert len({bid for bid in boot_ids if bid is not None}) == 1
        admin1 = UserRepository.get_by_email(conn, "boot-admin@nexus.test")
        assert admin1 is not None
        admin2 = create_user_account(
            conn,
            CreateUserRequest(
                email="second-admin@nexus.test",
                display_name="Admin Two",
                password="SecondAdmin!2026",
                role="ADMIN",
            ),
        )
        actor = create_user_account(
            conn,
            CreateUserRequest(
                email="super-actor@nexus.test",
                display_name="Actor",
                password="ActorPassword!2026",
                role="VIEWER",
            ),
        )
        assert actor.id

    # B. Concurrent last-admin deactivation race: at least 1 active admin ALWAYS survives
    def _deactivate_admin(target_id: str) -> bool:
        try:
            with connection_scope(database_url=TEST_PG_URL) as c:
                update_user_lifecycle(
                    c,
                    target_id,
                    AdminUpdateUserRequest(is_active=False),
                    actor_user_id=actor.id,
                )
            return True
        except ValueError:
            return False

    targets = [admin1.id, admin2.id, admin1.id, admin2.id, admin1.id, admin2.id]
    with ThreadPoolExecutor(max_workers=6) as pool:
        outcomes = list(pool.map(_deactivate_admin, targets))

    assert any(outcomes)
    assert not all(outcomes)
    with connection_scope(database_url=TEST_PG_URL) as conn:
        assert UserRepository.count_admins(conn) == 1
        a1_after = UserRepository.get_by_id(conn, admin1.id)
        a2_after = UserRepository.get_by_id(conn, admin2.id)
        assert a1_after is not None and a2_after is not None
        assert (a1_after.is_active ^ a2_after.is_active) is True

    # C. Concurrent WhatIf run & clear preserves <= 1 active row invariant
    def _whatif_worker(idx: int) -> None:
        with connection_scope(database_url=TEST_PG_URL) as c:
            if idx % 4 == 3:
                clear_whatif_simulation(c, "ws-enterprise-mesh")
            else:
                run_whatif_simulation(c, "ws-enterprise-mesh")

    with ThreadPoolExecutor(max_workers=8) as pool:
        list(pool.map(_whatif_worker, range(8)))

    with connection_scope(database_url=TEST_PG_URL) as conn:
        active_row = conn.execute(
            "SELECT COUNT(*) AS cnt FROM whatif_simulations WHERE workspace_id = ? AND is_active = 1",
            ("ws-enterprise-mesh",),
        ).fetchone()
        assert int(active_row["cnt"]) <= 1

    # D. Concurrent defense policy updates on distinct layers do not lose updates
    notes = {
        "input-filtering": "Strict prompt-guard note",
        "tool-permissions": "Strict least-privilege note",
        "memory-isolation": "Strict vault note",
        "output-inspection": "Strict egress DLP note",
    }

    def _update_layer(item: tuple[str, str]) -> None:
        layer_id, note = item
        with connection_scope(database_url=TEST_PG_URL) as c:
            update_defense_layer_policy(c, "ws-enterprise-mesh", layer_id, note)

    with ThreadPoolExecutor(max_workers=4) as pool:
        list(pool.map(_update_layer, list(notes.items())))

    with connection_scope(database_url=TEST_PG_URL) as conn:
        evaluated = evaluate_defense_layers(conn, "ws-enterprise-mesh", persist=False)
        by_id = {layer.id: layer.policy_note for layer in evaluated.layers}
        for lid, expected_note in notes.items():
            assert by_id[lid] == expected_note


def test_live_redis_rate_limiter_atomicity_and_fail_closed(pg_env: None) -> None:
    store = RedisRateLimitStore.from_url(TEST_REDIS_URL)
    assert store.ping() is True

    def _hit(_: int) -> bool:
        return store.hit("stage10d4:concurrent-bucket", limit=5, window_seconds=30, now=1000.0).allowed

    with ThreadPoolExecutor(max_workers=10) as pool:
        results = list(pool.map(_hit, range(12)))

    assert results.count(True) == 5
    assert results.count(False) == 7

    bad_store = RedisRateLimitStore.from_url("redis://127.0.0.1:59999/0")
    assert bad_store.ping() is False
    with pytest.raises(RateLimitBackendUnavailable):
        bad_store.hit("stage10d4:fail-closed", limit=5, window_seconds=30, now=1000.0)


def test_sqlite_to_postgres_migration_dry_run_copy_sequence_and_rollback(
    pg_env: None, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # Build rich local source SQLite database containing rows across ALL 12 schema tables
    src_db = tmp_path / "source_rich.db"
    monkeypatch.delenv("NEXUS_DB_URL", raising=False)
    monkeypatch.setenv("NEXUS_DB_PATH", str(src_db))

    initialize_and_seed_database(src_db)
    with connection_scope(src_db) as sconn:
        admin = create_user_account(
            sconn,
            CreateUserRequest(
                email="mig-admin@nexus.test",
                display_name="Migration Admin",
                password="MigAdminPass!2026",
                role="ADMIN",
            ),
        )
        viewer = create_user_account(
            sconn,
            CreateUserRequest(
                email="mig-viewer@nexus.test",
                display_name="Migration Viewer",
                password="MigViewerPass!2026",
                role="VIEWER",
            ),
        )
        WorkspaceMembershipRepository.assign_role(
            sconn, "ws-enterprise-mesh", admin.id, "OWNER", admin.id
        )
        sconn.execute(
            "INSERT INTO workspace_memberships (workspace_id, user_id, role, assigned_by, created_at) VALUES (?, ?, ?, NULL, ?)",
            ("ws-finops-swarm", viewer.id, "VIEWER", "2026-12-08T00:00:00+00:00"),
        )
        tok1 = authenticate_user(sconn, "mig-admin@nexus.test", "MigAdminPass!2026")
        tok2 = authenticate_user(sconn, "mig-viewer@nexus.test", "MigViewerPass!2026")
        assert tok1.access_token and tok2.access_token
        SessionRepository.revoke_session(sconn, tok2.user.session_jti)

        QuarantineRepository.set_quarantine(
            sconn, "ws-enterprise-mesh", "research-agent", True, "Migrated quarantine"
        )
        update_defense_layer_policy(sconn, "ws-enterprise-mesh", "input-filtering", "Migrated DLP note")
        id1 = TelemetryRepository.record_event(
            sconn,
            "ws-enterprise-mesh",
            "prompt_injection",
            True,
            9.5,
            source_node_id="api-gateway",
            target_node_id="orchestrator",
            defense_layer_id="input-filtering",
        )
        id2 = TelemetryRepository.record_event(sconn, "ws-enterprise-mesh", "tool_hijack", False, 0.0)
        assert id2 > id1
        # Simulate historical deletion gap (max id = 42) with nullable fields unset
        sconn.execute(
            "INSERT INTO telemetry_events (id, workspace_id, timestamp, category, blocked, containment_ms, source_node_id, target_node_id, defense_layer_id) VALUES (?, ?, ?, ?, ?, ?, NULL, NULL, NULL)",
            (42, "ws-enterprise-mesh", "2026-12-08T00:00:00Z", "shadow_exfil", 1, 18.25),
        )
        IncidentRepository.upsert_incident(
            sconn,
            "INC-MIG-OPEN",
            "ws-enterprise-mesh",
            "HIGH",
            "Migrated Open Incident",
            "Support Agent",
            "support-agent",
            "INVESTIGATING",
            "SPOF",
            "structural",
        )
        IncidentRepository.upsert_incident(
            sconn,
            "INC-MIG-RESOLVED",
            "ws-enterprise-mesh",
            "CRITICAL",
            "Migrated Resolved Incident",
            "External Tools",
            "external-tools",
            "CONTAINED",
            "ShadowLeak",
            "shadowleak",
        )
        IncidentRepository.update_incident_status(
            sconn,
            "ws-enterprise-mesh",
            "INC-MIG-RESOLVED",
            "CONTAINED",
            "2026-12-08T01:02:03+00:00",
        )
        ShadowLeakRepository.save_scan(sconn, "ws-enterprise-mesh", 58.7, [{"channel": "db->ext"}])
        WhatIfRepository.save_simulation(
            sconn, "ws-enterprise-mesh", "WHATIF-0", "C0", "support-agent", {"score": 68.0}, mark_active=False
        )
        WhatIfRepository.save_simulation(
            sconn, "ws-enterprise-mesh", "WHATIF-1", "C1", "support-agent", {"score": 70.1}, mark_active=True
        )
        arch = load_sample_architecture()
        from app.services.graph_engine import analyze_architecture

        AnalysisRunRepository.save_analysis_run(sconn, "ws-enterprise-mesh", analyze_architecture(arch))
        sconn.execute(
            "INSERT INTO rate_limit_buckets (bucket_key, count, window_reset_at) VALUES (?, ?, ?)",
            ("mig:bucket:1", 3, 1796000123.5),
        )

    # Checkpoint SQLite WAL into main file and hash before dry-run/copy
    raw_src = sqlite3.connect(str(src_db))
    raw_src.execute("PRAGMA wal_checkpoint(TRUNCATE);")
    raw_src.close()
    src_sha_before = hashlib.sha256(src_db.read_bytes()).hexdigest()

    # Verify all 12 schema tables are populated in our source fixture
    expected_tables = [t for t, _ in TRANSFER_TABLE_ORDER]
    assert len(expected_tables) == 12

    # 1. Dry-run must NOT modify source SQLite OR empty PostgreSQL
    dry_report = migrate_sqlite_to_postgres(src_db, TEST_PG_URL, dry_run=True)
    assert dry_report.dry_run is True
    assert dry_report.target_schema_version == 0
    assert all(dry_report.row_counts[t] >= 1 for t in expected_tables)
    assert dry_report.row_counts["telemetry_events"] == 3
    assert hashlib.sha256(src_db.read_bytes()).hexdigest() == src_sha_before
    with psycopg.connect(TEST_PG_URL) as raw_pg:
        tables = raw_pg.execute(
            "SELECT tablename FROM pg_tables WHERE schemaname = 'public'"
        ).fetchall()
        assert tables == []

    # 2. Live atomic migration copies all 12 tables cleanly & preserves identity sequence + nulls
    live_report = migrate_sqlite_to_postgres(src_db, TEST_PG_URL)
    assert live_report.dry_run is False
    assert live_report.verified is True
    assert live_report.target_schema_version == LATEST_SCHEMA_VERSION
    assert live_report.telemetry_sequence_value == 42
    assert all(live_report.row_counts[t] == dry_report.row_counts[t] for t in expected_tables)
    assert hashlib.sha256(src_db.read_bytes()).hexdigest() == src_sha_before

    monkeypatch.setenv("NEXUS_DB_URL", TEST_PG_URL)
    with connection_scope(database_url=TEST_PG_URL) as pconn:
        assert isinstance(pconn, PostgresConnection)
        assert QuarantineRepository.list_quarantined_nodes(pconn, "ws-enterprise-mesh") == ["research-agent"]
        next_id_43 = TelemetryRepository.record_event(
            pconn, "ws-enterprise-mesh", "memory_poisoning", True, 11.0
        )
        next_id_44 = TelemetryRepository.record_event(
            pconn, "ws-enterprise-mesh", "prompt_injection", False, 0.0
        )
        assert (next_id_43, next_id_44) == (43, 44)
        # Nullable fields preserved
        null_tel = pconn.execute("SELECT source_node_id FROM telemetry_events WHERE id = 42").fetchone()
        assert null_tel is not None and null_tel["source_node_id"] is None
        sess_rows = {
            r["jti"]: r["revoked_at"]
            for r in pconn.execute("SELECT jti, revoked_at FROM auth_sessions").fetchall()
        }
        assert sess_rows[tok1.user.session_jti] is None
        assert sess_rows[tok2.user.session_jti] is not None
        rl_row = pconn.execute("SELECT count, window_reset_at FROM rate_limit_buckets WHERE bucket_key = ?", ("mig:bucket:1",)).fetchone()
        assert rl_row is not None and int(rl_row["count"]) == 3
        assert WhatIfRepository.get_active_simulation(pconn, "ws-enterprise-mesh") is not None

    # 3. Non-empty target safety rejection without explicit replace confirmation
    with pytest.raises(DataMigrationError, match="non-empty"):
        migrate_sqlite_to_postgres(src_db, TEST_PG_URL)
    with pytest.raises(DataMigrationError, match="Explicit confirmation"):
        migrate_sqlite_to_postgres(src_db, TEST_PG_URL, replace_existing=True, confirm_replace="wrong")

    # 4. Simulated mid-transfer failure AFTER sequence reset rolls back BOTH table rows AND sequence state
    def _boom(_conn: object) -> None:
        raise DataMigrationError("forced mid-transfer failure after sequence adjustment")

    with pytest.raises(DataMigrationError, match="forced mid-transfer failure"):
        migrate_sqlite_to_postgres(
            src_db,
            TEST_PG_URL,
            replace_existing=True,
            confirm_replace=REPLACE_CONFIRMATION_TOKEN,
            _before_commit_hook=_boom,
        )
    with connection_scope(database_url=TEST_PG_URL) as pconn:
        # Rows 43 & 44 created before the failed overwrite must still exist
        assert pconn.execute("SELECT id FROM telemetry_events WHERE id = 44").fetchone() is not None
        # Transactional sequence rollback guarantee: next generated telemetry ID MUST be 45 (not reset to 43!)
        next_id_45 = TelemetryRepository.record_event(
            pconn, "ws-enterprise-mesh", "tool_hijack", True, 5.0
        )
        assert next_id_45 == 45

    # 5. Confirmed atomic replace succeeds cleanly and resets next generated ID to 43
    rep_replace = migrate_sqlite_to_postgres(
        src_db,
        TEST_PG_URL,
        replace_existing=True,
        confirm_replace=REPLACE_CONFIRMATION_TOKEN,
    )
    assert rep_replace.replaced_existing is True
    assert rep_replace.row_counts["telemetry_events"] == 3
    with connection_scope(database_url=TEST_PG_URL) as pconn:
        next_after_replace = TelemetryRepository.record_event(
            pconn, "ws-enterprise-mesh", "prompt_injection", True, 6.0
        )
        assert next_after_replace == 43
