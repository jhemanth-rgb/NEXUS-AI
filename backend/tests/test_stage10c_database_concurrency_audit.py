"""Stage 10C.1 Isolated Database Architecture & Concurrency Audit Tests.

All tests execute exclusively against isolated temporary SQLite databases in
`tmp_path` (`NEXUS_DB_PATH`) without touching `backend/data/nexus.db`.
"""

from __future__ import annotations

import sqlite3
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from app.core.config import WORKSPACE_SEED_CATALOG
from app.db import database as db_module
from app.db.auth_repository import SessionRepository, UserRepository, WorkspaceMembershipRepository
from app.db.database import connection_scope, init_db
from app.db.repositories import (
    DefenseLayerRepository,
    IncidentRepository,
    QuarantineRepository,
    ShadowLeakRepository,
    TelemetryRepository,
    WhatIfRepository,
    WorkspaceRepository,
)
from app.db.seed import seed_workspaces
from app.main import create_app
from app.models.auth import AdminUpdateUserRequest, CreateUserRequest
from app.services.auth_service import create_user_account, hash_password, update_user_lifecycle
from app.services.defense_service import evaluate_defense_layers, update_defense_layer_policy
from app.services.incident_service import sync_structural_incidents, update_incident_status
from app.services.rate_limit_service import (
    SqliteRateLimitStore,
    clear_rate_limit_caches,
    set_rate_limit_store_override,
)
from app.services.telemetry_service import record_telemetry_event
from app.services.whatif_engine import (
    clear_whatif_simulation,
    get_active_whatif_simulation,
    run_whatif_simulation,
)

TEST_SECRET = "stage10c1-db-concurrency-audit-signing-key!!"
ADMIN_EMAIL = "db-audit-admin@nexus.test"
ADMIN_PASS = "DbAuditAdmin!2026"
TRUSTED_ORIGIN = "https://nexus.internal.example"


@pytest.fixture(autouse=True)
def _reset_rate_limit_state() -> object:
    clear_rate_limit_caches()
    set_rate_limit_store_override(None)
    yield
    clear_rate_limit_caches()
    set_rate_limit_store_override(None)


def _configure_temp_prod_env(monkeypatch: pytest.MonkeyPatch, db_file: Path) -> None:
    monkeypatch.setenv("NEXUS_ENV", "production")
    monkeypatch.setenv("NEXUS_DB_PATH", str(db_file))
    monkeypatch.setenv("NEXUS_AUTH_SECRET", TEST_SECRET)
    monkeypatch.setenv("NEXUS_CORS_ORIGINS", TRUSTED_ORIGIN)
    monkeypatch.setenv("NEXUS_BOOTSTRAP_ADMIN_EMAIL", ADMIN_EMAIL)
    monkeypatch.setenv("NEXUS_BOOTSTRAP_ADMIN_PASSWORD", ADMIN_PASS)


def test_all_get_endpoints_succeed_under_sqlite_query_only(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Verify every GET endpoint operates purely read-only when SQLite enforces query_only."""
    db_file = tmp_path / "readonly_audit.db"
    _configure_temp_prod_env(monkeypatch, db_file)
    app = create_app()

    with TestClient(app) as client:
        login_resp = client.post(
            "/api/v1/auth/login",
            json={"email": ADMIN_EMAIL, "password": ADMIN_PASS},
        )
        assert login_resp.status_code == 200
        headers = {"Authorization": f"Bearer {login_resp.json()['access_token']}"}

        # Enable SQLite PRAGMA query_only = ON per connection during GET route phase.
        orig_get_conn = db_module.get_connection

        def readonly_connection(db_path: Path | None = None) -> sqlite3.Connection:
            conn = orig_get_conn(db_path)
            conn.execute("PRAGMA query_only = ON;")
            return conn

        monkeypatch.setattr(db_module, "get_connection", readonly_connection)
        ws_id = WORKSPACE_SEED_CATALOG[0].id
        get_paths = [
            "/api/v1/health",
            "/api/v1/health/ready",
            "/api/v1/auth/me",
            "/api/v1/auth/users",
            "/api/v1/architectures/sample",
            "/api/v1/workspaces",
            f"/api/v1/workspaces/{ws_id}/architecture",
            f"/api/v1/workspaces/{ws_id}/overview",
            f"/api/v1/workspaces/{ws_id}/resilience",
            f"/api/v1/workspaces/{ws_id}/defense-layers",
            f"/api/v1/workspaces/{ws_id}/risk-matrix",
            f"/api/v1/workspaces/{ws_id}/attack-pressure",
            f"/api/v1/workspaces/{ws_id}/incidents",
            f"/api/v1/workspaces/{ws_id}/shadowleak",
            f"/api/v1/workspaces/{ws_id}/whatif/scenarios",
            f"/api/v1/workspaces/{ws_id}/whatif/active",
        ]
        for path in get_paths:
            resp = client.get(path, headers=headers)
            assert resp.status_code == 200, f"{path} failed under PRAGMA query_only: {resp.text}"


def test_transaction_rollback_and_cascade_integrity(tmp_path: Path) -> None:
    """Verify connection_scope rollback on failure and ON DELETE CASCADE integrity."""
    db_file = tmp_path / "integrity_audit.db"
    init_db(db_file)
    seed_workspaces(db_file)
    ws_id = WORKSPACE_SEED_CATALOG[0].id

    # 1. Partial writes inside connection_scope must roll back atomically on error.
    with pytest.raises(RuntimeError, match="injected abort"):
        with connection_scope(db_file) as conn:
            QuarantineRepository.set_quarantine(conn, ws_id, "api-gw", True, "rollback test")
            TelemetryRepository.record_event(conn, ws_id, "prompt_injection", True, 12.0)
            raise RuntimeError("injected abort")

    with connection_scope(db_file) as conn:
        assert QuarantineRepository.list_quarantined_nodes(conn, ws_id) == []
        assert TelemetryRepository.list_events(conn, ws_id) == []

        # 2. Populate dependent rows and verify ON DELETE CASCADE across workspace & user.
        QuarantineRepository.set_quarantine(conn, ws_id, "api-gw", True, "cascade test")
        TelemetryRepository.record_event(conn, ws_id, "prompt_injection", True, 5.0)
        ShadowLeakRepository.save_scan(conn, ws_id, 10.0, [])
        WhatIfRepository.save_simulation(conn, ws_id, "s1", "C1", "api-gw", {}, mark_active=True)

        user = UserRepository.create_user(
            conn, "member@nexus.test", "Member", hash_password("Password!123"), "VIEWER"
        )
        WorkspaceMembershipRepository.assign_role(conn, ws_id, user.id, "VIEWER", "test")
        SessionRepository.create_session(conn, "ses-1", user.id, "2026-01-01T00:00:00Z", "2099-01-01T00:00:00Z")

        # Stage 10C.3 MED-01 partial unique index enforces <=1 active WhatIf row per workspace in SQLite.
        with pytest.raises(sqlite3.IntegrityError):
            conn.execute(
                """
                INSERT INTO whatif_simulations (id, workspace_id, scenario_id, scenario_code, target_node_id, result_json, is_active, created_at)
                VALUES ('whatif-dup', ?, 's2', 'C2', 'api-gw', '{}', 1, '2026-01-01T00:00:00Z')
                """,
                (ws_id,),
            )
        active_count = conn.execute(
            "SELECT COUNT(*) AS cnt FROM whatif_simulations WHERE workspace_id = ? AND is_active = 1",
            (ws_id,),
        ).fetchone()["cnt"]
        assert active_count == 1

        conn.execute("DELETE FROM workspaces WHERE id = ?", (ws_id,))
        assert QuarantineRepository.list_quarantined_nodes(conn, ws_id) == []
        assert TelemetryRepository.list_events(conn, ws_id) == []
        assert ShadowLeakRepository.get_latest_scan(conn, ws_id) is None
        assert WhatIfRepository.get_active_simulation(conn, ws_id) is None
        assert WorkspaceMembershipRepository.get_user_workspace_roles(conn, user.id) == {}

        conn.execute("DELETE FROM users WHERE id = ?", (user.id,))
        sessions_left = conn.execute(
            "SELECT COUNT(*) AS cnt FROM auth_sessions WHERE user_id = ?", (user.id,)
        ).fetchone()["cnt"]
        assert sessions_left == 0


def test_concurrent_sqlite_rate_limit_and_telemetry_writes_no_lost_events(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Verify multi-threaded WAL writes for rate-limit buckets and telemetry preserve all rows."""
    db_file = tmp_path / "concurrent_wal.db"
    _configure_temp_prod_env(monkeypatch, db_file)
    init_db(db_file)
    seed_workspaces(db_file)
    ws_id = WORKSPACE_SEED_CATALOG[0].id
    store = SqliteRateLimitStore()

    def worker(idx: int) -> int:
        decision = store.hit("audit:concurrent-key", limit=100, window_seconds=60, now=1_700_000_000.0)
        with connection_scope(db_file) as conn:
            event_id = record_telemetry_event(
                conn=conn,
                workspace_id=ws_id,
                category="prompt_injection",
                blocked=(idx % 2 == 0),
                containment_ms=15.0 + idx,
            )
            if idx % 3 == 0:
                QuarantineRepository.set_quarantine(conn, ws_id, "api-gateway", True, f"thread-{idx}")
        assert decision.allowed is True
        return event_id

    with ThreadPoolExecutor(max_workers=12) as pool:
        event_ids = list(pool.map(worker, range(24)))

    assert len(event_ids) == 24
    assert len(set(event_ids)) == 24

    with connection_scope(db_file) as conn:
        events = TelemetryRepository.list_events(conn, ws_id)
        assert len(events) == 24
        bucket_row = conn.execute(
            "SELECT count FROM rate_limit_buckets WHERE bucket_key = 'audit:concurrent-key'"
        ).fetchone()
        assert bucket_row is not None
        assert int(bucket_row["count"]) == 24
        integrity = conn.execute("PRAGMA integrity_check;").fetchone()[0]
        assert integrity == "ok"


def test_concurrent_last_admin_deactivation_prevented_by_immediate_transaction(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Verify BEGIN IMMEDIATE serializes concurrent ADMIN deactivations and leaves 1 active admin."""
    db_file = tmp_path / "admin_race_fixed.db"
    init_db(db_file)
    with connection_scope(db_file) as conn:
        a1 = UserRepository.create_user(conn, "admin1@nexus.test", "A1", hash_password("Password!123"), "ADMIN")
        a2 = UserRepository.create_user(conn, "admin2@nexus.test", "A2", hash_password("Password!123"), "ADMIN")
        SessionRepository.create_session(conn, "ses-a1", a1.id, "2026-01-01T00:00:00Z", "2099-01-01T00:00:00Z")
        SessionRepository.create_session(conn, "ses-a2", a2.id, "2026-01-01T00:00:00Z", "2099-01-01T00:00:00Z")

    # Force Thread 1 to pause while holding BEGIN IMMEDIATE inside count_admins so Thread 2 contends.
    first_entered = threading.Event()
    orig_count_admins = UserRepository.count_admins
    hook_lock = threading.Lock()
    paused_once = False

    def slowed_count_admins(conn: sqlite3.Connection) -> int:
        nonlocal paused_once
        cnt = orig_count_admins(conn)
        with hook_lock:
            should_pause = not paused_once
            paused_once = True
        if should_pause:
            first_entered.set()
            time.sleep(0.08)
        return cnt

    monkeypatch.setattr(UserRepository, "count_admins", staticmethod(slowed_count_admins))

    results: list[tuple[str, object]] = []
    results_lock = threading.Lock()

    def deactivate_other(target_id: str, actor_id: str, wait_for_first: bool) -> None:
        if wait_for_first:
            first_entered.wait(timeout=3.0)
        try:
            with connection_scope(db_file) as conn:
                summary = update_user_lifecycle(
                    conn,
                    target_id,
                    AdminUpdateUserRequest(is_active=False),
                    actor_user_id=actor_id,
                )
                with results_lock:
                    results.append(("ok", summary.id))
        except Exception as exc:
            with results_lock:
                results.append(("err", exc))

    t1 = threading.Thread(target=deactivate_other, args=(a1.id, a2.id, False))
    t2 = threading.Thread(target=deactivate_other, args=(a2.id, a1.id, True))
    t1.start()
    t2.start()
    t1.join(timeout=5.0)
    t2.join(timeout=5.0)

    monkeypatch.undo()

    ok_results = [val for kind, val in results if kind == "ok"]
    err_results = [val for kind, val in results if kind == "err"]
    assert len(ok_results) == 1
    assert len(err_results) == 1
    assert isinstance(err_results[0], ValueError)
    assert "last active administrator" in str(err_results[0]).lower()

    with connection_scope(db_file) as conn:
        assert UserRepository.count_admins(conn) == 1
        a1_after = UserRepository.get_by_id(conn, a1.id)
        a2_after = UserRepository.get_by_id(conn, a2.id)
        assert a1_after is not None and a2_after is not None
        assert (a1_after.is_active, a2_after.is_active) == (False, True)
        # Deactivated admin's session is revoked; surviving admin's session remains active.
        assert not SessionRepository.is_session_active(conn, "ses-a1", a1.id, "2026-06-01T00:00:00Z")
        assert SessionRepository.is_session_active(conn, "ses-a2", a2.id, "2026-06-01T00:00:00Z")

        # Verify rollback atomicity when a mid-transaction failure occurs after lifecycle update.
        with pytest.raises(RuntimeError, match="forced lifecycle rollback"):
            orig_revoke = SessionRepository.revoke_all_user_sessions

            def failing_revoke(c: sqlite3.Connection, uid: str) -> int:
                orig_revoke(c, uid)
                raise RuntimeError("forced lifecycle rollback")

            monkeypatch.setattr(SessionRepository, "revoke_all_user_sessions", staticmethod(failing_revoke))
            update_user_lifecycle(
                conn,
                a1.id,
                AdminUpdateUserRequest(is_active=True),
                actor_user_id=a2.id,
            )

        monkeypatch.undo()
        a1_rolled_back = UserRepository.get_by_id(conn, a1.id)
        assert a1_rolled_back is not None and a1_rolled_back.is_active is False


def test_concurrent_defense_policy_updates_preserve_both_notes_and_metrics(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Verify concurrent PATCHes to different defense layers and posture sync never drop notes."""
    db_file = tmp_path / "defense_race_fixed.db"
    init_db(db_file)
    seed_workspaces(db_file)
    ws_id = WORKSPACE_SEED_CATALOG[0].id

    with connection_scope(db_file) as conn:
        update_defense_layer_policy(conn, ws_id, "input-filtering", "Baseline note A")
        update_defense_layer_policy(conn, ws_id, "output-inspection", "Baseline note B")

    first_read_done = threading.Event()
    orig_list_layers = DefenseLayerRepository.list_defense_layers
    pause_lock = threading.Lock()
    paused_once = False

    def slowed_list_layers(conn: sqlite3.Connection, workspace_id: str) -> list[dict[str, object]]:
        nonlocal paused_once
        rows = orig_list_layers(conn, workspace_id)
        with pause_lock:
            should_pause = not paused_once
            paused_once = True
        if should_pause:
            first_read_done.set()
            time.sleep(0.08)
        return rows

    monkeypatch.setattr(DefenseLayerRepository, "list_defense_layers", staticmethod(slowed_list_layers))

    errors: list[Exception] = []

    def patch_layer(layer_id: str, note: str, wait_for_first: bool) -> None:
        if wait_for_first:
            first_read_done.wait(timeout=3.0)
        try:
            with connection_scope(db_file) as conn:
                update_defense_layer_policy(conn, ws_id, layer_id, note)
        except Exception as exc:  # pragma: no cover
            errors.append(exc)

    def refresh_posture() -> None:
        first_read_done.wait(timeout=3.0)
        try:
            with connection_scope(db_file) as conn:
                evaluate_defense_layers(conn, ws_id, persist=True)
        except Exception as exc:  # pragma: no cover
            errors.append(exc)

    t1 = threading.Thread(target=patch_layer, args=("input-filtering", "Concurrent Note A", False))
    t2 = threading.Thread(target=patch_layer, args=("output-inspection", "Concurrent Note B", True))
    t3 = threading.Thread(target=refresh_posture)
    t1.start()
    t2.start()
    t3.start()
    t1.join(timeout=5.0)
    t2.join(timeout=5.0)
    t3.join(timeout=5.0)

    monkeypatch.undo()
    assert errors == []

    with connection_scope(db_file) as conn:
        rows = {row["id"]: row for row in orig_list_layers(conn, ws_id)}
        assert rows["input-filtering"]["policy_note"] == "Concurrent Note A"
        assert rows["output-inspection"]["policy_note"] == "Concurrent Note B"

        computed = evaluate_defense_layers(conn, ws_id, persist=False)
        for item in computed.layers:
            if item.id in rows:
                assert float(rows[item.id]["effectiveness"]) == item.effectiveness
                assert str(rows[item.id]["status"]) == item.status
                assert int(rows[item.id]["inspected_count"]) == item.inspected_count
                assert int(rows[item.id]["blocked_count"]) == item.blocked_count


def test_whatif_partial_unique_index_backward_compat_and_concurrent_run_clear(
    tmp_path: Path,
) -> None:
    """Verify MED-01: legacy active duplicates normalize safely and concurrent WhatIf/quarantine serialize."""
    db_file = tmp_path / "whatif_med01.db"
    init_db(db_file)
    seed_workspaces(db_file)
    ws_id = WORKSPACE_SEED_CATALOG[0].id

    # Simulate legacy v2 DB state without the partial unique index and with 2 active rows.
    with connection_scope(db_file) as conn:
        conn.execute("DROP INDEX idx_whatif_one_active_per_workspace;")
        conn.execute("PRAGMA user_version = 2;")
        conn.execute(
            """
            INSERT INTO whatif_simulations (id, workspace_id, scenario_id, scenario_code, target_node_id, result_json, is_active, created_at)
            VALUES
              ('whatif-legacy-old', ?, 's1', 'C1', 'api-gateway', '{}', 1, '2025-01-01T00:00:00Z'),
              ('whatif-legacy-new', ?, 's2', 'C2', 'api-gateway', '{}', 1, '2026-01-01T00:00:00Z')
            """,
            (ws_id, ws_id),
        )

    # Re-running init_db normalizes legacy duplicate active rows and installs the partial unique index.
    init_db(db_file)
    with connection_scope(db_file) as conn:
        active_rows = conn.execute(
            "SELECT id FROM whatif_simulations WHERE workspace_id = ? AND is_active = 1",
            (ws_id,),
        ).fetchall()
        assert [str(r["id"]) for r in active_rows] == ["whatif-legacy-new"]
        clear_whatif_simulation(conn, ws_id)

    errors: list[Exception] = []

    def op(idx: int) -> None:
        try:
            with connection_scope(db_file) as conn:
                if idx % 3 == 0:
                    run_whatif_simulation(conn, ws_id)
                elif idx % 3 == 1:
                    QuarantineRepository.set_quarantine(conn, ws_id, "support-agent", idx % 2 == 1, f"step-{idx}")
                    sync_structural_incidents(conn, ws_id)
                else:
                    clear_whatif_simulation(conn, ws_id)
        except Exception as exc:  # pragma: no cover
            errors.append(exc)

    with ThreadPoolExecutor(max_workers=8) as pool:
        list(pool.map(op, range(18)))

    assert errors == []
    with connection_scope(db_file) as conn:
        active_cnt = int(
            conn.execute(
                "SELECT COUNT(*) AS cnt FROM whatif_simulations WHERE workspace_id = ? AND is_active = 1",
                (ws_id,),
            ).fetchone()["cnt"]
        )
        sim_inc_cnt = int(
            conn.execute(
                "SELECT COUNT(*) AS cnt FROM incidents WHERE workspace_id = ? AND source_type = 'whatif'",
                (ws_id,),
            ).fetchone()["cnt"]
        )
        assert active_cnt <= 1
        assert sim_inc_cnt == active_cnt

        clear_whatif_simulation(conn, ws_id)
        assert int(
            conn.execute(
                "SELECT COUNT(*) AS cnt FROM whatif_simulations WHERE workspace_id = ? AND is_active = 1",
                (ws_id,),
            ).fetchone()["cnt"]
        ) == 0
        assert int(
            conn.execute(
                "SELECT COUNT(*) AS cnt FROM incidents WHERE workspace_id = ? AND source_type = 'whatif'",
                (ws_id,),
            ).fetchone()["cnt"]
        ) == 0
        assert conn.execute("PRAGMA integrity_check;").fetchone()[0] == "ok"


def test_incident_mitigated_status_preserved_across_quarantine_and_concurrent_sync(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Verify MED-02: structural sync preserves manual MITIGATED and concurrent PATCH updates survive."""
    db_file = tmp_path / "incident_med02.db"
    init_db(db_file)
    seed_workspaces(db_file)
    ws_id = WORKSPACE_SEED_CATALOG[0].id

    with connection_scope(db_file) as conn:
        synced = sync_structural_incidents(conn, ws_id)
        candidates = [inc for inc in synced if "-DELTA-" not in inc.id]
        assert len(candidates) >= 2
        mitigated_target = candidates[0]
        auto_target = candidates[1]

        updated = update_incident_status(conn, ws_id, mitigated_target.id, "MITIGATED")
        assert updated.status == "MITIGATED"
        assert updated.resolved_at is not None

        # Quarantine nodes and re-sync repeatedly: MITIGATED stays MITIGATED; INVESTIGATING becomes CONTAINED.
        QuarantineRepository.set_quarantine(conn, ws_id, mitigated_target.affected_node_id, True, "Containment 1")
        QuarantineRepository.set_quarantine(conn, ws_id, auto_target.affected_node_id, True, "Containment 2")
        after_q_1 = sync_structural_incidents(conn, ws_id)
        after_q_2 = sync_structural_incidents(conn, ws_id)
        map_q = {inc.id: inc for inc in after_q_2}
        assert len(after_q_1) == len(after_q_2)
        assert map_q[mitigated_target.id].status == "MITIGATED"
        assert map_q[mitigated_target.id].resolved_at is not None
        assert map_q[auto_target.id].status == "CONTAINED"
        assert map_q[auto_target.id].resolved_at is None

        # Release quarantines and re-sync: MITIGATED stays MITIGATED; auto-CONTAINED reopens to INVESTIGATING.
        QuarantineRepository.set_quarantine(conn, ws_id, mitigated_target.affected_node_id, False, "Release 1")
        QuarantineRepository.set_quarantine(conn, ws_id, auto_target.affected_node_id, False, "Release 2")
        after_rel = {inc.id: inc for inc in sync_structural_incidents(conn, ws_id)}
        assert after_rel[mitigated_target.id].status == "MITIGATED"
        assert after_rel[auto_target.id].status == "INVESTIGATING"

    # Concurrent PATCH to MITIGATED alongside structural sync must never overwrite MITIGATED.
    second_id = auto_target.id
    orig_upsert = IncidentRepository.upsert_incident
    first_paused = threading.Event()
    pause_lock = threading.Lock()
    did_pause = False

    def slowed_upsert(*args: object, **kwargs: object) -> None:
        nonlocal did_pause
        with pause_lock:
            pause_now = not did_pause
            did_pause = True
        if pause_now:
            first_paused.set()
            time.sleep(0.06)
        orig_upsert(*args, **kwargs)  # type: ignore[arg-type]

    monkeypatch.setattr(IncidentRepository, "upsert_incident", staticmethod(slowed_upsert))

    def worker_sync() -> None:
        with connection_scope(db_file) as c:
            sync_structural_incidents(c, ws_id)

    def worker_mitigate() -> None:
        first_paused.wait(timeout=3.0)
        with connection_scope(db_file) as c:
            update_incident_status(c, ws_id, second_id, "MITIGATED")

    t1 = threading.Thread(target=worker_sync)
    t2 = threading.Thread(target=worker_mitigate)
    t1.start()
    t2.start()
    t1.join(timeout=5.0)
    t2.join(timeout=5.0)
    monkeypatch.undo()

    with connection_scope(db_file) as conn:
        sync_structural_incidents(conn, ws_id)
        final_map = {inc["id"]: inc for inc in IncidentRepository.list_incidents(conn, ws_id)}
        assert final_map[second_id]["status"] == "MITIGATED"


def test_concurrent_workspace_upserts_and_duplicate_user_creation_deterministic(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Verify MED-03: concurrent workspace seeds/upserts succeed and duplicate emails map deterministically."""
    db_file = tmp_path / "upsert_dup_med03.db"
    init_db(db_file)
    ws_spec = WORKSPACE_SEED_CATALOG[0]

    # 1. Concurrent initial workspace seeding across 8 worker threads on fresh DB.
    def seed_worker(_: int) -> list[str]:
        return seed_workspaces(db_file)

    with ThreadPoolExecutor(max_workers=8) as pool:
        seed_results = list(pool.map(seed_worker, range(8)))

    assert sum(1 for r in seed_results if len(r) == 3) == 1
    assert sum(1 for r in seed_results if len(r) == 0) == 7

    with connection_scope(db_file) as conn:
        sample_arch = WorkspaceRepository.get_workspace(conn, ws_spec.id)
        assert sample_arch is not None

    # 2. Concurrent WorkspaceRepository.upsert_workspace on the same workspace ID.
    def upsert_worker(idx: int) -> str:
        with connection_scope(db_file) as c:
            rec = WorkspaceRepository.upsert_workspace(
                conn=c,
                workspace_id=ws_spec.id,
                name=f"{ws_spec.name} #{idx}",
                environment=ws_spec.environment,
                architecture=sample_arch.architecture,
            )
            return rec.id

    with ThreadPoolExecutor(max_workers=8) as pool:
        ids = list(pool.map(upsert_worker, range(12)))

    assert ids == [ws_spec.id] * 12
    with connection_scope(db_file) as conn:
        assert WorkspaceRepository.count_workspaces(conn) == len(WORKSPACE_SEED_CATALOG)

    # 3. Concurrent duplicate user creation translates email conflicts cleanly without IntegrityError 500s.
    outcomes: list[tuple[str, object]] = []
    out_lock = threading.Lock()
    start_barrier = threading.Barrier(4)

    def create_dup(idx: int) -> None:
        start_barrier.wait(timeout=3.0)
        try:
            with connection_scope(db_file) as c:
                summary = create_user_account(
                    c,
                    CreateUserRequest(
                        email="dup-race@nexus.test",
                        display_name=f"User {idx}",
                        password="StrongPassword!123",
                        role="VIEWER",
                    ),
                )
                with out_lock:
                    outcomes.append(("ok", summary.email))
        except Exception as exc:
            with out_lock:
                outcomes.append(("err", exc))

    with ThreadPoolExecutor(max_workers=4) as pool:
        list(pool.map(create_dup, range(4)))

    created = [v for k, v in outcomes if k == "ok"]
    rejected = [v for k, v in outcomes if k == "err"]
    assert len(created) == 1
    assert len(rejected) == 3
    assert all(isinstance(exc, ValueError) and "already exists" in str(exc) for exc in rejected)

    # Unrelated IntegrityError (non-email constraint) must not be swallowed as duplicate email.
    def bad_role_insert(*_: object, **__: object) -> object:
        raise sqlite3.IntegrityError("CHECK constraint failed: users")

    monkeypatch.setattr(UserRepository, "create_user", staticmethod(bad_role_insert))
    with pytest.raises(sqlite3.IntegrityError, match="CHECK constraint"):
        with connection_scope(db_file) as conn:
            create_user_account(
                conn,
                CreateUserRequest(
                    email="other-user@nexus.test",
                    display_name="Other",
                    password="StrongPassword!123",
                    role="VIEWER",
                ),
            )
    monkeypatch.undo()
    with connection_scope(db_file) as conn:
        assert conn.execute("PRAGMA integrity_check;").fetchone()[0] == "ok"


def test_overview_read_transaction_returns_consistent_snapshot_under_concurrent_write(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Verify MED-05: GET /overview reads from a single consistent WAL snapshot during concurrent writes."""
    db_file = tmp_path / "overview_snapshot_med05.db"
    _configure_temp_prod_env(monkeypatch, db_file)
    app = create_app()
    ws_id = WORKSPACE_SEED_CATALOG[0].id

    from app.api.v1 import workspaces as workspaces_router

    entered_overview = threading.Event()
    write_committed = threading.Event()
    orig_get_sim = workspaces_router.get_active_whatif_simulation

    def paused_get_sim(conn: sqlite3.Connection, target_ws_id: str):
        entered_overview.set()
        write_committed.wait(timeout=3.0)
        return orig_get_sim(conn, target_ws_id)

    with TestClient(app) as client:
        login_resp = client.post(
            "/api/v1/auth/login",
            json={"email": ADMIN_EMAIL, "password": ADMIN_PASS},
        )
        assert login_resp.status_code == 200
        headers = {"Authorization": f"Bearer {login_resp.json()['access_token']}"}

        monkeypatch.setattr(workspaces_router, "get_active_whatif_simulation", paused_get_sim)

        overview_holder: list[dict[str, object]] = []

        def concurrent_writer() -> None:
            entered_overview.wait(timeout=3.0)
            with connection_scope(db_file) as w_conn:
                run_whatif_simulation(w_conn, ws_id)
            write_committed.set()

        writer_thread = threading.Thread(target=concurrent_writer)
        writer_thread.start()
        resp = client.get(f"/api/v1/workspaces/{ws_id}/overview", headers=headers)
        writer_thread.join(timeout=5.0)
        monkeypatch.setattr(workspaces_router, "get_active_whatif_simulation", orig_get_sim)

        assert resp.status_code == 200
        overview_holder.append(resp.json())
        snapshot = overview_holder[0]
        # Reader began BEFORE concurrent WhatIf write committed, so entire response reflects pre-write state.
        assert snapshot["active_simulation"] is None
        assert not any(
            inc["source_type"] == "whatif"
            for inc in snapshot["incidents"]["incidents"]  # type: ignore[index]
        )

        # Subsequent GET sees the committed post-write state consistently.
        post_resp = client.get(f"/api/v1/workspaces/{ws_id}/overview", headers=headers)
        assert post_resp.status_code == 200
        post_data = post_resp.json()
        assert post_data["active_simulation"] is not None
        assert any(
            inc["source_type"] == "whatif" for inc in post_data["incidents"]["incidents"]
        )
