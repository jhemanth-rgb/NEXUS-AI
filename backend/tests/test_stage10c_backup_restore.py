"""Stage 10C.5 Isolated SQLite Backup, Verification, Retention & Restore Tests.

All tests execute strictly against temporary databases and temporary backup
directories in ``tmp_path``; ``backend/data/nexus.db`` is never modified or targeted.
"""

from __future__ import annotations

import json
import sqlite3
import threading
import time
from pathlib import Path

import pytest

from app.core.config import WORKSPACE_SEED_CATALOG
from app.db.auth_repository import SessionRepository, UserRepository, WorkspaceMembershipRepository
from app.db.backup import (
    BackupError,
    apply_retention_policy,
    create_backup,
    list_backups,
    main as backup_cli_main,
    restore_backup,
    verify_backup,
)
from app.db.database import connection_scope
from app.db.migrations import LATEST_SCHEMA_VERSION
from app.db.repositories import TelemetryRepository, WhatIfRepository, WorkspaceRepository
from app.db.seed import initialize_and_seed_database
from app.services.auth_service import hash_password
from app.services.telemetry_service import record_telemetry_event
from app.services.whatif_engine import run_whatif_simulation


def _populate_rich_temp_db(db_file: Path) -> tuple[str, str]:
    """Initialize seeded workspaces, users, memberships, sessions, WhatIf, and telemetry rows."""
    initialize_and_seed_database(db_file)
    ws_id = WORKSPACE_SEED_CATALOG[0].id
    with connection_scope(db_file) as conn:
        user = UserRepository.create_user(
            conn,
            "ops-owner@nexus.test",
            "Ops Owner",
            hash_password("BackupTestPass!123"),
            "OWNER",
        )
        WorkspaceMembershipRepository.assign_role(conn, ws_id, user.id, "OWNER", "test")
        SessionRepository.create_session(
            conn, "ses-backup-1", user.id, "2026-01-01T00:00:00Z", "2099-01-01T00:00:00Z"
        )
        record_telemetry_event(conn, ws_id, "prompt_injection", True, 18.5)
        sim = run_whatif_simulation(conn, ws_id)
        return user.id, sim.simulation_id


def test_backup_restore_rich_database_preserves_data_schema_fks_and_checksums(
    tmp_path: Path,
) -> None:
    """Full end-to-end backup, manifest check, and restore preserves schema v3, indexes, and records."""
    src_db = tmp_path / "source.db"
    backup_dir = tmp_path / "backups"
    restored_db = tmp_path / "restored" / "restored.db"

    user_id, sim_id = _populate_rich_temp_db(src_db)
    ws_id = WORKSPACE_SEED_CATALOG[0].id

    manifest = create_backup(source_db=src_db, backup_dir=backup_dir)
    assert manifest.schema_version == LATEST_SCHEMA_VERSION
    assert manifest.integrity_check == "ok"
    assert manifest.foreign_key_check_passed is True
    assert manifest.database_size_bytes > 0

    backup_file = backup_dir / manifest.backup_filename
    manifest_file = backup_dir / f"{backup_file.stem}.manifest.json"
    assert backup_file.exists()
    assert manifest_file.exists()

    # Manifest must not contain sensitive secrets or credentials.
    manifest_text = manifest_file.read_text(encoding="utf-8")
    assert "BackupTestPass" not in manifest_text
    assert "password_hash" not in manifest_text
    assert "ses-backup-1" not in manifest_text

    # No transient WAL/SHM sidecars left in standalone backup archive.
    assert not Path(f"{backup_file}-wal").exists()
    assert not Path(f"{backup_file}-shm").exists()

    verified = verify_backup(backup_file, require_manifest=True)
    assert verified.checksum_verified is True
    assert verified.sha256 == manifest.sha256

    restored_res = restore_backup(backup_file, destination_db=restored_db)
    assert restored_res.backup_path == restored_db.resolve()
    assert restored_res.integrity_check == "ok"
    assert restored_res.foreign_key_check_passed is True

    with connection_scope(restored_db) as conn:
        assert int(conn.execute("PRAGMA user_version;").fetchone()[0]) == LATEST_SCHEMA_VERSION
        assert int(conn.execute("PRAGMA foreign_keys;").fetchone()[0]) == 1
        assert conn.execute("PRAGMA integrity_check;").fetchone()[0] == "ok"
        assert conn.execute("PRAGMA foreign_key_check;").fetchall() == []
        assert WorkspaceRepository.count_workspaces(conn) == len(WORKSPACE_SEED_CATALOG)
        user = UserRepository.get_by_id(conn, user_id)
        assert user is not None and user.email == "ops-owner@nexus.test"
        assert WorkspaceMembershipRepository.get_user_workspace_roles(conn, user_id) == {ws_id: "OWNER"}
        assert SessionRepository.is_session_active(conn, "ses-backup-1", user_id, "2026-06-01T00:00:00Z")
        active_sim = WhatIfRepository.get_active_simulation(conn, ws_id)
        assert active_sim is not None and active_sim["id"] == sim_id
        assert len(TelemetryRepository.list_events(conn, ws_id)) == 1
        # Partial unique index invariant survives restore cleanly
        with pytest.raises(sqlite3.IntegrityError):
            conn.execute(
                """
                INSERT INTO whatif_simulations (id, workspace_id, scenario_id, scenario_code, target_node_id, result_json, is_active, created_at)
                VALUES ('whatif-dup', ?, 's2', 'C2', 'api-gw', '{}', 1, '2026-01-01T00:00:00Z')
                """,
                (ws_id,),
            )


def test_backup_during_concurrent_wal_writes_stays_consistent(tmp_path: Path) -> None:
    """Online backup captures committed baseline and concurrent WAL writes consistently."""
    src_db = tmp_path / "live_wal.db"
    backup_dir = tmp_path / "backups"
    restored_db = tmp_path / "restored" / "restored.db"
    initialize_and_seed_database(src_db)
    ws_id = WORKSPACE_SEED_CATALOG[0].id

    # Commit and verify a known baseline record before starting concurrent WAL writers.
    with connection_scope(src_db) as conn:
        baseline_id = record_telemetry_event(conn, ws_id, "prompt_injection", True, 5.0)
    with connection_scope(src_db) as conn:
        assert [r["id"] for r in TelemetryRepository.list_events(conn, ws_id)] == [baseline_id]

    commit_lock = threading.Lock()
    committed_ids: list[int] = [baseline_id]
    first_concurrent_commit = threading.Event()
    stop_writing = threading.Event()
    writer_errors: list[Exception] = []

    def concurrent_writer() -> None:
        try:
            idx = 0
            while not stop_writing.is_set() and idx < 60:
                with connection_scope(src_db) as c:
                    event_id = record_telemetry_event(c, ws_id, "prompt_injection", True, 10.0 + idx)
                with commit_lock:
                    committed_ids.append(event_id)
                first_concurrent_commit.set()
                idx += 1
                time.sleep(0.002)
        except Exception as exc:  # pragma: no cover
            writer_errors.append(exc)

    writer = threading.Thread(target=concurrent_writer)
    writer.start()
    try:
        # Synchronize deterministically on at least one concurrent WAL commit before snapshotting.
        assert first_concurrent_commit.wait(timeout=5.0)
        with commit_lock:
            expected_pre_backup_ids = list(committed_ids)

        manifest = create_backup(source_db=src_db, backup_dir=backup_dir)
    finally:
        stop_writing.set()
        writer.join(timeout=5.0)

    assert writer_errors == []
    assert len(expected_pre_backup_ids) >= 2
    assert len(committed_ids) >= len(expected_pre_backup_ids)

    backup_file = backup_dir / manifest.backup_filename
    assert not Path(f"{backup_file}-wal").exists()
    assert not Path(f"{backup_file}-shm").exists()

    verified = verify_backup(backup_file, require_manifest=True)
    assert verified.integrity_check == "ok"
    assert verified.foreign_key_check_passed is True
    assert verified.checksum_verified is True

    # Restore to an isolated destination so backup archive & manifest remain unmodified.
    restore_backup(backup_file, destination_db=restored_db)
    with connection_scope(restored_db) as conn:
        backed_ids = sorted(row["id"] for row in TelemetryRepository.list_events(conn, ws_id))
        assert baseline_id in backed_ids
        assert len(expected_pre_backup_ids) <= len(backed_ids) <= len(committed_ids)
        # Snapshot must equal an exact committed prefix with zero partial or lost committed records.
        assert backed_ids == committed_ids[: len(backed_ids)]
    # Re-verifying the untouched backup archive must continue passing SHA-256 verification.
    assert verify_backup(backup_file, require_manifest=True).checksum_verified is True


def test_backup_preserves_baseline_when_concurrent_writer_is_delayed(tmp_path: Path) -> None:
    """Regression test: if concurrent writer scheduling lags past backup start, committed baseline still survives."""
    src_db = tmp_path / "delayed_writer_wal.db"
    backup_dir = tmp_path / "backups"
    restored_db = tmp_path / "restored" / "restored.db"
    initialize_and_seed_database(src_db)
    ws_id = WORKSPACE_SEED_CATALOG[0].id

    with connection_scope(src_db) as conn:
        baseline_id = record_telemetry_event(conn, ws_id, "prompt_injection", True, 7.5)

    allow_concurrent_write = threading.Event()
    concurrent_committed = threading.Event()
    writer_errors: list[Exception] = []
    late_ids: list[int] = []

    def delayed_writer() -> None:
        try:
            assert allow_concurrent_write.wait(timeout=5.0)
            with connection_scope(src_db) as conn:
                late_ids.append(record_telemetry_event(conn, ws_id, "tool_hijack", True, 12.0))
            concurrent_committed.set()
        except Exception as exc:  # pragma: no cover
            writer_errors.append(exc)

    writer = threading.Thread(target=delayed_writer)
    writer.start()
    try:
        # Simulate CI thread-scheduling stall: backup finishes before the concurrent writer executes.
        manifest = create_backup(source_db=src_db, backup_dir=backup_dir)
    finally:
        allow_concurrent_write.set()
        writer.join(timeout=5.0)

    assert writer_errors == []
    assert concurrent_committed.is_set()
    assert len(late_ids) == 1

    backup_file = backup_dir / manifest.backup_filename
    verified = verify_backup(backup_file, require_manifest=True)
    assert verified.checksum_verified is True
    restore_backup(backup_file, destination_db=restored_db)
    with connection_scope(restored_db) as conn:
        backed_ids = [row["id"] for row in TelemetryRepository.list_events(conn, ws_id)]
        assert backed_ids == [baseline_id]


def test_backup_captures_uncheckpointed_wal_frames_and_excludes_uncommitted_writes(
    tmp_path: Path,
) -> None:
    """Committed WAL-only frames are captured without checkpointing while uncommitted writes are excluded."""
    src_db = tmp_path / "uncheckpointed_wal.db"
    backup_dir = tmp_path / "backups"
    restored_db = tmp_path / "restored" / "restored.db"
    initialize_and_seed_database(src_db)
    ws_id = WORKSPACE_SEED_CATALOG[0].id

    wal_conn = sqlite3.connect(str(src_db), check_same_thread=False, timeout=5.0)
    uncommitted_conn = sqlite3.connect(str(src_db), check_same_thread=False, timeout=5.0)
    try:
        wal_conn.execute("PRAGMA journal_mode = WAL;")
        wal_conn.execute("PRAGMA wal_autocheckpoint = 0;")
        wal_conn.execute("PRAGMA foreign_keys = ON;")

        committed_containment_values = [11.0 + i for i in range(5)]
        for i, val in enumerate(committed_containment_values):
            wal_conn.execute(
                """
                INSERT INTO telemetry_events (workspace_id, timestamp, category, blocked, containment_ms)
                VALUES (?, ?, ?, ?, ?)
                """,
                (ws_id, f"2026-01-01T00:00:0{i}Z", "prompt_injection", 1, val),
            )
        wal_conn.commit()

        wal_file = Path(f"{src_db}-wal")
        assert wal_file.exists() and wal_file.stat().st_size > 0

        # Hold an open uncommitted write transaction concurrently during online backup.
        uncommitted_conn.execute("PRAGMA foreign_keys = ON;")
        uncommitted_conn.execute("BEGIN;")
        uncommitted_conn.execute(
            """
            INSERT INTO telemetry_events (workspace_id, timestamp, category, blocked, containment_ms)
            VALUES (?, ?, ?, ?, ?)
            """,
            (ws_id, "2026-01-01T00:05:00Z", "shadow_exfil", 0, 999.0),
        )

        manifest = create_backup(source_db=src_db, backup_dir=backup_dir)
    finally:
        if uncommitted_conn.in_transaction:
            uncommitted_conn.rollback()
        uncommitted_conn.close()
        wal_conn.close()

    backup_file = backup_dir / manifest.backup_filename
    verified = verify_backup(backup_file, require_manifest=True)
    assert verified.integrity_check == "ok"
    assert verified.foreign_key_check_passed is True
    assert verified.checksum_verified is True

    restore_backup(backup_file, destination_db=restored_db)
    with connection_scope(restored_db) as conn:
        events = TelemetryRepository.list_events(conn, ws_id)
        restored_values = sorted(float(e["containment_ms"]) for e in events)
        assert restored_values == committed_containment_values
        assert 999.0 not in restored_values


def test_verify_and_restore_reject_corruption_checksum_mismatch_fk_and_future_version(
    tmp_path: Path,
) -> None:
    """Corrupted DBs, tampered manifests, FK violations, and future versions are rejected cleanly."""
    src_db = tmp_path / "src.db"
    backup_dir = tmp_path / "backups"
    _populate_rich_temp_db(src_db)
    manifest = create_backup(source_db=src_db, backup_dir=backup_dir)
    backup_file = backup_dir / manifest.backup_filename

    # Pre-existing intact destination must survive failed restores untouched.
    dest_db = tmp_path / "existing_dest.db"
    dest_db.write_bytes(b"ORIGINAL_INTACT_DESTINATION")

    # 1. Tampered manifest checksum mismatch
    bad_manifest = tmp_path / "tampered.manifest.json"
    bad_manifest_data = json.loads((backup_dir / f"{backup_file.stem}.manifest.json").read_text())
    bad_manifest_data["sha256"] = "0" * 64
    bad_manifest.write_text(json.dumps(bad_manifest_data), encoding="utf-8")

    with pytest.raises(BackupError, match="SHA-256 checksum does not match"):
        verify_backup(backup_file, manifest_path=bad_manifest, require_manifest=True)

    with pytest.raises(BackupError, match="SHA-256 checksum"):
        restore_backup(backup_file, destination_db=dest_db, manifest_path=bad_manifest, overwrite=True)
    assert dest_db.read_bytes() == b"ORIGINAL_INTACT_DESTINATION"

    # 2. Physically corrupted backup bytes
    corrupt_file = tmp_path / "corrupt.db"
    corrupt_bytes = bytearray(backup_file.read_bytes())
    corrupt_bytes[100:250] = b"\xff" * 150
    corrupt_file.write_bytes(bytes(corrupt_bytes))
    with pytest.raises(BackupError):
        restore_backup(corrupt_file, destination_db=dest_db, overwrite=True)
    assert dest_db.read_bytes() == b"ORIGINAL_INTACT_DESTINATION"

    # 3. Unsupported future schema version rejected cleanly
    future_backup = tmp_path / "future_v99.db"
    with connection_scope(future_backup) as c:
        c.execute("CREATE TABLE dummy (id TEXT PRIMARY KEY);")
        c.execute("PRAGMA user_version = 99;")
    with pytest.raises(BackupError, match="Unsupported future schema version 99"):
        restore_backup(future_backup, destination_db=dest_db, overwrite=True)
    assert dest_db.read_bytes() == b"ORIGINAL_INTACT_DESTINATION"

    # 4. Foreign-key violation inside backup rejected cleanly
    fk_bad = tmp_path / "fk_violation.db"
    restore_backup(backup_file, destination_db=fk_bad)
    raw = sqlite3.connect(str(fk_bad))
    raw.execute("PRAGMA foreign_keys = OFF;")
    raw.execute(
        "INSERT INTO node_quarantines (workspace_id, node_id, reason, isolated_at) VALUES ('ghost-ws', 'n1', 'bad', '2026-01-01')"
    )
    raw.commit()
    raw.close()
    with pytest.raises(BackupError, match="foreign_key_check"):
        verify_backup(fk_bad)


def test_restore_refuses_implicit_overwrite_and_cleans_wal_shm_sidecars(tmp_path: Path) -> None:
    """Restore fails without --overwrite and removes stale destination -wal/-shm sidecars cleanly."""
    src_db = tmp_path / "src.db"
    backup_dir = tmp_path / "backups"
    dest_db = tmp_path / "target.db"
    _populate_rich_temp_db(src_db)
    manifest = create_backup(source_db=src_db, backup_dir=backup_dir)
    backup_file = backup_dir / manifest.backup_filename

    # Create target with existing WAL/SHM sidecars and different marker content
    initialize_and_seed_database(dest_db)
    with connection_scope(dest_db) as c:
        c.execute(
            "INSERT INTO workspaces (id, name, environment, architecture_json, created_at, updated_at) "
            "SELECT 'ws-extra-to-be-replaced', name, environment, architecture_json, created_at, updated_at FROM workspaces LIMIT 1"
        )
    Path(f"{dest_db}-wal").write_bytes(b"STALE_WAL_BYTES")
    Path(f"{dest_db}-shm").write_bytes(b"STALE_SHM_BYTES")

    # Default overwrite=False must fail safely
    with pytest.raises(BackupError, match="already exists"):
        restore_backup(backup_file, destination_db=dest_db, overwrite=False)

    # Explicit overwrite=True replaces destination atomically and removes stale sidecars
    restore_backup(backup_file, destination_db=dest_db, overwrite=True)
    assert not Path(f"{dest_db}-wal").exists()
    assert not Path(f"{dest_db}-shm").exists()
    with connection_scope(dest_db) as c:
        assert WorkspaceRepository.get_workspace(c, "ws-extra-to-be-replaced") is None
        assert WorkspaceRepository.count_workspaces(c) == len(WORKSPACE_SEED_CATALOG)
        assert c.execute("PRAGMA integrity_check;").fetchone()[0] == "ok"


def test_retention_policy_and_cli_commands_work_non_destructively(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """Backups are retained by default; explicit keep_last prunes oldest only when requested."""
    src_db = tmp_path / "cli_src.db"
    backup_dir = tmp_path / "cli_backups"
    restored_dest = tmp_path / "cli_restored.db"
    initialize_and_seed_database(src_db)

    # Create 3 backups without retention -> all 3 preserved
    m1 = create_backup(source_db=src_db, backup_dir=backup_dir)
    time.sleep(0.01)
    m2 = create_backup(source_db=src_db, backup_dir=backup_dir)
    time.sleep(0.01)
    assert backup_cli_main(["backup", "--db", str(src_db), "--backup-dir", str(backup_dir)]) == 0

    all_listed = list_backups(backup_dir)
    assert len(all_listed) == 3

    # CLI list & verify & restore round-trip
    assert backup_cli_main(["list", "--backup-dir", str(backup_dir)]) == 0
    newest_file = backup_dir / all_listed[0].backup_filename
    assert backup_cli_main(["verify", "--backup", str(newest_file)]) == 0
    assert (
        backup_cli_main(["restore", "--backup", str(newest_file), "--dest", str(restored_dest)])
        == 0
    )
    capsys.readouterr()

    # Explicit retention policy keep_last=1 prunes the 2 oldest backups cleanly
    removed = apply_retention_policy(backup_dir, keep_last=1)
    assert set(removed) == {m1.backup_id, m2.backup_id}
    assert len(list_backups(backup_dir)) == 1
