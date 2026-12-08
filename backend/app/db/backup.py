"""WAL-aware SQLite online backup, manifest verification, retention, and safe restore CLI.

Usage examples:
    backend/.venv/bin/python -m app.db.backup backup --backup-dir backend/data/backups
    backend/.venv/bin/python -m app.db.backup list --backup-dir backend/data/backups
    backend/.venv/bin/python -m app.db.backup verify --backup backend/data/backups/<file>.db
    backend/.venv/bin/python -m app.db.backup restore --backup backend/data/backups/<file>.db --dest /tmp/restored.db
"""

from __future__ import annotations

import argparse
import hashlib
import json
import logging
import os
import sqlite3
import sys
import uuid
from dataclasses import asdict, dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Final

from app.core.config import BACKEND_DIR, settings
from app.db.migrations import (
    LATEST_SCHEMA_VERSION,
    SchemaMigrationError,
    _detect_unversioned_baseline,
    _verify_versioned_schema,
)

logger = logging.getLogger("nexus.db.backup")

DEFAULT_BACKUP_DIR: Final[Path] = BACKEND_DIR / "data" / "backups"
MANIFEST_SUFFIX: Final[str] = ".manifest.json"


class BackupError(RuntimeError):
    """Raised cleanly with sanitized diagnostics when backup, verify, or restore fails."""


@dataclass(frozen=True)
class BackupManifest:
    """Non-sensitive metadata manifest describing a verified SQLite backup."""

    backup_id: str
    created_at: str
    schema_version: int
    database_size_bytes: int
    sha256: str
    integrity_check: str
    foreign_key_check_passed: bool
    backup_filename: str


@dataclass(frozen=True)
class BackupVerificationResult:
    """Verification outcome returned by ``verify_backup``."""

    backup_path: Path
    manifest_path: Path | None
    schema_version: int
    database_size_bytes: int
    sha256: str
    integrity_check: str
    foreign_key_check_passed: bool
    checksum_verified: bool | None


def _compute_sha256(file_path: Path) -> str:
    digest = hashlib.sha256()
    with file_path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _manifest_path_for(backup_path: Path) -> Path:
    return backup_path.with_name(f"{backup_path.stem}{MANIFEST_SUFFIX}")


def _remove_sidecars(db_path: Path) -> None:
    for suffix in ("-wal", "-shm", "-journal"):
        sidecar = Path(f"{db_path}{suffix}")
        if sidecar.exists():
            sidecar.unlink()


def _verify_sqlite_file(file_path: Path) -> tuple[int, str, bool]:
    """Inspect a candidate SQLite DB file for physical integrity, FKs, and schema compatibility."""
    if not file_path.exists() or not file_path.is_file():
        raise BackupError("Backup file does not exist.")
    if file_path.stat().st_size == 0:
        raise BackupError("Backup file is empty.")

    conn: sqlite3.Connection | None = None
    try:
        conn = sqlite3.connect(f"{file_path.resolve().as_uri()}?mode=ro", uri=True, timeout=5.0)
        conn.execute("PRAGMA foreign_keys = ON;")

        integrity_rows = conn.execute("PRAGMA integrity_check;").fetchall()
        integrity_values = [str(row[0]) for row in integrity_rows]
        if integrity_values != ["ok"]:
            raise BackupError("SQLite integrity_check failed on database file.")

        fk_rows = conn.execute("PRAGMA foreign_key_check;").fetchall()
        if fk_rows:
            raise BackupError(
                f"SQLite foreign_key_check found {len(fk_rows)} referential violation(s)."
            )

        schema_version = int(conn.execute("PRAGMA user_version;").fetchone()[0])
        if schema_version < 0:
            raise BackupError(f"Invalid negative schema version {schema_version}.")
        if schema_version > LATEST_SCHEMA_VERSION:
            raise BackupError(
                f"Unsupported future schema version {schema_version}; maximum supported is {LATEST_SCHEMA_VERSION}."
            )
        if schema_version == 0:
            _detect_unversioned_baseline(conn)
        else:
            _verify_versioned_schema(conn, schema_version)

        return schema_version, "ok", True
    except BackupError:
        raise
    except SchemaMigrationError as exc:
        raise BackupError(f"Backup schema verification failed: {exc}") from exc
    except sqlite3.Error as exc:
        raise BackupError(f"Invalid or corrupted SQLite database file ({type(exc).__name__}).") from exc
    finally:
        if conn is not None:
            conn.close()


def verify_backup(
    backup_path: Path,
    *,
    manifest_path: Path | None = None,
    require_manifest: bool = False,
) -> BackupVerificationResult:
    """Verify backup integrity, foreign keys, schema compatibility, and optional SHA-256 manifest."""
    resolved_backup = backup_path.expanduser().resolve()
    resolved_manifest: Path | None = (
        manifest_path.expanduser().resolve()
        if manifest_path is not None
        else _manifest_path_for(resolved_backup)
    )
    if resolved_manifest is not None and not resolved_manifest.exists():
        if require_manifest:
            raise BackupError("Required backup manifest file was not found.")
        resolved_manifest = None

    schema_version, integrity, fk_ok = _verify_sqlite_file(resolved_backup)
    actual_size = resolved_backup.stat().st_size
    actual_sha256 = _compute_sha256(resolved_backup)

    checksum_verified: bool | None = None
    if resolved_manifest is not None:
        try:
            manifest_data = json.loads(resolved_manifest.read_text(encoding="utf-8"))
            expected_sha = str(manifest_data["sha256"])
            expected_size = int(manifest_data["database_size_bytes"])
            expected_ver = int(manifest_data["schema_version"])
        except (OSError, ValueError, KeyError, TypeError) as exc:
            raise BackupError("Backup manifest is malformed or unreadable.") from exc

        if actual_sha256 != expected_sha:
            raise BackupError("Backup SHA-256 checksum does not match manifest.")
        if actual_size != expected_size:
            raise BackupError("Backup file size does not match manifest.")
        if schema_version != expected_ver:
            raise BackupError("Backup schema version does not match manifest.")
        checksum_verified = True

    return BackupVerificationResult(
        backup_path=resolved_backup,
        manifest_path=resolved_manifest,
        schema_version=schema_version,
        database_size_bytes=actual_size,
        sha256=actual_sha256,
        integrity_check=integrity,
        foreign_key_check_passed=fk_ok,
        checksum_verified=checksum_verified,
    )


def create_backup(
    source_db: Path | None = None,
    backup_dir: Path = DEFAULT_BACKUP_DIR,
    *,
    keep_last: int | None = None,
) -> BackupManifest:
    """Create a WAL-consistent online SQLite backup, verify it, and write a metadata manifest."""
    if keep_last is not None and keep_last < 1:
        raise BackupError("keep_last retention count must be at least 1.")

    resolved_source = (source_db if source_db is not None else settings.database_path).expanduser().resolve()
    if not resolved_source.exists() or not resolved_source.is_file():
        raise BackupError("Source database file does not exist.")

    resolved_dir = backup_dir.expanduser().resolve()
    resolved_dir.mkdir(parents=True, exist_ok=True)

    now = datetime.now(UTC)
    stamp = now.strftime("%Y%m%dT%H%M%SZ")
    backup_id = f"nexus-backup-{stamp}-{uuid.uuid4().hex[:8]}"
    final_backup_path = resolved_dir / f"{backup_id}.db"
    final_manifest_path = _manifest_path_for(final_backup_path)
    staging_path = resolved_dir / f".{backup_id}.{uuid.uuid4().hex[:6]}.tmp"

    src_conn: sqlite3.Connection | None = None
    dst_conn: sqlite3.Connection | None = None
    try:
        src_conn = sqlite3.connect(str(resolved_source), timeout=5.0)
        src_conn.execute("PRAGMA busy_timeout = 5000;")

        dst_conn = sqlite3.connect(str(staging_path), timeout=5.0)
        src_conn.backup(dst_conn)
        dst_conn.execute("PRAGMA journal_mode = DELETE;")
        dst_conn.commit()
        dst_conn.close()
        dst_conn = None
        src_conn.close()
        src_conn = None

        # Remove any transient journal sidecars on staging so backup remains single-file.
        _remove_sidecars(staging_path)

        verification = verify_backup(staging_path, require_manifest=False)
        manifest = BackupManifest(
            backup_id=backup_id,
            created_at=now.isoformat(),
            schema_version=verification.schema_version,
            database_size_bytes=verification.database_size_bytes,
            sha256=verification.sha256,
            integrity_check=verification.integrity_check,
            foreign_key_check_passed=verification.foreign_key_check_passed,
            backup_filename=final_backup_path.name,
        )

        manifest_staging = resolved_dir / f".{backup_id}.manifest.tmp"
        manifest_staging.write_text(json.dumps(asdict(manifest), indent=2) + "\n", encoding="utf-8")

        os.replace(staging_path, final_backup_path)
        os.replace(manifest_staging, final_manifest_path)

        if keep_last is not None:
            apply_retention_policy(resolved_dir, keep_last=keep_last)

        logger.info(
            "SQLite backup created id=%s version=%s bytes=%s verified=%s",
            manifest.backup_id,
            manifest.schema_version,
            manifest.database_size_bytes,
            manifest.integrity_check,
        )
        return manifest
    except BackupError:
        raise
    except (OSError, sqlite3.Error) as exc:
        raise BackupError(f"Failed to create verified SQLite backup ({type(exc).__name__}).") from exc
    finally:
        if dst_conn is not None:
            dst_conn.close()
        if src_conn is not None:
            src_conn.close()
        for leftover in (staging_path, resolved_dir / f".{backup_id}.manifest.tmp"):
            if leftover.exists():
                leftover.unlink()
            _remove_sidecars(leftover)


def list_backups(backup_dir: Path = DEFAULT_BACKUP_DIR) -> list[BackupManifest]:
    """List recorded backup manifests sorted newest-first."""
    resolved_dir = backup_dir.expanduser().resolve()
    if not resolved_dir.exists():
        return []

    manifests: list[BackupManifest] = []
    for manifest_file in resolved_dir.glob(f"*{MANIFEST_SUFFIX}"):
        try:
            raw = json.loads(manifest_file.read_text(encoding="utf-8"))
            manifests.append(
                BackupManifest(
                    backup_id=str(raw["backup_id"]),
                    created_at=str(raw["created_at"]),
                    schema_version=int(raw["schema_version"]),
                    database_size_bytes=int(raw["database_size_bytes"]),
                    sha256=str(raw["sha256"]),
                    integrity_check=str(raw["integrity_check"]),
                    foreign_key_check_passed=bool(raw["foreign_key_check_passed"]),
                    backup_filename=str(raw["backup_filename"]),
                )
            )
        except (OSError, ValueError, KeyError, TypeError):
            continue

    manifests.sort(key=lambda m: (m.created_at, m.backup_id), reverse=True)
    return manifests


def apply_retention_policy(backup_dir: Path, *, keep_last: int) -> list[str]:
    """Explicitly prune oldest backups beyond ``keep_last`` (never invoked automatically by default)."""
    if keep_last < 1:
        raise BackupError("keep_last retention count must be at least 1.")

    resolved_dir = backup_dir.expanduser().resolve()
    manifests = list_backups(resolved_dir)
    to_remove = manifests[keep_last:]
    removed_ids: list[str] = []
    for item in to_remove:
        db_file = resolved_dir / item.backup_filename
        manifest_file = _manifest_path_for(db_file)
        if db_file.exists():
            db_file.unlink()
        if manifest_file.exists():
            manifest_file.unlink()
        _remove_sidecars(db_file)
        removed_ids.append(item.backup_id)
    return removed_ids


def restore_backup(
    backup_path: Path,
    *,
    destination_db: Path,
    manifest_path: Path | None = None,
    overwrite: bool = False,
) -> BackupVerificationResult:
    """Safely validate and atomically restore a verified backup to an explicit destination path.

    Callers must ensure any application workers targeting ``destination_db`` are stopped or in
    maintenance mode before replacing an existing database file.
    """
    if not str(destination_db).strip():
        raise BackupError("An explicit destination database path is required.")

    resolved_dest = destination_db.expanduser().resolve()
    if resolved_dest.exists() and resolved_dest.is_dir():
        raise BackupError("Restore destination path points to a directory, expected a file.")
    if resolved_dest.exists() and not overwrite:
        raise BackupError(
            "Restore destination already exists; pass overwrite=True (--overwrite) to replace a stopped database."
        )

    verified = verify_backup(backup_path, manifest_path=manifest_path, require_manifest=False)

    resolved_dest.parent.mkdir(parents=True, exist_ok=True)
    staging_path = resolved_dest.parent / f".restore-{uuid.uuid4().hex[:10]}.tmp"

    src_conn: sqlite3.Connection | None = None
    dst_conn: sqlite3.Connection | None = None
    try:
        src_conn = sqlite3.connect(f"{verified.backup_path.as_uri()}?mode=ro", uri=True, timeout=5.0)
        dst_conn = sqlite3.connect(str(staging_path), timeout=5.0)
        src_conn.backup(dst_conn)
        dst_conn.execute("PRAGMA journal_mode = DELETE;")
        dst_conn.commit()
        dst_conn.close()
        dst_conn = None
        src_conn.close()
        src_conn = None

        _remove_sidecars(staging_path)
        staged_check = verify_backup(staging_path, require_manifest=False)

        os.replace(staging_path, resolved_dest)
        # Clear any stale WAL/SHM sidecars left by a previous database at destination.
        _remove_sidecars(resolved_dest)

        logger.info(
            "SQLite backup restored version=%s bytes=%s integrity=%s",
            staged_check.schema_version,
            staged_check.database_size_bytes,
            staged_check.integrity_check,
        )
        return BackupVerificationResult(
            backup_path=resolved_dest,
            manifest_path=verified.manifest_path,
            schema_version=staged_check.schema_version,
            database_size_bytes=staged_check.database_size_bytes,
            sha256=staged_check.sha256,
            integrity_check=staged_check.integrity_check,
            foreign_key_check_passed=staged_check.foreign_key_check_passed,
            checksum_verified=verified.checksum_verified,
        )
    except BackupError:
        raise
    except (OSError, sqlite3.Error) as exc:
        raise BackupError(f"Failed to restore backup atomically ({type(exc).__name__}).") from exc
    finally:
        if dst_conn is not None:
            dst_conn.close()
        if src_conn is not None:
            src_conn.close()
        if staging_path.exists():
            staging_path.unlink()
        _remove_sidecars(staging_path)


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="NEXUS-AI SQLite Backup, Verify & Restore CLI")
    sub = parser.add_subparsers(dest="command", required=True)

    p_backup = sub.add_parser("backup", help="Create a verified WAL-consistent SQLite backup")
    p_backup.add_argument("--db", type=Path, default=None, help="Source SQLite DB path (default: NEXUS_DB_PATH)")
    p_backup.add_argument("--backup-dir", type=Path, default=DEFAULT_BACKUP_DIR, help="Directory to store backup & manifest")
    p_backup.add_argument("--keep-last", type=int, default=None, help="Optional retention limit (oldest pruned only if set)")

    p_list = sub.add_parser("list", help="List stored backup manifests")
    p_list.add_argument("--backup-dir", type=Path, default=DEFAULT_BACKUP_DIR, help="Backup directory")

    p_verify = sub.add_parser("verify", help="Verify backup integrity, foreign keys, schema version & checksum")
    p_verify.add_argument("--backup", type=Path, required=True, help="Backup SQLite file path")
    p_verify.add_argument("--manifest", type=Path, default=None, help="Optional manifest JSON path")

    p_restore = sub.add_parser("restore", help="Validate and atomically restore a backup to an explicit destination")
    p_restore.add_argument("--backup", type=Path, required=True, help="Backup SQLite file path")
    p_restore.add_argument("--dest", type=Path, required=True, help="Explicit restore destination file path")
    p_restore.add_argument("--manifest", type=Path, default=None, help="Optional manifest JSON path")
    p_restore.add_argument("--overwrite", action="store_true", help="Replace destination if it already exists")

    return parser


def main(argv: list[str] | None = None) -> int:
    args = _build_parser().parse_args(argv)
    try:
        if args.command == "backup":
            manifest = create_backup(
                source_db=args.db,
                backup_dir=args.backup_dir,
                keep_last=args.keep_last,
            )
            print(
                f"Backup created: id={manifest.backup_id} schema_v={manifest.schema_version} "
                f"size={manifest.database_size_bytes} sha256={manifest.sha256}"
            )
            return 0

        if args.command == "list":
            items = list_backups(args.backup_dir)
            if not items:
                print("No backups found.")
                return 0
            for item in items:
                print(
                    f"{item.backup_id}  created={item.created_at}  schema_v={item.schema_version}  "
                    f"size={item.database_size_bytes}  integrity={item.integrity_check}  file={item.backup_filename}"
                )
            return 0

        if args.command == "verify":
            res = verify_backup(args.backup, manifest_path=args.manifest)
            print(
                f"Verified OK: schema_v={res.schema_version} size={res.database_size_bytes} "
                f"sha256={res.sha256} checksum_verified={res.checksum_verified}"
            )
            return 0

        if args.command == "restore":
            res = restore_backup(
                args.backup,
                destination_db=args.dest,
                manifest_path=args.manifest,
                overwrite=bool(args.overwrite),
            )
            print(
                f"Restored OK: dest={res.backup_path} schema_v={res.schema_version} "
                f"size={res.database_size_bytes} sha256={res.sha256}"
            )
            return 0
    except BackupError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
