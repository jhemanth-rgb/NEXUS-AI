"""Non-destructive, atomic SQLite-to-PostgreSQL data migration utility.

Usage:
    backend/.venv/bin/python -m app.db.migrate_to_postgres \\
        --source backend/data/nexus.db \\
        --target-url postgresql://nexus:***@127.0.0.1:5432/nexus_ai \\
        --dry-run

The source SQLite database is opened strictly read-only (`?mode=ro`) and is never
modified. Copying executes inside a single PostgreSQL transaction and rolls back
completely on any failure.
"""

from __future__ import annotations

import argparse
import hashlib
import logging
import os
import sqlite3
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Final

from app.core.config import settings
from app.db.database import PostgresConnection, redact_database_url
from app.db.migrations import (
    LATEST_SCHEMA_VERSION,
    SchemaMigrationError,
    _list_pg_tables,
    _verify_pg_versioned_schema,
    _verify_versioned_schema,
    apply_postgres_migrations,
)

logger = logging.getLogger("nexus.db.migrate_to_postgres")

# Foreign-key safe insertion order (parents before children).
TRANSFER_TABLE_ORDER: Final[tuple[tuple[str, tuple[str, ...]], ...]] = (
    (
        "workspaces",
        ("id", "name", "environment", "architecture_json", "created_at", "updated_at"),
    ),
    (
        "users",
        ("id", "email", "display_name", "password_hash", "role", "is_active", "created_at", "updated_at"),
    ),
    (
        "node_quarantines",
        ("workspace_id", "node_id", "reason", "isolated_at"),
    ),
    (
        "analysis_runs",
        ("id", "workspace_id", "architecture_id", "analysis_json", "created_at"),
    ),
    (
        "defense_layers",
        (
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
        ),
    ),
    (
        "telemetry_events",
        (
            "id",
            "workspace_id",
            "timestamp",
            "category",
            "blocked",
            "containment_ms",
            "source_node_id",
            "target_node_id",
            "defense_layer_id",
        ),
    ),
    (
        "incidents",
        (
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
        ),
    ),
    (
        "shadowleak_scans",
        ("id", "workspace_id", "overall_exposure_percent", "vectors_json", "created_at"),
    ),
    (
        "whatif_simulations",
        (
            "id",
            "workspace_id",
            "scenario_id",
            "scenario_code",
            "target_node_id",
            "result_json",
            "is_active",
            "created_at",
        ),
    ),
    (
        "workspace_memberships",
        ("workspace_id", "user_id", "role", "assigned_by", "created_at"),
    ),
    (
        "auth_sessions",
        ("jti", "user_id", "issued_at", "expires_at", "revoked_at"),
    ),
    (
        "rate_limit_buckets",
        ("bucket_key", "count", "window_reset_at"),
    ),
)

REPLACE_CONFIRMATION_TOKEN: Final[str] = "REPLACE-POSTGRES-DATA"


class DataMigrationError(RuntimeError):
    """Raised cleanly with sanitized diagnostics when SQLite->PostgreSQL transfer fails."""


@dataclass(frozen=True)
class DataMigrationReport:
    """Summary of a verified SQLite-to-PostgreSQL dry-run or committed data migration."""

    source_path: Path
    target_redacted: str
    dry_run: bool
    source_schema_version: int
    target_schema_version: int
    row_counts: dict[str, int]
    telemetry_sequence_value: int | None
    replaced_existing: bool
    verified: bool


def _open_readonly_sqlite(source_path: Path) -> tuple[sqlite3.Connection, int]:
    resolved = source_path.expanduser().resolve()
    if not resolved.exists() or not resolved.is_file():
        raise DataMigrationError(f"Source SQLite database does not exist: {resolved}")
    if resolved.stat().st_size == 0:
        raise DataMigrationError(f"Source SQLite database is empty: {resolved}")

    conn = sqlite3.connect(f"{resolved.as_uri()}?mode=ro", uri=True, timeout=5.0)
    conn.row_factory = sqlite3.Row
    try:
        conn.execute("PRAGMA foreign_keys = ON;")
        integrity = [str(r[0]) for r in conn.execute("PRAGMA integrity_check;").fetchall()]
        if integrity != ["ok"]:
            raise DataMigrationError(
                f"Source SQLite integrity_check failed: {', '.join(integrity[:5])}"
            )
        fk_violations = conn.execute("PRAGMA foreign_key_check;").fetchall()
        if fk_violations:
            raise DataMigrationError(
                f"Source SQLite contains {len(fk_violations)} foreign-key violation(s)."
            )
        schema_version = int(conn.execute("PRAGMA user_version;").fetchone()[0])
        if schema_version != LATEST_SCHEMA_VERSION:
            raise DataMigrationError(
                f"Source SQLite schema version is {schema_version}; expected {LATEST_SCHEMA_VERSION}. "
                "Upgrade SQLite schema first before migrating data to PostgreSQL."
            )
        _verify_versioned_schema(conn, schema_version)
        return conn, schema_version
    except DataMigrationError:
        conn.close()
        raise
    except (sqlite3.Error, SchemaMigrationError) as exc:
        conn.close()
        raise DataMigrationError(f"Source SQLite validation failed: {exc}") from exc


def _row_digest(row: tuple[Any, ...]) -> str:
    payload = repr(row).encode("utf-8")
    return hashlib.sha256(payload).hexdigest()


def migrate_sqlite_to_postgres(
    source_path: Path,
    target_url: str,
    *,
    dry_run: bool = False,
    replace_existing: bool = False,
    confirm_replace: str | None = None,
    _before_commit_hook: Any | None = None,
) -> DataMigrationReport:
    """Copy all rows from a verified read-only SQLite DB into PostgreSQL atomically.

    When ``dry_run=True``, neither the SQLite source nor the PostgreSQL target is modified.
    When the target contains existing rows, ``replace_existing=True`` and
    ``confirm_replace == REPLACE_CONFIRMATION_TOKEN`` are both required before truncating
    inside the migration transaction.
    """
    if replace_existing and confirm_replace != REPLACE_CONFIRMATION_TOKEN:
        raise DataMigrationError(
            f"Explicit confirmation required: pass confirm_replace='{REPLACE_CONFIRMATION_TOKEN}' "
            "to replace existing PostgreSQL records."
        )

    import psycopg
    from psycopg.rows import dict_row

    sqlite_conn, src_version = _open_readonly_sqlite(source_path)
    redacted = redact_database_url(target_url)

    try:
        # Read counts from read-only SQLite source
        source_counts: dict[str, int] = {}
        for table_name, _ in TRANSFER_TABLE_ORDER:
            cnt = int(sqlite_conn.execute(f"SELECT COUNT(*) FROM {table_name}").fetchone()[0])
            source_counts[table_name] = cnt

        raw_pg = psycopg.connect(
            target_url,
            autocommit=False,
            row_factory=dict_row,
            connect_timeout=settings.db_connect_timeout_seconds,
        )
        pg_conn = PostgresConnection(raw_pg)

        try:
            if dry_run:
                pg_conn.execute("BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY;")
                pg_tables = _list_pg_tables(pg_conn)
                if "schema_migrations" in pg_tables:
                    ver_row = pg_conn.execute(
                        "SELECT COALESCE(MAX(version), 0) AS ver FROM schema_migrations"
                    ).fetchone()
                    pg_version = int(ver_row["ver"]) if ver_row is not None else 0
                else:
                    pg_version = 0

                if pg_version == LATEST_SCHEMA_VERSION:
                    _verify_pg_versioned_schema(pg_conn, pg_version)
                    for table_name, _ in TRANSFER_TABLE_ORDER:
                        existing_cnt = int(
                            pg_conn.execute(f"SELECT COUNT(*) AS cnt FROM {table_name}").fetchone()["cnt"]
                        )
                        if existing_cnt > 0 and not replace_existing:
                            raise DataMigrationError(
                                f"Target PostgreSQL table '{table_name}' already contains {existing_cnt} row(s). "
                                "Re-run with --replace-existing and explicit confirmation to overwrite."
                            )
                elif pg_version != 0 or (pg_tables - {"schema_migrations"}):
                    raise DataMigrationError(
                        f"Target PostgreSQL has incompatible schema version {pg_version}."
                    )

                pg_conn.rollback()
                return DataMigrationReport(
                    source_path=source_path.expanduser().resolve(),
                    target_redacted=redacted,
                    dry_run=True,
                    source_schema_version=src_version,
                    target_schema_version=pg_version,
                    row_counts=source_counts,
                    telemetry_sequence_value=None,
                    replaced_existing=False,
                    verified=True,
                )

            # Live migration: ensure PostgreSQL schema is at LATEST_SCHEMA_VERSION first.
            mig_report = apply_postgres_migrations(pg_conn)
            target_version = mig_report.current_version

            pg_conn.execute("BEGIN;")
            try:
                pg_conn.acquire_advisory_xact_lock("global:schema_migration")

                non_empty_tables: list[str] = []
                for table_name, _ in TRANSFER_TABLE_ORDER:
                    existing_cnt = int(
                        pg_conn.execute(f"SELECT COUNT(*) AS cnt FROM {table_name}").fetchone()["cnt"]
                    )
                    if existing_cnt > 0:
                        non_empty_tables.append(f"{table_name}({existing_cnt})")

                did_replace = False
                if non_empty_tables:
                    if not (replace_existing and confirm_replace == REPLACE_CONFIRMATION_TOKEN):
                        raise DataMigrationError(
                            f"Target PostgreSQL is non-empty ({', '.join(non_empty_tables)}). "
                            f"Pass --replace-existing --confirm-replace {REPLACE_CONFIRMATION_TOKEN} to replace atomically."
                        )
                    # Clear child/parent tables cleanly in a single statement respecting FK constraints.
                    table_list = ", ".join(name for name, _ in reversed(TRANSFER_TABLE_ORDER))
                    pg_conn.execute(f"TRUNCATE TABLE {table_list} RESTART IDENTITY CASCADE")
                    did_replace = True

                for table_name, columns in TRANSFER_TABLE_ORDER:
                    cols_sql = ", ".join(columns)
                    placeholders = ", ".join("?" for _ in columns)
                    order_col = columns[0]
                    src_rows = sqlite_conn.execute(
                        f"SELECT {cols_sql} FROM {table_name} ORDER BY {order_col} ASC"
                    ).fetchall()
                    if not src_rows:
                        continue
                    tuples = [tuple(row[col] for col in columns) for row in src_rows]
                    pg_conn.executemany(
                        f"INSERT INTO {table_name} ({cols_sql}) VALUES ({placeholders})",
                        tuples,
                    )

                # Reset telemetry_events identity sequence using transactional DDL so any
                # rollback cleanly restores prior sequence state (unlike non-transactional setval()).
                tel_stats = pg_conn.execute(
                    "SELECT COUNT(*) AS cnt, COALESCE(MAX(id), 0) AS max_id FROM telemetry_events"
                ).fetchone()
                tel_cnt = int(tel_stats["cnt"]) if tel_stats is not None else 0
                tel_max = int(tel_stats["max_id"]) if tel_stats is not None else 0
                next_tel_id = (tel_max + 1) if tel_cnt > 0 else 1
                if next_tel_id < 1:
                    raise DataMigrationError(f"Invalid telemetry identity value: {next_tel_id}")
                pg_conn.execute(
                    f"ALTER TABLE telemetry_events ALTER COLUMN id RESTART WITH {int(next_tel_id)}"
                )
                seq_val = tel_max if tel_cnt > 0 else None

                # Verify exact row counts & sample checksums before committing.
                for table_name, columns in TRANSFER_TABLE_ORDER:
                    pg_cnt = int(
                        pg_conn.execute(f"SELECT COUNT(*) AS cnt FROM {table_name}").fetchone()["cnt"]
                    )
                    if pg_cnt != source_counts[table_name]:
                        raise DataMigrationError(
                            f"Verification mismatch for '{table_name}': source={source_counts[table_name]}, target={pg_cnt}."
                        )
                    if source_counts[table_name] > 0:
                        cols_sql = ", ".join(columns)
                        order_sql = ", ".join(columns)
                        src_sample = sqlite_conn.execute(
                            f"SELECT {cols_sql} FROM {table_name} ORDER BY {order_sql} LIMIT 25"
                        ).fetchall()
                        pg_sample = pg_conn.execute(
                            f"SELECT {cols_sql} FROM {table_name} ORDER BY {order_sql} LIMIT 25"
                        ).fetchall()
                        src_hashes = [_row_digest(tuple(r[c] for c in columns)) for r in src_sample]
                        pg_hashes = [_row_digest(tuple(r[c] for c in columns)) for r in pg_sample]
                        if src_hashes != pg_hashes:
                            raise DataMigrationError(
                                f"Data checksum mismatch detected in table '{table_name}' during verification."
                            )

                if callable(_before_commit_hook):
                    _before_commit_hook(pg_conn)

                pg_conn.commit()
                logger.info(
                    "SQLite->PostgreSQL data migration committed (target=%s tables=%d total_rows=%d).",
                    redacted,
                    len(TRANSFER_TABLE_ORDER),
                    sum(source_counts.values()),
                )
                return DataMigrationReport(
                    source_path=source_path.expanduser().resolve(),
                    target_redacted=redacted,
                    dry_run=False,
                    source_schema_version=src_version,
                    target_schema_version=target_version,
                    row_counts=source_counts,
                    telemetry_sequence_value=seq_val,
                    replaced_existing=did_replace,
                    verified=True,
                )
            except Exception as exc:
                try:
                    pg_conn.rollback()
                except Exception:
                    pass
                if isinstance(exc, DataMigrationError):
                    raise
                raise DataMigrationError(
                    f"SQLite->PostgreSQL transfer rolled back due to error: {type(exc).__name__}: {exc}"
                ) from exc
        finally:
            try:
                raw_pg.close()
            except Exception:
                pass
    finally:
        sqlite_conn.close()


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Safely migrate NEXUS-AI data from a read-only SQLite database into PostgreSQL."
    )
    parser.add_argument(
        "--source",
        type=Path,
        required=True,
        help="Path to the source SQLite database file (opened read-only).",
    )
    parser.add_argument(
        "--target-url",
        type=str,
        default=os.getenv("NEXUS_DB_URL", ""),
        help="PostgreSQL connection DSN (defaults to NEXUS_DB_URL env var).",
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Validate source and inspect target without modifying either database.",
    )
    parser.add_argument(
        "--replace-existing",
        action="store_true",
        help="Allow truncating existing non-empty PostgreSQL tables before copying.",
    )
    parser.add_argument(
        "--confirm-replace",
        type=str,
        default=None,
        help=f"Required confirmation string ('{REPLACE_CONFIRMATION_TOKEN}') when --replace-existing is set.",
    )
    args = parser.parse_args(argv)

    if not args.target_url.strip():
        print("Error: --target-url or NEXUS_DB_URL must be specified.", file=sys.stderr)
        return 2

    try:
        report = migrate_sqlite_to_postgres(
            source_path=args.source,
            target_url=args.target_url.strip(),
            dry_run=args.dry_run,
            replace_existing=args.replace_existing,
            confirm_replace=args.confirm_replace,
        )
    except DataMigrationError as exc:
        print(f"Data migration failed: {exc}", file=sys.stderr)
        return 1

    mode = "DRY-RUN" if report.dry_run else "COMMITTED"
    total_rows = sum(report.row_counts.values())
    print(
        f"[{mode}] source_v={report.source_schema_version} target_v={report.target_schema_version} "
        f"target={report.target_redacted} total_rows={total_rows} seq={report.telemetry_sequence_value}"
    )
    for table_name, cnt in report.row_counts.items():
        print(f"  {table_name}: {cnt}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
