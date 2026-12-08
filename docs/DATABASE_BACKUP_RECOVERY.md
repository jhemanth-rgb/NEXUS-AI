# NEXUS-AI SQLite Backup, Restore & Disaster Recovery Guide

**Module & CLI:** [`backend/app/db/backup.py`](../backend/app/db/backup.py) (local CLI only; intentionally **not** exposed over HTTP API routes).  
**Related Docs:** [`DATABASE_CONCURRENCY_AUDIT.md`](DATABASE_CONCURRENCY_AUDIT.md), [`DATABASE_MIGRATIONS.md`](DATABASE_MIGRATIONS.md).

---

## 1. Backup Architecture & WAL Considerations

Because NEXUS-AI operates SQLite with `PRAGMA journal_mode = WAL`, committed writes reside across `nexus.db`, `nexus.db-wal`, and `nexus.db-shm`. Copying `nexus.db` with plain `cp` while workers run risks torn pages and missing WAL frames.

[`create_backup`](../backend/app/db/backup.py#L189) performs WAL-consistent snapshots using SQLite's online backup API (`sqlite3.Connection.backup`):

1. Copies committed main DB + WAL state safely from the source connection into a staging `.tmp` file in the target backup directory without blocking active readers/writers.
2. Converts the staging archive to rollback journal mode (`PRAGMA journal_mode = DELETE`) and strips transient sidecars so every stored backup is a standalone single `.db` file.
3. Validates the staged backup with `PRAGMA integrity_check` (`== "ok"`), `PRAGMA foreign_key_check` (`0` violations), and schema compatibility (`PRAGMA user_version <= LATEST_SCHEMA_VERSION` + table/column/index verification).
4. Computes `database_size_bytes` and `sha256` checksum, then atomically writes the backup `.db` and companion `<backup_id>.manifest.json` (`BackupManifest`: `backup_id`, `created_at`, `schema_version`, `database_size_bytes`, `sha256`, `integrity_check`, `foreign_key_check_passed`, `backup_filename`).
5. **Secret Hygiene:** Manifests and audit logs never store passwords, password hashes, JWTs, signing keys, or user/workspace table contents.

---

## 2. CLI Usage & Examples

Run commands from the repository root with `PYTHONPATH=backend`:

```bash
# 1. Create a verified WAL-consistent backup (no automatic deletion by default)
PYTHONPATH=backend backend/.venv/bin/python -m app.db.backup backup \
  --db backend/data/nexus.db \
  --backup-dir backend/data/backups

# Optional: retain only the N newest backups explicitly (disabled unless --keep-last is passed)
PYTHONPATH=backend backend/.venv/bin/python -m app.db.backup backup \
  --db backend/data/nexus.db \
  --backup-dir backend/data/backups \
  --keep-last 14

# 2. List recorded backups sorted newest-first
PYTHONPATH=backend backend/.venv/bin/python -m app.db.backup list \
  --backup-dir backend/data/backups

# 3. Verify integrity, foreign keys, schema version & SHA-256 against manifest
PYTHONPATH=backend backend/.venv/bin/python -m app.db.backup verify \
  --backup backend/data/backups/nexus-backup-20261208T120000Z-abcd1234.db

# 4. Restore to an explicit destination (never overwrites implicitly)
PYTHONPATH=backend backend/.venv/bin/python -m app.db.backup restore \
  --backup backend/data/backups/nexus-backup-20261208T120000Z-abcd1234.db \
  --dest /tmp/nexus-restored-check.db
```

---

## 3. Backup Verification & Restore Procedure

[`verify_backup`](../backend/app/db/backup.py#L137) and [`restore_backup`](../backend/app/db/backup.py#L325) enforce fail-closed validation:

- **Pre-Restore Validation:** Verifies file non-emptiness, SHA-256 & byte-size parity with `.manifest.json` (when present), `PRAGMA integrity_check == 'ok'`, `PRAGMA foreign_key_check == []`, and schema version compatibility (future versions `> LATEST_SCHEMA_VERSION` and incomplete schemas are rejected).
- **Atomic Staging & Destination Protection:** Requires an explicit `--dest` path, refuses to overwrite an existing destination unless `--overwrite` is supplied, stages into a same-directory `.tmp` file via `Connection.backup`, re-verifies the staged DB, and performs atomic `os.replace()`. If any validation fails, the original destination remains completely untouched.
- **WAL/SHM Sidecar Cleanup:** On successful atomic swap, stale destination `-wal`, `-shm`, and `-journal` sidecars belonging to the prior DB are removed so old WAL frames cannot replay onto the restored database.

> [!IMPORTANT]
> Before restoring over an application's active database (`--dest <NEXUS_DB_PATH> --overwrite`), **stop all FastAPI/uvicorn workers or place the deployment in a controlled maintenance window** so open file descriptors and concurrent writers cannot hold old WAL/SHM state.

---

## 4. Retention Policy & Recommended Deployment Cadence

- **Non-Destructive Default:** Backups are **never** automatically pruned unless `--keep-last N` (`keep_last >= 1`) is explicitly passed to `backup` or [`apply_retention_policy`](../backend/app/db/backup.py#L304).
- **No Built-In Scheduler or Cloud Upload:** NEXUS-AI does not embed background cron daemons or external object-storage uploaders; host cron/systemd/orchestrator timers should invoke `python -m app.db.backup backup` and ship verified archives off-host according to operator policy.
- **Recommended Deployment Policy (Operational Guideline):**
  - Take a verified pre-upgrade backup before every application release or schema migration.
  - Run automated daily online backups (with `--keep-last 14` or `30` plus off-host replication) in single-instance production, paired with periodic `verify` / `restore --dest <scratch>` drill checks.

---

## 5. Disaster Recovery Checklist

1. Halt all NEXUS-AI backend worker processes against the affected database.
2. Preserve forensic copies of broken `nexus.db`, `nexus.db-wal`, and `nexus.db-shm` before recovery.
3. Run `python -m app.db.backup list` and select the latest verified backup.
4. Run `python -m app.db.backup verify --backup <file>` to re-confirm SHA-256, `integrity_check`, foreign keys, and schema version (`<= LATEST_SCHEMA_VERSION`).
5. Restore first to a scratch path (`--dest /tmp/verify.db`) or run directly to `NEXUS_DB_PATH` with `--overwrite` while workers are stopped.
6. Confirm zero stale `-wal`/`-shm` remnants remain at `NEXUS_DB_PATH` before starting workers.
7. Start backend workers (`lifespan()` validates schema version cleanly) and check `/api/v1/health` and workspace overview parity.

---

## 6. Operational Limitations

- Single-file SQLite online backup assumes single-host local storage and relies on the OS filesystem supporting atomic `os.replace()` within the target directory.
- `restore_backup` does not automatically shut down running `uvicorn` workers; operators must enforce maintenance mode before replacing an active live DB file.
- Automated `LOW-01`..`LOW-04` optimizations and future multi-instance PostgreSQL failover remain outside Stage 10C SQLite scope.
