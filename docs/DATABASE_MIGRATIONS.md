# NEXUS-AI Versioned Database Migration System

**Current Schema Version:** `3` (`LATEST_SCHEMA_VERSION = 3`)  
**Engine:** SQLite WAL (`PRAGMA user_version` + `schema_migrations` audit table)  
**Implementation:** [migrations.py](../backend/app/db/migrations.py) wired through [`init_db`](../backend/app/db/database.py#L100) and FastAPI `lifespan()` via [seed.py](../backend/app/db/seed.py#L14-L47).

---

## 1. Migration Architecture

1. **Dual Authoritative Tracking:**
   - SQLite's built-in integer `PRAGMA user_version` stores the atomic schema version inside the database header.
   - `schema_migrations (version INTEGER PRIMARY KEY, name TEXT NOT NULL, applied_at TEXT NOT NULL)` records the applied migration history and timestamps for auditability.
2. **Atomic Transactional DDL & Write Serialization:**
   - [`apply_migrations`](../backend/app/db/migrations.py#L515) runs inside `immediate_transaction(conn)` (`BEGIN IMMEDIATE`), ensuring concurrent worker startups serialize cleanly before checking `PRAGMA user_version`.
   - Every migration executes individual `conn.execute(...)` statements (never `executescript()`), keeping DDL, data normalization, `schema_migrations` entries, and `PRAGMA user_version` updates atomic inside the same transaction. Any failure triggers a full SQLite `ROLLBACK` leaving `PRAGMA user_version` and schema unchanged.
3. **Startup Order & No-Op Current Path:**
   - `main.py:lifespan()` calls `initialize_and_seed_database()`, which invokes `init_db()` (`migrate_database()`) **before** `seed_workspaces()`, `bootstrap_admin_from_env()`, or serving any request.
   - When `PRAGMA user_version == LATEST_SCHEMA_VERSION`, [`_verify_versioned_schema`](../backend/app/db/migrations.py#L476) validates table/column/index invariants and returns `modified=False` without issuing writes.
   - When `PRAGMA user_version > LATEST_SCHEMA_VERSION`, startup fails closed with [`SchemaMigrationError`](../backend/app/db/migrations.py#L25) to prevent accidental downgrade or corruption.

---

## 2. Migration History

| Version | Name | Scope & Contents |
| :--- | :--- | :--- |
| **`1`** | `0001_core_workspace_schema` | Core Stages 1–9 tables (`workspaces`, `node_quarantines`, `analysis_runs`, `defense_layers`, `telemetry_events`, `incidents`, `shadowleak_scans`, `whatif_simulations`) and 5 core secondary indexes. |
| **`2`** | `0002_auth_rbac_and_rate_limits` | Stage 10B tables (`users`, `workspace_memberships`, `auth_sessions`, `rate_limit_buckets`) and indexes (`idx_auth_sessions_user`, `idx_rate_limit_reset`). |
| **`3`** | `0003_whatif_active_unique_index` | Deactivates stale duplicate `is_active = 1` rows in `whatif_simulations` (if any exist) and creates partial unique index `idx_whatif_one_active_per_workspace ON whatif_simulations (workspace_id) WHERE is_active = 1`. |

---

## 3. Legacy Database Compatibility (`PRAGMA user_version == 0`)

Before upgrading an unversioned database (`PRAGMA user_version == 0`), [`_detect_unversioned_baseline`](../backend/app/db/migrations.py#L444) inspects actual tables and `PRAGMA table_info(...)` columns rather than blindly stamping `user_version`:

- **Fresh empty DB (`0` tables):** Detected baseline `0`; executes migrations `1 -> 2 -> 3`.
- **Stage 1–9 DB (8 core tables, e.g., pre-auth `nexus.db`):** Verifies all 8 core tables and required columns, records `(1, '0001_core_workspace_schema (verified legacy baseline)')`, preserves all existing records, and executes migrations `2 -> 3`.
- **Stage 10B DB (12 tables, without `idx_whatif_one_active_per_workspace`):** Verifies all 8 core + 4 auth/rate-limit tables & columns, records baselines `1` & `2`, and executes migration `3` (safely normalizing duplicate active WhatIf rows if present).
- **Stage 10C.3 DB (12 tables + `idx_whatif_one_active_per_workspace`, `user_version == 0`):** Verifies all 12 tables, runs migration `3` idempotently (`CREATE UNIQUE INDEX IF NOT EXISTS`, `0` row updates on valid active rows), records `schema_migrations`, and sets `user_version = 3`.
- **Incomplete or Corrupt Legacy Schema:** Missing expected tables or required columns fail closed immediately with a sanitized [`SchemaMigrationError`](../backend/app/db/migrations.py#L25) listing only logical table/column mismatches.

---

## 4. How to Add Future Migrations

1. Implement `_apply_v4_<description>(conn: sqlite3.Connection) -> None` in [migrations.py](../backend/app/db/migrations.py) using individual `conn.execute(...)` calls (no `executescript()`), keeping all changes additive or preserving existing rows.
2. Append a contiguous `MigrationSpec(version=4, name="0004_...", description=..., apply=...)` entry to `MIGRATIONS` and increment `LATEST_SCHEMA_VERSION = 4`.
3. Extend `_verify_versioned_schema()` (and `V*_EXPECTED_COLUMNS` / indexes as needed) to assert version `4` structural invariants.
4. Keep `SCHEMA_SQL` in [database.py](../backend/app/db/database.py) synchronized if new fresh-install DDL is added, and add isolated `tmp_path` upgrade + rollback tests in [test_stage10c_migrations.py](../backend/tests/test_stage10c_migrations.py).

---

## 5. Failure, Recovery & Operational Upgrade Procedure

1. **Before Upgrading Production:** Stop write traffic (or take a live WAL-safe snapshot via SQLite's online backup API: `sqlite3 "$DB_PATH" ".backup '$BACKUP_PATH'"` or `VACUUM INTO '$BACKUP_PATH';`). Verify the snapshot with `PRAGMA integrity_check;`.
2. **Apply Upgrade:** Start the updated application cleanly (or execute `python -c "from pathlib import Path; from app.db.migrations import migrate_database; migrate_database(Path('...'))"`). Startup executes [`migrate_database`](../backend/app/db/migrations.py#L606) before opening endpoints.
3. **Failure & Rollback Behavior:**
   - **Mid-migration SQL/Runtime failure:** Transaction rolls back automatically; `PRAGMA user_version` remains at its pre-upgrade version and no partial schema changes persist.
   - **Downgrading Application Binaries:** If rolling back to an older application binary after a schema upgrade (`user_version` higher than supported by older code), restore the pre-upgrade SQLite backup rather than running down-migrations on stateful tables.
