# NEXUS-AI Stage 10C.1–10C.5 — Database Architecture, Concurrency, Migrations & Backup Audit

**Audit & Remediation Scope:** SQLite engine/connection management, repository & service transactions, concurrency safety, GET read/write separation, relational integrity, versioned migration system (`Stage 10C.4`), WAL-safe online backup & restore (`Stage 10C.5`), Stage 10C.2 (`HIGH-01`, `HIGH-02`), Stage 10C.3 (`MED-01`, `MED-02`, `MED-03`, `MED-05`), Stage 10C.4 (`MED-04`), and future PostgreSQL transition readiness.  
**Verification Method:** Inspection across [backend/app/db/](../backend/app/db/database.py), [backend/app/api/v1/](../backend/app/api/v1/deps.py), and [backend/app/services/](../backend/app/services/auth_service.py), plus isolated temporary-database concurrency, migration, and backup/restore tests in [test_stage10c_database_concurrency_audit.py](../backend/tests/test_stage10c_database_concurrency_audit.py), [test_stage10c_migrations.py](../backend/tests/test_stage10c_migrations.py), and [test_stage10c_backup_restore.py](../backend/tests/test_stage10c_backup_restore.py) (`tmp_path` only; active `backend/data/nexus.db` untouched).

---

## 1. Executive Verdict

**Status: STAGE 10C DATABASE HARDENING COMPLETE FOR SINGLE-INSTANCE SQLITE PRODUCTION (CONCURRENCY, MIGRATIONS & WAL BACKUP/RESTORE VERIFIED).**

- **Critical Findings:** `0`
- **High Findings:** **`0` active** (`2` fixed in Stage 10C.2: `HIGH-01`, `HIGH-02`)
- **Medium Findings:** **`0` active** (`4` fixed in Stage 10C.3: `MED-01`, `MED-02`, `MED-03`, `MED-05`; `1` fixed in Stage 10C.4: `MED-04`)
- **Backup & Disaster Recovery:** Implemented and verified in Stage 10C.5 ([backup.py](../backend/app/db/backup.py), [DATABASE_BACKUP_RECOVERY.md](DATABASE_BACKUP_RECOVERY.md)).
- **Low Findings:** `4` (`PRAGMA journal_mode = WAL` + `synchronous = FULL` overhead per connection & nested `SqliteRateLimitStore` connection inside `get_db`; unpruned append/session tables; weak/missing FK references on metadata/ID columns; service-layer coupling to raw `sqlite3.Connection`)
- **Informational Notes:** `2` (verified `100%` GET read-only purity under `PRAGMA query_only = ON`; `check_same_thread=False` threadpool handoff pattern)

---

## 2. Current Database Architecture

| Aspect | Verified Implementation | Location |
| :--- | :--- | :--- |
| **Engine & Runtime** | SQLite `3.50.4` via Python `sqlite3` stdlib (`Row` factory, default `DEFAULT_DATABASE_PATH = BACKEND_DIR / "data" / "nexus.db"`). | [database.py](../backend/app/db/database.py#L25-L42), [config.py](../backend/app/core/config.py#L18) |
| **Connection Creation** | `sqlite3.connect(str(resolved), check_same_thread=False, timeout=5.0)` using Python's default deferred transaction mode (`isolation_level=""`), plus explicit [`immediate_transaction`](../backend/app/db/database.py#L60) and [`read_transaction`](../backend/app/db/database.py#L88) helpers. | [database.py](../backend/app/db/database.py#L33-L97) |
| **Active PRAGMAs** | `foreign_keys = ON (1)`, `busy_timeout = 5000`, `journal_mode = WAL`; `synchronous = FULL (2)`, `wal_autocheckpoint = 1000`, `locking_mode = normal`, `auto_vacuum = 0`. | [database.py](../backend/app/db/database.py#L38-L41) |
| **Lifecycle & Scope** | `connection_scope()` commits on clean exit, rolls back on exception, and always calls `conn.close()`. FastAPI injects one connection per request via `get_db()`. | [database.py](../backend/app/db/database.py#L46-L56), [deps.py](../backend/app/api/v1/deps.py#L30-L33) |
| **Dual-Connection Pattern** | `SqliteRateLimitStore.hit()` opens a second short-lived `connection_scope()` on the same `nexus.db` file during rate-limited `POST`/`PATCH`/`DELETE` dependencies while `get_db()` holds the request's main connection open. | [rate_limit_service.py](../backend/app/services/rate_limit_service.py#L56-L108) |
| **Thread Handling** | Sync endpoints execute in Starlette's AnyIO worker threadpool; `check_same_thread=False` allows FastAPI dependency setup (`get_db`, `get_current_user`) and endpoint teardown across thread hops without sharing connections across concurrent requests. | [database.py](../backend/app/db/database.py#L36) |
| **Startup & Migrations** | `lifespan()` runs `initialize_and_seed_database()`: `init_db()` (`migrate_database()` at version `3`), `seed_workspaces()`, and `bootstrap_admin_from_env()` before serving requests. | [main.py](../backend/app/main.py#L296-L303), [seed.py](../backend/app/db/seed.py#L14-L47), [migrations.py](../backend/app/db/migrations.py#L606) |

### Schema Inventory (13 Tables Including `schema_migrations`, 8 Indexes)
- **Domain & Posture (8 tables):** `workspaces`, `node_quarantines`, `analysis_runs` (`idx_analysis_runs_workspace_created`), `defense_layers`, `telemetry_events` (`idx_telemetry_events_workspace_ts`), `incidents` (`idx_incidents_workspace_created`), `shadowleak_scans` (`idx_shadowleak_workspace_created`), `whatif_simulations` (`idx_whatif_workspace_created`, `idx_whatif_one_active_per_workspace`).
- **Auth, Rate Limiting & Migrations (5 tables):** `users`, `workspace_memberships`, `auth_sessions` (`idx_auth_sessions_user`), `rate_limit_buckets` (`idx_rate_limit_reset`), `schema_migrations`.

---

## 3. Read/Write Separation Verification

All **15** `GET` routes under `/api/v1` (`/health`, `/auth/me`, `/auth/users`, `/architectures/sample`, `/workspaces`, plus all 10 workspace read routes) were verified statically and executed against an isolated SQLite database with **`PRAGMA query_only = ON`** in [`test_all_get_endpoints_succeed_under_sqlite_query_only`](../backend/tests/test_stage10c_database_concurrency_audit.py).

- **Verified:** Zero `GET` endpoints write to SQLite. `/overview`, `/resilience`, `/defense-layers`, `/risk-matrix`, `/incidents`, and `/shadowleak` all opt out of writes via `persist=False` / `persist_layers=False` / `sync_first=False` / `use_projected_incidents=True` / `persist_if_missing=False`.
- **Remaining Design Smell:** [`evaluate_defense_layers`](../backend/app/services/defense_service.py#L60-L65) and [`compute_resilience`](../backend/app/services/resilience_engine.py#L125-L132) still default to `persist: bool = True` / `persist_layers: bool = True`, creating an API footgun if new read callers omit the keyword override. Startup lifespan (`initialize_and_seed_database`) and rate-limited `POST`/`PATCH`/`DELETE` dependencies perform expected writes outside `GET` reads.

---

## 4. Concurrency & Integrity Findings (Classified)

### High (Resolved in Stage 10C.2)
1. **[HIGH-01 — RESOLVED] Last-Admin Deactivation/Demotion Race ([`immediate_transaction`](../backend/app/db/database.py#L60), [`update_user_lifecycle`](../backend/app/services/auth_service.py#L198))**  
   - **Original Defect:** `SELECT COUNT(*)` inside `update_user_lifecycle` ran outside any SQLite write lock under deferred transactions, allowing two concurrent `ADMIN` deactivations to both see `count_admins == 2` and leave `0` active administrators.
   - **Stage 10C.2 Fix:** Added [`immediate_transaction`](../backend/app/db/database.py#L60) (`BEGIN IMMEDIATE` when outside a transaction, `SAVEPOINT` if already inside a transaction, committing on exit and rolling back cleanly on any failure). `update_user_lifecycle()` now performs target lookup, self-demotion/last-admin guards, `update_user_status_and_role`, session revocation (`revoke_all_user_sessions`), and membership lookup atomically inside `immediate_transaction(conn)`.
   - **Regression Evidence:** [`test_concurrent_last_admin_deactivation_prevented_by_immediate_transaction`](../backend/tests/test_stage10c_database_concurrency_audit.py) confirms concurrent deactivation of two active `ADMIN` accounts blocks at `BEGIN IMMEDIATE`, allows exactly one deactivation, rejects the second with `ValueError` (`Cannot deactivate or demote the last active administrator.`), leaves `1` active admin, revokes only the deactivated admin's session, and preserves rollback atomicity on mid-transaction exception.
2. **[HIGH-02 — RESOLVED] Defense Policy Lost Update ([`DefenseLayerRepository.upsert_defense_layer`](../backend/app/db/repositories.py#L218), [`update_defense_layer_policy`](../backend/app/services/defense_service.py#L258))**  
   - **Original Defect:** `update_defense_layer_policy()` evaluated and persisted all 4 `defense_layers` rows using stale pre-lock `SELECT` snapshots, allowing concurrent updates to different layers to overwrite each other's `policy_note`.
   - **Stage 10C.2 Fix:** Separated in-memory metric computation ([`_compute_defense_layers_snapshot`](../backend/app/services/defense_service.py#L62)) from transaction scope. `update_defense_layer_policy()` now executes inside `immediate_transaction(conn)` and writes **only the targeted `layer_id`** (never rewriting sibling layers). Additionally, [`evaluate_defense_layers`](../backend/app/services/defense_service.py#L246) uses `immediate_transaction(conn)` when `persist=True` and passes `preserve_existing_policy_note=True` (`policy_note = defense_layers.policy_note` on conflict) so metric refreshes never clobber saved policy notes.
   - **Regression Evidence:** [`test_concurrent_defense_policy_updates_preserve_both_notes_and_metrics`](../backend/tests/test_stage10c_database_concurrency_audit.py) executes concurrent `input-filtering` policy update, `output-inspection` policy update, and `evaluate_defense_layers(..., persist=True)` sync; all 3 succeed with both updated `policy_note` values surviving and all SQLite metrics matching fresh read-only computation.

### Medium (All 5 Resolved Across Stages 10C.3–10C.4)
3. **[MED-01 — RESOLVED] Concurrent `WhatIf` Run / Clear Races & Active Uniqueness Invariant ([migrations.py](../backend/app/db/migrations.py#L349-L380), [`WhatIfRepository.save_simulation`](../backend/app/db/repositories.py#L460), [`run_whatif_simulation`](../backend/app/services/whatif_engine.py#L565), [`clear_whatif_simulation`](../backend/app/services/whatif_engine.py#L949), [`set_node_quarantine`](../backend/app/api/v1/workspaces.py#L166))**  
   - **Fix & Constraint Strategy:** Added partial unique index `idx_whatif_one_active_per_workspace ON whatif_simulations (workspace_id) WHERE is_active = 1` via migration `v3` (`_apply_v3_whatif_active_unique_index` in [migrations.py](../backend/app/db/migrations.py#L349)), which safely deactivates any older duplicate active rows per workspace before creating the index. Wrapped `WhatIfRepository.save_simulation()`, `run_whatif_simulation()`, `clear_whatif_simulation()`, and `set_node_quarantine()` inside `immediate_transaction(conn)` and routed simulated incident cleanup through [`IncidentRepository.delete_whatif_incidents`](../backend/app/db/repositories.py#L397).
   - **Regression Evidence:** [`test_transaction_rollback_and_cascade_integrity`](../backend/tests/test_stage10c_database_concurrency_audit.py) confirms duplicate active SQL inserts raise `sqlite3.IntegrityError`, and [`test_whatif_partial_unique_index_backward_compat_and_concurrent_run_clear`](../backend/tests/test_stage10c_database_concurrency_audit.py) verifies legacy duplicate normalization plus 18 concurrent `run`/`clear`/`quarantine` operations maintaining `active_cnt <= 1`, `sim_inc_cnt == active_cnt`, clean `0`-row clear, and `PRAGMA integrity_check == 'ok'`.
4. **[MED-02 — RESOLVED] Incident Status Preservation & Sync Serialization ([`sync_structural_incidents`](../backend/app/services/incident_service.py#L185), [`update_incident_status`](../backend/app/services/incident_service.py#L294), [`analyze_workspace`](../backend/app/api/v1/workspaces.py#L134))**  
   - **Fix Strategy:** Updated `_build_structural_incident_specs()` to preserve `MITIGATED` when `existing["status"] == "MITIGATED"` even while the affected node is quarantined, while keeping auto-containment (`INVESTIGATING -> CONTAINED` with `resolved_at IS NULL`), release reopening (`CONTAINED -> INVESTIGATING` when `resolved_at IS NULL`), and manual containment preservation (`resolved_at IS NOT NULL`). Wrapped `sync_structural_incidents()`, `update_incident_status()`, and `analyze_workspace()` inside `immediate_transaction(conn)`.
   - **Regression Evidence:** [`test_incident_mitigated_status_preserved_across_quarantine_and_concurrent_sync`](../backend/tests/test_stage10c_database_concurrency_audit.py) proves `MITIGATED` survives repeated quarantine/release sync cycles alongside `INVESTIGATING <-> CONTAINED` auto-transitions and concurrent `PATCH` + sync serialization.
5. **[MED-03 — RESOLVED] Atomic Workspace Upsert, Seed Serialization & Duplicate Email Handling ([`WorkspaceRepository.upsert_workspace`](../backend/app/db/repositories.py#L37), [`seed_workspaces`](../backend/app/db/seed.py#L14), [`create_user_account`](../backend/app/services/auth_service.py#L153))**  
   - **Fix Strategy:** Replaced `SELECT`-then-`INSERT`/`UPDATE` in `WorkspaceRepository.upsert_workspace()` with atomic `INSERT ... ON CONFLICT(id) DO UPDATE`; wrapped `seed_workspaces()` in `immediate_transaction(conn)`. In `create_user_account()`, moved duplicate email check + `create_user()` inside `immediate_transaction(conn)` (after password hashing) and mapped only `unique constraint failed: users.email` `sqlite3.IntegrityError` to `ValueError` (`HTTP 400`), letting unrelated constraint errors propagate.
   - **Regression Evidence:** [`test_concurrent_workspace_upserts_and_duplicate_user_creation_deterministic`](../backend/tests/test_stage10c_database_concurrency_audit.py) verifies concurrent seeding/upserts produce zero duplicates or errors, 4 concurrent duplicate `create_user_account()` calls yield 1 creation + 3 deterministic `ValueError` rejections, and unrelated `CHECK constraint` `IntegrityError` propagates unmasked.
6. **[MED-04 — RESOLVED] Versioned Schema Migration System Implemented ([migrations.py](../backend/app/db/migrations.py), [`init_db`](../backend/app/db/database.py#L100), [DATABASE_MIGRATIONS.md](DATABASE_MIGRATIONS.md))**  
   - **Fix Strategy:** Implemented transactional versioned migrations (`LATEST_SCHEMA_VERSION = 3`) in [migrations.py](../backend/app/db/migrations.py) using `PRAGMA user_version` + `schema_migrations` audit table inside `immediate_transaction(conn)` via single-statement execution (`conn.execute`). `init_db()` delegates to [`migrate_database`](../backend/app/db/migrations.py#L606), which detects and column-verifies legacy Stage 1–9 (`v1`), Stage 10B (`v2`), and Stage 10C.3 schemas, upgrades safely without data loss, stays a write-free no-op at current version, and fails closed with sanitized `SchemaMigrationError` on future versions (`> 3`) or incomplete/corrupted schemas.
   - **Regression Evidence:** 7 isolated tests in [test_stage10c_migrations.py](../backend/tests/test_stage10c_migrations.py) prove fresh `0->3`, legacy Stage 1–9 `1->3`, Stage 10B/10C.3 upgrades with data/FK/unique-index preservation, repeated no-op execution, future-version & corrupt-legacy startup rejection, atomic mid-migration rollback (`PRAGMA user_version` preserved), and 8-thread concurrent migration safety.
7. **[MED-05 — RESOLVED] Consistent `GET /overview` WAL Snapshot Reads ([`read_transaction`](../backend/app/db/database.py#L88), [`get_workspace_overview`](../backend/app/api/v1/workspaces.py#L222))**  
   - **Fix Strategy:** Added `read_transaction(conn)` (`BEGIN DEFERRED;` followed by `conn.rollback()` in `finally`) and wrapped all 8 queries in `get_workspace_overview()` inside it, holding one consistent WAL read snapshot without acquiring write locks.
   - **Regression Evidence:** [`test_overview_read_transaction_returns_consistent_snapshot_under_concurrent_write`](../backend/tests/test_stage10c_database_concurrency_audit.py) confirms an in-flight `GET /overview` interrupted by a committed `run_whatif_simulation` returns a clean pre-write snapshot (`active_simulation=None`, zero `whatif` incidents), followed by a consistent post-write snapshot on the next GET, while [`test_all_get_endpoints_succeed_under_sqlite_query_only`](../backend/tests/test_stage10c_database_concurrency_audit.py) confirms full `PRAGMA query_only = ON` purity.

### Low
8. **[LOW-01] Per-Connection PRAGMA Overhead & Synchronous Mode (`WAL` + `FULL`) ([`database.py`](../backend/app/db/database.py#L39-L41))**  
   `PRAGMA journal_mode = WAL;` runs on every `get_connection()` call (twice per rate-limited mutation due to `SqliteRateLimitStore`), rather than once in `init_db()`. Default `synchronous = FULL (2)` adds `fsync` latency per WAL commit compared to WAL-standard `PRAGMA synchronous = NORMAL`. *(Note: concurrent `SqliteRateLimitStore` + telemetry stress across 12 threads / 24 writes succeeded cleanly in [`test_concurrent_sqlite_rate_limit_and_telemetry_writes_no_lost_events`](../backend/tests/test_stage10c_database_concurrency_audit.py) with `PRAGMA integrity_check == 'ok'`.)*
9. **[LOW-02] Unbounded Growth on Non-Rate-Limit Tables ([`migrations.py`](../backend/app/db/migrations.py))**  
   `rate_limit_buckets` prunes expired rows every 250 writes, whereas `auth_sessions`, `analysis_runs`, `shadowleak_scans`, `whatif_simulations`, and `telemetry_events` grow indefinitely without TTL/retention pruning.
10. **[LOW-03] Referential Integrity Gaps in Application-Level IDs & `workspaces` Row Edits**  
    `node_quarantines.node_id`, `telemetry_events.(source_node_id, target_node_id, defense_layer_id)`, and `workspace_memberships.assigned_by` have no DB-level foreign keys; `users.email` relies on `.strip().lower()` rather than `COLLATE NOCASE`. *(Verified in [`test_transaction_rollback_and_cascade_integrity`](../backend/tests/test_stage10c_database_concurrency_audit.py): `ON DELETE CASCADE` on `workspaces(id)` and `users(id)` and `connection_scope` exception rollback both work properly.)*
11. **[LOW-04] Direct `sqlite3.Connection` & Raw SQL Coupling Across Services**  
    Although `backend/app/db/repositories.py` and `auth_repository.py` encapsulate most queries, [`incident_service.py`](../backend/app/services/incident_service.py#L225-L310) and [`whatif_engine.py`](../backend/app/services/whatif_engine.py#L589-L942) issue raw `conn.execute(...)` SQL and import `sqlite3` directly across all service modules.

### Informational
- **Verified GET Purity:** Confirmed zero unexpected persistence across all 15 `GET` endpoints under `PRAGMA query_only = ON`.
- **Same-Thread Check:** `check_same_thread=False` safely accommodates FastAPI/AnyIO threadpool execution while `get_db()` guarantees one request per connection (except the short-lived `SqliteRateLimitStore` connection).

---

## 5. Migration Readiness Assessment (Updated Stage 10C.4)

- **Implemented State:** Versioned SQLite migrations (`LATEST_SCHEMA_VERSION = 3`) in [migrations.py](../backend/app/db/migrations.py) track both `PRAGMA user_version` and `schema_migrations` atomically inside `BEGIN IMMEDIATE` before startup seeding or HTTP handling, verifying legacy schemas prior to baseline assignment, blocking unknown future versions (`> 3`), and rolling back cleanly on failure (documented in [DATABASE_MIGRATIONS.md](DATABASE_MIGRATIONS.md)).
- **Remaining Operational Practice:** Pair schema upgrades with WAL-safe online backups (`sqlite3 .backup` / `VACUUM INTO`) in Stage 10C backup tooling so binary rollbacks restore pre-upgrade snapshots cleanly.

---

## 6. WAL-Aware Backup & Recovery Implementation (Updated Stage 10C.5)

Implemented in [backup.py](../backend/app/db/backup.py) and documented in [DATABASE_BACKUP_RECOVERY.md](DATABASE_BACKUP_RECOVERY.md):
- **Online WAL Backup:** [`create_backup`](../backend/app/db/backup.py#L189) copies source WAL state via `sqlite3.Connection.backup`, converts archives to standalone rollback mode (`PRAGMA journal_mode = DELETE`), runs `PRAGMA integrity_check` and `PRAGMA foreign_key_check`, checks schema compatibility (`user_version <= LATEST_SCHEMA_VERSION`), and emits a non-sensitive JSON manifest (`backup_id`, `created_at`, `schema_version`, `database_size_bytes`, `sha256`, `integrity_check`, `foreign_key_check_passed`, `backup_filename`).
- **Verified Atomic Restore & Retention:** [`verify_backup`](../backend/app/db/backup.py#L137) validates checksums, integrity, FKs, and schema version; [`restore_backup`](../backend/app/db/backup.py#L325) stages a temp DB, re-verifies before `os.replace()`, refuses implicit overwrite without explicit `--dest` + `--overwrite`, and removes stale `-wal`/`-shm` sidecars. Retention ([`apply_retention_policy`](../backend/app/db/backup.py#L304)) is explicit opt-in (`--keep-last`), with no automatic deletion or scheduler.

---

## 7. SQLite vs. PostgreSQL Architecture Assessment

| Criterion | SQLite (WAL Mode) | PostgreSQL |
| :--- | :--- | :--- |
| **Local Dev & Single-Instance** | **Recommended today.** Zero external daemon, sub-millisecond reads, benchmark isolation (`:memory:`/`tmp_path`), atomic `SqliteRateLimitStore` under single-node concurrency once `BEGIN IMMEDIATE` is fixed. | Unnecessary operational overhead for single-user/dev or research evaluation runs. |
| **Multi-Worker / Multi-Container Prod** | Single-writer lock bottleneck under heavy concurrent `POST` mutations; local disk binding prevents horizontal multi-pod scaling across containers (`-wal`/`-shm` cannot span NFS safely). | **Required for multi-instance production.** Provides MVCC row-level locking (`SELECT ... FOR UPDATE`), connection pooling, concurrent writes without DB-wide lock contention, and native point-in-time recovery. |

**Practical Abstraction Recommendation:** Keep SQLite for local dev/single-instance Stage 10C while refactoring repository boundaries first: move raw `conn.execute(...)` out of `incident_service.py` / `whatif_engine.py` into repositories, introduce explicit transaction helpers (`read_transaction()` with `BEGIN DEFERRED` for multi-query GETs, `write_transaction()` with `BEGIN IMMEDIATE` for mutations), and define a minimal backend-agnostic repository/Unit-of-Work protocol (`dialect` / placeholder abstraction or SQLAlchemy Core) so PostgreSQL (`psycopg`) can be swapped cleanly in a dedicated later stage without rewriting intelligence engines or benchmarks.

---

## 8. Prioritized Stage 10C Implementation Roadmap

1. **Completed in Stage 10C.2 (`P0` High Races):** Added `immediate_transaction()` (`BEGIN IMMEDIATE` / `SAVEPOINT`) and resolved `HIGH-01` (last-admin TOCTOU) and `HIGH-02` (defense-layer `policy_note` lost update).
2. **Completed in Stage 10C.3 (`P0`/`P1` Transactional Consistency):** Added partial unique index `idx_whatif_one_active_per_workspace` + legacy cleanup (`MED-01`), preserved manual `MITIGATED` incident status (`MED-02`), made workspace upserts & duplicate user creation atomic/deterministic (`MED-03`), added `read_transaction()` WAL snapshot isolation for `GET /overview` (`MED-05`), and moved WhatIf incident cleanup into `IncidentRepository.delete_whatif_incidents()`.
3. **Completed in Stage 10C.4 (`P1` Schema Migrations — `MED-04`):** Implemented transactional `PRAGMA user_version` + `schema_migrations` migration runner (`LATEST_SCHEMA_VERSION = 3`) in [migrations.py](../backend/app/db/migrations.py) with legacy verification, future-version fail-closed guard, atomic rollback, and [DATABASE_MIGRATIONS.md](DATABASE_MIGRATIONS.md).
4. **Completed in Stage 10C.5 (`P1` WAL Backup & Recovery):** Implemented online backup, SHA-256 manifest verification, atomic destination restore, explicit `--keep-last` retention, and CLI operations in [backup.py](../backend/app/db/backup.py) + [DATABASE_BACKUP_RECOVERY.md](DATABASE_BACKUP_RECOVERY.md).
5. **Remaining Low-Severity & Future Ops Improvements (`LOW-01`..`LOW-04`):** Flip `evaluate_defense_layers` / `compute_resilience` defaults to `persist=False`, run `PRAGMA journal_mode = WAL` once on init, evaluate `PRAGMA synchronous = NORMAL` for WAL throughput, add retention pruning for expired `auth_sessions` / old snapshots, remove remaining direct SQL from services (`incident_service.py`), and prepare backend-agnostic repository interfaces for future PostgreSQL rollout.

---

## 9. Verification Results & Limitations (Post-Stage 10C.5)

- **Backend Test Suite (`backend/.venv/bin/pytest backend/tests -v`):** **`104 passed, 1 warning in 9.69s`** (`83` baseline + `9` isolated concurrency tests in [test_stage10c_database_concurrency_audit.py](../backend/tests/test_stage10c_database_concurrency_audit.py) + `7` isolated migration tests in [test_stage10c_migrations.py](../backend/tests/test_stage10c_migrations.py) + `5` isolated backup/restore tests in [test_stage10c_backup_restore.py](../backend/tests/test_stage10c_backup_restore.py); `0` failed, `0` skipped; single warning is third-party `StarletteDeprecationWarning` on `httpx`).
- **Frontend Checks (`cd frontend && npx tsc --noEmit && npm run lint && npm run build`):** Exited `0`.
- **Benchmark Integrity ([run_benchmarks.py](../benchmark/run_benchmarks.py)):** `E1==True`, `E2==True`, `E3==True`, `E4==True` parity verified against [results.json](../benchmark/results.json); SHA-256 preserved unchanged at `31e08953e68058504546c6b9ea62758666b36a396b73cf3bbf20988b23464bd0`.
- **Scope Limitations:** `LOW-01`..`LOW-04` optimizations remain deferred to optional low-severity cleanup or Stage 10D/PostgreSQL readiness; all Stage 10C tests operated exclusively on isolated temporary `tmp_path` SQLite databases, leaving `backend/data/nexus.db` untouched (`PRAGMA user_version == 0`).
