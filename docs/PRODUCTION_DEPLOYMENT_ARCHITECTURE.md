# NEXUS-AI Production Deployment Architecture (Stage 10D.1)

**Status:** Stage 10D.1 Architecture & Planning Specification (inspect-only; no runtime or source modifications).  
**Target:** Single-node hardened container stack and horizontal PostgreSQL + Redis production deployment for the existing React + FastAPI + NetworkX architecture.

---

## 1. Current-State Architecture Summary

| Layer | Verified Current Implementation | Key Production Observations |
| :--- | :--- | :--- |
| **Frontend** | React `19.3.1`, TypeScript `6.0.3`, Vite `8.4.0`, `BrowserRouter` (`react-router-dom 7.18.7`) in [App.tsx](../frontend/src/App.tsx) and [vite.config.ts](../frontend/vite.config.ts). | `VITE_API_BASE_URL` is resolved at **build time** in [nexusApi.ts](../frontend/src/services/nexusApi.ts#L35-L41); `BrowserRouter` requires SPA `index.html` fallback; access tokens use `window.sessionStorage`. |
| **Backend API** | Python `3.14.2`, FastAPI `0.165.2`, Uvicorn `[standard] 0.56.0`, NetworkX `3.7`, Pydantic `2.14.4`, `argon2-cffi 25.1.0`, `PyJWT 2.15.1`, `redis 7.4.1` ([requirements.txt](../backend/requirements.txt)). | `34` `/api/v1` operations (`31` authenticated; `GET /health`, `GET /health/ready`, `POST /auth/login` public); sync handlers run in AnyIO threadpool; [health.py](../backend/app/api/v1/health.py) exposes both static `/health` liveness and read-only DB/schema/Redis `/health/ready` probe. |
| **Persistence & Migrations** | SQLite `3.50.4` WAL via Python stdlib `sqlite3` in [database.py](../backend/app/db/database.py); versioned migrations (`LATEST_SCHEMA_VERSION = 3`) in [migrations.py](../backend/app/db/migrations.py); CLI backup/restore in [backup.py](../backend/app/db/backup.py). | `import sqlite3` appears in `23` backend files; SQLite single-writer lock & local `-wal`/`-shm` files prevent multi-container horizontal scaling. |
| **Rate Limiting & Config** | [rate_limit_service.py](../backend/app/services/rate_limit_service.py) supports `SqliteRateLimitStore`, `RedisRateLimitStore` (`redis==7.4.1` pinned; Lua script + `ping()`), and dev-only `InMemoryRateLimitStore`. | [config.py](../backend/app/core/config.py#L423-L560) enforces strict `NEXUS_ENV` (`development`/`staging`/`production`), `NEXUS_AUTH_SECRET` >= 32 chars, JWT `kid` + `NEXUS_AUTH_PREVIOUS_SECRETS` key rotation, explicit `NEXUS_CORS_ORIGINS`, fail-closed rate limit backend, `:memory:` DB prohibition, and Redis URL/package checks. |

---

## 2. Recommended Production Architecture

### 2.1 High-Level Deployment Topology

```mermaid
flowchart LR
    Client["Browser Client (SPA / REST)"] -->|HTTPS :443| Proxy["Reverse Proxy (Nginx TLS Termination & Security Headers)"]
    Proxy -->|"Static dist/ & SPA Fallback"| Static["Frontend Static Bundle (Nginx Root)"]
    Proxy -->|"/api/v1/* (X-Forwarded-For, X-Request-ID)"| API["FastAPI + Uvicorn Workers (1..N Instances)"]
    API -->|"Pooled SQL (psycopg_pool)"| PG[("PostgreSQL 16+ Primary Database")]
    API -->|"Atomic Lua Rate Limits"| Redis[("Redis 7+ Shared Store")]
    API -->|"JSON stdout logs"| Logs["Centralized Log Sink (Append-Only Audit Stream)"]
    Ops["Admin Operator / Cron Timer"] -->|"pg_dump / pg_basebackup (Encrypted Off-Host)"| PG
```

### 2.2 Component Responsibilities & Network Boundaries

1. **Public DMZ (`0.0.0.0:443` / `:80 -> 443` redirect) — Reverse Proxy (Nginx):**
   - Terminates TLS (TLS 1.2/1.3), enforces HSTS (`Strict-Transport-Security`), Content-Security-Policy (mitigating XSS around `sessionStorage` tokens), `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, and `Referrer-Policy`.
   - Serves pre-built Vite `dist/` assets with long-lived immutable cache headers on `/assets/*`, `Cache-Control: no-cache` on `/index.html`, and `try_files $uri $uri/ /index.html;` for client-side `BrowserRouter` paths (`/shadowleak`, `/whatif`, `/reports`).
   - Proxies `/api/v1/*` upstream to the private backend service, setting `X-Forwarded-For`, `X-Forwarded-Proto`, and `X-Request-ID` with reverse-proxy body limits (`client_max_body_size 2m;` matching `NEXUS_MAX_REQUEST_BODY_BYTES`).
   - Building frontend with `VITE_API_BASE_URL=/` routes browser API requests cleanly as same-origin (`/api/v1/...`), simplifying CSP `connect-src 'self'` and avoiding cross-origin preflight overhead.

2. **Private Application Tier (Unexposed externally) — FastAPI + Uvicorn:**
   - **Single-Host SQLite Mode (Transition / Small Team):** `uvicorn app.main:app --workers 1` backed by `NEXUS_DB_PATH` on local persistent volume + `NEXUS_RATE_LIMIT_BACKEND=sqlite` (validates Stage 10C WAL safety, avoids multi-worker SQLite lock contention).
   - **Scaled Multi-Worker / Multi-Instance Mode (Target Production):** `uvicorn app.main:app --workers N` (`2 * CPU + 1` bounded by NetworkX graph memory) backed by PostgreSQL (`psycopg_pool`) + Redis (`NEXUS_RATE_LIMIT_BACKEND=redis`), with `--timeout-graceful-shutdown 30` so active requests finish draining on deploy.
   - **Probes (Implemented in Stage 10D.2):** `/api/v1/health` provides fast static liveness (`200 OK`), and `/api/v1/health/ready` ([health.py](../backend/app/api/v1/health.py)) executes read-only SQLite URI verification (`SELECT 1`, `PRAGMA user_version == LATEST_SCHEMA_VERSION`, schema structure validation without creating or mutating DBs) plus `RedisRateLimitStore.ping()` when `NEXUS_RATE_LIMIT_BACKEND=redis` (returning sanitized `503` on failure).

3. **Private Data Tier (Isolated Docker internal network, no host port binding in prod):**
   - **PostgreSQL 16+:** Owns transactional durability, row-level concurrency (`SELECT ... FOR UPDATE`), `schema_migrations`, and ACID multi-instance reads/writes on encrypted persistent storage.
   - **Redis 7+:** Dedicated shared counter store for `RedisRateLimitStore` (`NEXUS_RATE_LIMIT_BACKEND=redis`), preventing rate-limit bucket contention on the primary relational DB.
   - **Note on SQLite WAL in Multi-Instance:** Even with WAL mode and `BEGIN IMMEDIATE`, SQLite relies on OS file locks and shared memory (`-wal`/`-shm`), which cannot span containers over network storage safely and serializes every write globally. SQLite remains recommended exclusively for local dev, research benchmarks, and single-container single-worker deployments.

---

## 3. Request & Data Flows

### 3.1 Authenticated Request Lifecycle

```mermaid
sequenceDiagram
    participant B as Browser SPA
    participant N as Nginx Reverse Proxy
    participant U as FastAPI Middleware
    participant R as Redis Rate Limiter
    participant P as PostgreSQL Pool

    B->>N: POST /api/v1/workspaces/{id}/quarantine (HTTPS + Bearer JWT)
    N->>U: Forward HTTP + X-Forwarded-For + X-Request-ID
    U->>U: RequestCorrelationMiddleware & BodySizeLimitMiddleware
    U->>P: Validate JWT session (jti), user.is_active & DB role/membership
    P-->>U: Fresh AuthenticatedUser
    U->>R: Lua fixed-window hit(user_id, mutation 30/60s)
    R-->>U: Allowed + X-RateLimit-* headers
    U->>P: Atomic write transaction (quarantine + incident sync + resilience)
    P-->>U: Commit
    U-->>N: 200 OK JSON + X-Request-ID + CORS/RateLimit headers
    N-->>B: TLS response + Security Headers
```

---

## 4. PostgreSQL Transition Assessment

### 4.1 Code Inspection Findings (SQLite Coupling Inventory)

Direct inspection of `backend/app/` shows **`23` files** importing `sqlite3`, with SQLite-specific behavior concentrated in identifiable idioms:

| Category | Observed SQLite Usage | PostgreSQL Transition Path |
| :--- | :--- | :--- |
| **Connection & Lifecycle** | `database.py` (`sqlite3.connect`, `sqlite3.Row`, `PRAGMA foreign_keys/WAL/busy_timeout`, `BEGIN IMMEDIATE`, `SAVEPOINT`, `conn.in_transaction`). | Introduce dialect-agnostic `DbSession`/`UnitOfWork` abstraction supporting SQLite (`sqlite3`) and PostgreSQL (`psycopg_pool` with `dict_row`). |
| **Placeholder & Dialect SQL** | `?` positional placeholders across `repositories.py`, `auth_repository.py`, `incident_service.py`; `INSERT ... ON CONFLICT(...) DO UPDATE`; `AUTOINCREMENT` (`telemetry_events`); `cursor.lastrowid`. | Standardize repository SQL parameters via adapter (`?` vs `%s`) and `INSERT ... RETURNING id` for `telemetry_events` (`BIGSERIAL`/`IDENTITY`); `ON CONFLICT (...) DO UPDATE SET ...` is already SQLite/PostgreSQL compatible! |
| **Service Layer Leaks** | Direct `conn.execute(...)` SQL in `incident_service.py` (updates) and `import sqlite3` type hints in routers/services; `except sqlite3.IntegrityError` in `auth_service.py` (`create_user_account`). | Move raw SQL in `incident_service.py` into `IncidentRepository`; map unique violations (`sqlite3.IntegrityError` / `psycopg.errors.UniqueViolation`) to a unified `DuplicateRecordError` at repository boundary. |
| **Migrations** | `migrations.py` uses `PRAGMA user_version` and `sqlite_master`/`PRAGMA table_info`. | Retain SQLite migration runner as-is; add parallel PostgreSQL DDL (`V1`–`V3`) tracked in `schema_migrations` using `pg_advisory_lock` + transactional DDL (`BEGIN; ... COMMIT;`). |
| **Rate Limiting & Backups** | `SqliteRateLimitStore` (`RETURNING` syntax) & `backup.py` (`Connection.backup`). | Multi-worker prod switches to existing `RedisRateLimitStore` (pin `redis>=5.0` in `requirements.txt`); Postgres backups replace `backup.py` with `pg_dump --format=custom` / `pg_basebackup`. |

### 4.2 Reuse vs. Adapter Boundary
- **100% Reusable Unchanged:** `models/*.py`, NetworkX graph/ShadowLeak/WhatIf/Risk/Resilience/Defense scoring logic, `argon2` & `PyJWT` auth logic, `RedisRateLimitStore`, `logging_utils.py`, `main.py` middleware, `tests` benchmark suite, and entire React frontend.
- **Targeted Adapter Layer Only (`backend/app/db/`):** Connection factory, transaction wrappers (`immediate_transaction` -> PostgreSQL `BEGIN` + advisory/row lock or `SELECT ... FOR UPDATE`), `schema_migrations`, and repository error normalization allow migrating to PostgreSQL without rewriting business or UI code.

---

## 5. Production Security Controls & Remaining Gaps

1. **Secrets & Key Rotation (Implemented in Stage 10D.2):** Never commit `.env` secrets; inject `NEXUS_AUTH_SECRET`, `NEXUS_AUTH_KEY_ID`, `NEXUS_AUTH_PREVIOUS_SECRETS`, DB credentials, and `NEXUS_REDIS_URL` via secrets manager / Docker secrets. [auth_service.py](../backend/app/services/auth_service.py) signs tokens exclusively with the active `NEXUS_AUTH_SECRET` + `kid` header (`auth_key_id`), verifies against matching `kid` in `get_auth_verification_keyring()` (rejecting unknown `kid`s immediately), and preserves backward compatibility for legacy `kid`-less tokens via `ordered_secrets`.
   - **Operator Key Rotation & Retirement Procedure:** (a) Generate new `>=32`-char `NEW_SECRET` and new `NEW_KID` (e.g., `key-2027-01`); (b) move previous `(OLD_KID, OLD_SECRET)` into `NEXUS_AUTH_PREVIOUS_SECRETS="<OLD_KID>:<OLD_SECRET>"` alongside `NEXUS_AUTH_SECRET=<NEW_SECRET>` and `NEXUS_AUTH_KEY_ID=<NEW_KID>`; (c) roll workers gracefully (existing sessions continue smoothly until natural expiry `NEXUS_ACCESS_TOKEN_TTL_MINUTES`); (d) once at least 1× token TTL has elapsed, remove `<OLD_KID>:<OLD_SECRET>` from `NEXUS_AUTH_PREVIOUS_SECRETS` and re-roll to retire the old key.
2. **CORS & Trusted Proxies:** Production already requires explicit `NEXUS_CORS_ORIGINS` (forbids `*`) and `NEXUS_TRUSTED_PROXIES` CIDR validation in `rate_limit_service.py`. Set `NEXUS_TRUSTED_PROXIES` strictly to the Nginx container/subnet CIDR so `X-Forwarded-For` cannot be spoofed directly.
3. **Database & Backup Security:** Bind PostgreSQL & Redis solely to an internal Compose network; run backend/Nginx as non-root container UIDs; enforce `0600` permissions + GPG/`age`/KMS encryption on persisted backup archives (`backup.py` & `pg_dump` artifacts).
4. **Admin & Session Lifecycle Hardening:** Close Stage 10B low findings cleanly before prod rollout: assert `existing.role == "ADMIN"` in `bootstrap_admin_from_env()`, add expired `auth_sessions` pruning, emit audit logs on rejected user-lifecycle transitions, and enforce `pip-audit` / `npm audit` CI checks.

---

## 6. Operational Workflows

### 6.1 Deployment, Backup & Migration Workflow

```mermaid
flowchart TD
    CI["CI Checks Pass (pytest + tsc + eslint + vite build + E1-E4 Parity)"] --> PreBak["Create Verified Pre-Upgrade Backup"]
    PreBak --> Pull["Build & Tag Immutable Container Images"]
    Pull --> Mig["Run Transactional Migrations Under Exclusive/Advisory Lock"]
    Mig -->|"Success"| Roll["Rolling Restart / Switch Workers with Graceful Drain"]
    Mig -->|"Failure (Rolled Back)"| Abort["Abort Deploy; Alert Operator; Old Version Remains Live"]
    Roll --> Ready{"Readiness Probe /api/v1/health/ready OK?"}
    Ready -->|"Yes"| Done["Verify Logs & Metrics; Complete"]
    Ready -->|"No"| Rollback["Rollback Container Tag & Restore Pre-Upgrade Snapshot if Schema Changed"]
```

### 6.2 Backup, Restore & Incident Runbook Summary
- **First Deployment:** Provision secrets & internal networks -> start DB/Redis -> run migrations + idempotent workspace seeding -> bootstrap initial `ADMIN` out-of-band (`python -m app.db.bootstrap`, unset bootstrap password afterwards) -> start API & Nginx -> verify TLS, CORS, `/api/v1/health/ready`, and auth login.
- **Backup & Restore:** Pre-upgrade verified dump (`python -m app.db.backup backup` for single-node SQLite; `pg_dump --format=custom` for PostgreSQL) copied off-host + encrypted; restore always targets an explicit stopped/maintenance instance followed by `integrity_check` and `/health/ready` smoke check.
- **Graceful Shutdown & Incident Response:** Configure `stop_grace_period: 35s` in Compose matching Uvicorn `--timeout-graceful-shutdown 30`; monitor `nexus.security.audit` for repeated `auth.login.failure`, `rate_limit.exceeded`, `403` bursts, and `503` store errors; preserve WAL/PostgreSQL logs and audit trails with `X-Request-ID` correlation during containment.

---

## 7. Trade-Offs & Limitations

- **Single-Host SQLite vs. PostgreSQL:** Keeping SQLite for single-node Stage 10D.2–10D.3 minimizes operational footprint, but strictly caps concurrency to `--workers 1`; horizontal scaling or `--workers > 1` mandates `10D.4` (PostgreSQL + Redis).
- **Bearer Tokens in `sessionStorage`:** Preserves clean multi-tab isolation and avoids CSRF complexity, at the cost of requiring strict CSP headers and zero XSS surface in Nginx + frontend bundles (short `NEXUS_ACCESS_TOKEN_TTL_MINUTES=30` + server-side `jti` revocation mitigate exposure).
- **In-Process NetworkX Graph Computation:** Large topologies compute in memory per worker; existing `10B.2A` bounds (`max_arch_nodes=128`, `graph_max_path_inspections=5000`, `1 MiB` payload limit) bound CPU and RSS per worker cleanly.

---

## 8. Monitoring, Alert Delivery & Centralized Logging (Updated Stage 10E.2)

- **Observability Stack ([docker-compose.monitoring.yml](../docker-compose.monitoring.yml)):** Prometheus (`prom/prometheus:v2.55.1`), Alertmanager (`prom/alertmanager:v0.35.1`), Grafana Loki (`grafana/loki:3.7.11`), Grafana Alloy (`grafana/alloy:v1.22.0`), `postgres-exporter`, `redis-exporter`, and loopback-bound Grafana (`grafana/grafana:11.3.0`) run on the isolated `nexus_internal` network.
- **Alert Routing & Secret Hygiene:** Prometheus evaluates the 11 alerting rules in [alerts.yml](../monitoring/prometheus/alerts.yml) and dispatches firing/resolved alerts to internal `alertmanager:9093`. Alertmanager separates `critical` and `warning` routes, groups multi-instance alerts, inhibits cascading alerts (`NexusBackendDown` and `NexusRedisDown`), persists silences on `nexus_alertmanager_data`, and injects external webhook/SMTP credentials strictly through mounted secret files (`url_file`, `credentials_file`, `smtp_auth_password_file`) while falling back safely to `nexus-local-dev` when unconfigured or invalid. See [EXTERNAL_ALERTING_SETUP.md](EXTERNAL_ALERTING_SETUP.md).
- **Centralized Logging & Trace Correlation:** Grafana Alloy tails container logs via read-only Docker socket discovery (`backend`, `frontend`, `postgres`, `redis`, `prometheus`, `alertmanager`, `grafana`, `backup`), applies defense-in-depth secret scrubbing, attaches bounded low-cardinality labels (`service`, `component`, `level`, `log_channel`), preserves `request_id` in Loki structured metadata/JSON without label cardinality explosion, and writes to internal Loki with 7-day configurable TSDB retention (`nexus_loki_data`) alongside Docker `json-file` log rotation (`10m` x `5`). See [CENTRALIZED_LOGGING_SETUP.md](CENTRALIZED_LOGGING_SETUP.md).
- **Encrypted Off-Site Backups & DR ([docker-compose.backup.yml](../docker-compose.backup.yml)):** A hardened UID-`10002` container (`postgres:16-alpine` + `age` + `rclone`) creates scheduled consistent `pg_dump --format=custom` snapshots via ephemeral `0600` `PGPASSFILE`s, encrypts archives using an `age` public key (`age1...`, keeping private keys strictly offline), verifies SHA-256 manifests, replicates atomically off-site via `rclone` with concurrency locking (`fcntl.flock`), exports Prometheus failure/freshness metrics (`:9105`), and logs structured JSON events to Loki. See [ENCRYPTED_BACKUP_SETUP.md](ENCRYPTED_BACKUP_SETUP.md) and [DISASTER_RECOVERY_RUNBOOK.md](DISASTER_RECOVERY_RUNBOOK.md).
