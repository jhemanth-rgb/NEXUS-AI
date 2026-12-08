# NEXUS-AI Production Readiness Audit (Stage 10A)

> **Audit Verdict: NOT READY FOR PUBLIC PRODUCTION DEPLOYMENT.**  
> While NEXUS-AI passes its Stage 1–9 functional, benchmark, and build checks (`50` Pytest tests, TypeScript check, Vite bundle), passing functional tests inside a single-user local sandbox does **not** establish production security, multi-user isolation, operational resilience, or deployment readiness. Every finding below is verified directly against the Stage 1–9 codebase; zero source code, tests, databases, or APIs were modified during this audit.

---

## 1. Executive Summary

NEXUS-AI is currently an effective **local single-node analytical prototype and research platform**. Across the codebase inspected in Stage 10A, the following strengths and gaps define its actual state:

- **Verified Strengths:**
  - Every inspected SQL statement across [`repositories.py`](../backend/app/db/repositories.py), [`incident_service.py`](../backend/app/services/incident_service.py), and [`whatif_engine.py`](../backend/app/services/whatif_engine.py) uses parameterized (`?`) queries rather than string concatenation.
  - Core POST/PATCH payloads use strict Pydantic v2 `Literal` enums, numeric bounds (`ge=0.0, le=300_000.0` on `containment_ms`), and graph ID integrity validation (`ArchitectureSchema.validate_graph_integrity`).
  - Frontend handles request timeouts (`10s` `AbortController`), stale cache clearing on network errors (`handleApiError`), provenance separation (`OBSERVED`, `COMPUTED`, `SIMULATED`, `NOT RUN`), lazy route/chunk splitting (`vite.config.ts`), and print-ready reporting (`/reports`).
- **Critical Production Gaps (P0 Blockers — `7` findings):**
  1. **Zero authentication, authorization, or tenant isolation** across all `22` API paths (`23` operations).
  2. **Unauthenticated destructive/state-mutating endpoints** (`quarantine`, `whatif/run`, `whatif/active` `DELETE`, `telemetry/events`, `PATCH incidents`, `PATCH defense-layers`).
  3. **No rate limiting, body-size limits, or graph-complexity limits** on CPU-intensive endpoints (`POST /api/v1/architectures/analyze`, `POST /workspaces/{id}/shadowleak/scan`, `POST /whatif/run`).
  4. **Localhost-only hardcoded CORS origins (`cors_origins`) with `allow_credentials=True`**, no environment-based configuration loader, and unconditional public exposure of `/docs`, `/redoc`, and `/openapi.json`.
  5. **Single-node SQLite (`WAL`) database locking & write-on-GET coupling**: `GET /workspaces/{id}/overview` executes synchronous writes inside an HTTP `GET`, while `get_connection()` opens unpooled per-request SQLite handles without migration versioning, automated backups, or multi-worker safety.
  6. **Empty `docker/` directory and absent production deployment architecture**: no `Dockerfile`, reverse-proxy/TLS config, production ASGI process manager (`gunicorn`/`uvicorn --workers`), or static frontend serving target.
  7. **No structured logging, audit trail, or dependency-aware readiness probe**: `GET /api/v1/health` does not verify SQLite connectivity or writeability, and zero structured request/security logs exist.

---

## 2. Current Architecture & Deployment State (Verified)

| Layer | Current Implemented State | Verified Evidence |
|---|---|---|
| **Backend Runtime** | FastAPI `0.2.0` (`uvicorn`) on Python `3.14.2`, mounted with `8` routers (`22` unique paths / `23` operations) under `/api/v1`. | [`backend/app/main.py`](../backend/app/main.py), [`backend/requirements.txt`](../backend/requirements.txt) |
| **Database** | Local single-file SQLite (`backend/data/nexus.db`, overridable via `NEXUS_DB_PATH`) with `WAL` mode, `PRAGMA foreign_keys = ON`, `8` tables created via `CREATE TABLE IF NOT EXISTS`. | [`backend/app/db/database.py`](../backend/app/db/database.py) |
| **Frontend Build** | React `19.3.1`, TypeScript `~6.0.3`, Vite `8.4.0` (`rolldown` manual chunk groups); `.env` points to `http://127.0.0.1:8000`; `5` live/functional views (`/`, `/shadowleak`, `/whatif`, `/reports`) + `5` placeholder routes. | [`frontend/package.json`](../frontend/package.json), [`frontend/.env`](../frontend/.env), [`frontend/src/App.tsx`](../frontend/src/App.tsx) |
| **Containerization / Ops** | `docker/` directory is completely empty (`0` files). No `Dockerfile`, Compose file, CI/CD config, Gunicorn config, Prometheus metrics, or backup scripts exist in the repository. | Workspace root inspection (`docker/` empty) |
| **Test Coverage** | `50` backend Pytest tests covering models, repositories, Stage 3–4 APIs, Stage 6 E2E, Stage 7 intelligence benchmarks, and Stage 9C harness (`test_stage9_benchmarks.py`). No automated frontend Vitest/Playwright test suite or load/concurrency test suite. | [`backend/tests/`](../backend/tests/) |

---

## 3. Master Finding Summary Matrix

| Priority | Count | Meaning | Finding IDs |
|---|---:|---|---|
| **P0** | **7** | **Must fix before public production deployment** | `AUD-SEC-01`, `AUD-SEC-02`, `AUD-SEC-03`, `AUD-SEC-04`, `AUD-DB-01`, `AUD-DEP-01`, `AUD-REL-01` |
| **P1** | **9** | **Important before wider release** | `AUD-SEC-05`, `AUD-SEC-06`, `AUD-FE-01`, `AUD-FE-02`, `AUD-BE-01`, `AUD-DB-02`, `AUD-DB-03`, `AUD-REL-02`, `AUD-UX-01` |
| **P2** | **7** | **Improvements that can follow release** | `AUD-FE-03`, `AUD-FE-04`, `AUD-REL-03`, `AUD-REL-04`, `AUD-UX-02`, `AUD-UX-03`, `AUD-UX-04` |

---

## 4. Security Audit

### `AUD-SEC-01` — Complete Absence of Authentication & Authorization (RBAC)
- **Area:** Backend Security | **Severity:** Critical | **Priority:** **P0** | **Blocks Public Production:** **Yes**
- **Actual Evidence:** None of the `8` routers in [`backend/app/api/v1/`](../backend/app/api/v1/) or [`backend/app/main.py`](../backend/app/main.py) declare any `Depends(...)` authentication dependency, OAuth2/JWT bearer validation, API key middleware, or workspace ownership checks. All `WORKSPACE_SEED_CATALOG` IDs (`ws-enterprise-mesh`, `ws-finops-swarm`, `ws-support-rag`) are publicly readable and mutable by any network caller.
- **Why It Matters:** Exposing the service beyond `127.0.0.1` allows anonymous callers to read any workspace topology/ShadowLeak report and mutate quarantines, defense policies, incidents, and telemetry across all tenants.
- **Recommended Correction:** Enforce authentication middleware / FastAPI dependency (e.g., OIDC/JWT bearer or signed API keys for machine clients) and bind workspace access checks (`workspace_id` authorization) before any router executes.

### `AUD-SEC-02` — Unbounded CPU & Memory DoS on Ad-Hoc Graph Analysis (`analyze`, `validate`) and Missing Rate Limiting
- **Area:** Backend Security | **Severity:** High | **Priority:** **P0** | **Blocks Public Production:** **Yes**
- **Actual Evidence:**
  - `POST /api/v1/architectures/analyze` and `POST /api/v1/architectures/validate` in [`architectures.py`](../backend/app/api/v1/architectures.py#L38-L79) accept arbitrary unauthenticated `ArchitectureSchema` JSON payloads.
  - In [`architecture.py`](../backend/app/models/architecture.py#L87-L95), `nodes` (`min_length=1`) and `edges` have **no `max_length` bounds**, nor are `permissions` or `metadata` bounded in size.
  - Zero rate-limiting middleware exists in [`main.py`](../backend/app/main.py) or `requirements.txt`.
- **Why It Matters:** A single unauthenticated client can post a multi-thousand-node dense cyclic graph causing `nx.all_simple_paths` (prior to finding `100` *sensitive* paths if edges are `internal`) and `nx.articulation_points` / cut-vertex O(V·(V+E)) loops in [`graph_engine.py`](../backend/app/services/graph_engine.py#L94-L123) to saturate worker CPU/memory, or flood `telemetry_events` / `shadowleak_scans` until disk fills.
- **Recommended Correction:** Add upper bounds on `ArchitectureSchema` (`nodes` max e.g. `500`, `edges` max e.g. `2500`, bounded metadata size), enforce request body size limits at the ASGI/reverse-proxy layer, and apply IP/user rate limiting.

### `AUD-SEC-03` — Unprotected State-Mutating Endpoints Without CSRF / Origin Enforcement or Audit Attribution
- **Area:** Backend Security | **Severity:** High | **Priority:** **P0** | **Blocks Public Production:** **Yes**
- **Actual Evidence:** Mutating endpoints (`POST /nodes/{id}/quarantine`, `PATCH /defense-layers/{id}`, `POST /telemetry/events`, `PATCH /incidents/{id}`, `POST /shadowleak/scan`, `POST /whatif/run`, `DELETE /whatif/active`) execute database writes without caller identity, role checks, or actor attribution columns in `SCHEMA_SQL` ([`database.py`](../backend/app/db/database.py#L12-L118)).
- **Why It Matters:** Any script or browser session on an allowed origin can quarantine critical topology nodes, reopen/mitigate incidents, or inject spoofed telemetry events without attribution.
- **Recommended Correction:** Gate mutating routes with authenticated roles (`operator`/`admin`), record `actor_id` in SQLite mutation/audit logs, and require explicit authorization headers (avoiding cookie-only auth without CSRF tokens).

### `AUD-SEC-04` — Hardcoded Localhost CORS Origins & Unconfigurable Security Headers / OpenAPI Exposure
- **Area:** Backend Security / Config | **Severity:** High | **Priority:** **P0** | **Blocks Public Production:** **Yes**
- **Actual Evidence:**
  - [`config.py`](../backend/app/core/config.py#L55-L60) hardcodes `cors_origins = ["http://localhost:5173", "http://127.0.0.1:5173", "http://localhost:4173", "http://127.0.0.1:4173"]` with **no** environment variable override, while [`main.py`](../backend/app/main.py#L43-L49) configures `CORSMiddleware(..., allow_credentials=True, allow_methods=["*"], allow_headers=["*"])`.
  - [`main.py`](../backend/app/main.py#L37-L39) exposes `/docs`, `/redoc`, and `/openapi.json` unconditionally with no production toggle.
- **Why It Matters:** Production browser deployments hosted on an actual HTTPS domain will be blocked by browser CORS unless `cors_origins` is externally configurable; conversely, `allow_credentials=True` with `allow_methods=["*"]` should be narrowed to explicit methods/headers and environment-injected origins, while Swagger/ReDoc should be toggleable off in production.
- **Recommended Correction:** Load `CORS_ORIGINS`, `ENVIRONMENT`, and `ENABLE_OPENAPI_DOCS` from environment settings; restrict `allow_methods`/`allow_headers` explicitly; disable `/docs`/`/redoc` when `ENVIRONMENT=production` (or protect behind auth).

### `AUD-SEC-05` — Unbounded String Fields & Unvalidated Metadata/Reason Payloads
- **Area:** Input Validation | **Severity:** Medium | **Priority:** **P1** | **Blocks Public Production:** No
- **Actual Evidence:**
  - `QuarantineRequest.reason` in [`command_center.py`](../backend/app/models/command_center.py#L341) is `reason: str = ""` with no `max_length`.
  - `ArchitectureNode.permissions` and `metadata: dict[str, Any]` ([`architecture.py`](../backend/app/models/architecture.py#L34-L41)) allow arbitrary depth/keys/string sizes.
  - `TelemetryEventRequest.timestamp` ([`command_center.py`](../backend/app/models/command_center.py#L382-L393)) accepts arbitrary past or future timestamps (e.g., year `9999`), whereas [`telemetry_service.py`](../backend/app/services/telemetry_service.py#L142-L145) silently skips out-of-window events without rejecting absurd timestamps.
- **Why It Matters:** Unbounded strings/JSON metadata bloat SQLite columns (`architecture_json`, `reason`) and UI DOM rendering; React escapes JSX text safely (no `dangerouslySetInnerHTML` was observed), but excessive payload sizes remain unguarded.
- **Recommended Correction:** Add `max_length` constraints (`reason` e.g. `500`, `id`/`name` e.g. `128`), metadata depth/key limits, and sane timestamp skew bounds.

### `AUD-SEC-06` — Secret/Configuration Discipline & Domain Error Detail Exposure
- **Area:** Error Handling & Config | **Severity:** Low | **Priority:** **P1** | **Blocks Public Production:** No
- **Actual Evidence:**
  - Positive finding: No secrets, API keys, or credentials exist in `.env`, `.env.example`, or Python/TypeScript source, and `.gitignore` properly ignores `.env`, `backend/data/`, and `*.db`.
  - However, [`deps.py`](../backend/app/api/v1/deps.py#L19-L25) forwards raw `str(exc)` from any `ValueError` in HTTP `400`/`404` `detail`, and unhandled non-`ValueError` exceptions inside routers (outside `architectures.py`) rely on FastAPI's default `500 Internal Server Error` without a global exception handler logging a correlation ID.
- **Why It Matters:** Future domain `ValueError` messages could leak internal file paths or state hints, and `500` errors currently lack correlation IDs for support triage.
- **Recommended Correction:** Add a structured global exception handler returning sanitized error codes + correlation IDs while logging stack traces server-side.

*(Positive SQL Injection Check: All inspected database queries in [`repositories.py`](../backend/app/db/repositories.py), [`incident_service.py`](../backend/app/services/incident_service.py#L132-L135), [`incident_service.py`](../backend/app/services/incident_service.py#L210-L213), and [`whatif_engine.py`](../backend/app/services/whatif_engine.py#L583-L586) use parameterized `?` bindings; `init_db` runs only static `SCHEMA_SQL` constants.)*

---

## 5. Frontend Audit

### `AUD-FE-01` — No React `ErrorBoundary` or Unmatched Catch-All (`*`) Route
- **Area:** Frontend Reliability | **Severity:** Medium | **Priority:** **P1** | **Blocks Public Production:** No
- **Actual Evidence:** [`App.tsx`](../frontend/src/App.tsx#L123-L227) wraps `<Routes>` in `<Suspense>` but defines no React `ErrorBoundary` and no `<Route path="*" ...>` catch-all fallback route.
- **Why It Matters:** Any runtime rendering exception (e.g., malformed API payload or React Flow layout crash) crashes the entire mounted React tree to a blank screen, and navigating to an unknown URL renders an empty content area under `<CommandShell>`.
- **Recommended Correction:** Wrap `<Routes>` in a styled `ErrorBoundary` with a recovery reload action and add a `<Route path="*" ...>` 404 fallback view.

### `AUD-FE-02` — API Base URL Requires Rebuild-Time Env & Single `localhost` Default; No Session/Token Support
- **Area:** Frontend Config & Auth | **Severity:** High | **Priority:** **P1** | **Blocks Public Production:** Yes *(once backend auth/multi-origin deploys are added)*
- **Actual Evidence:**
  - [`nexusApi.ts`](../frontend/src/services/nexusApi.ts#L32-L37) sets `DEFAULT_API_BASE_URL = 'http://127.0.0.1:8000'` and reads `import.meta.env.VITE_API_BASE_URL` at Vite build time (`frontend/.env` ships with `VITE_API_BASE_URL=http://127.0.0.1:8000`).
  - [`nexusApi.ts`](../frontend/src/services/nexusApi.ts#L93-L100) attaches only `'Content-Type': 'application/json'`—no `Authorization` header, token refresh flow, or `401`/`403` handler exists.
- **Why It Matters:** A single static bundle built with `127.0.0.1:8000` cannot be promoted across staging/production environments without rebuilding unless relative `/api/v1` reverse-proxy routing or runtime config injection is used, and frontend cannot authenticate once Stage 10B secures the API.
- **Recommended Correction:** Default production builds to relative same-origin paths (`''` or `/api`) behind the reverse proxy or runtime window config, and add auth token / `401` session-expired handling in `nexusApi.ts`.

### `AUD-FE-03` — External Google Fonts Runtime Dependency in `index.html`
- **Area:** Frontend Build / Air-Gapped Ops | **Severity:** Low | **Priority:** **P2** | **Blocks Public Production:** No
- **Actual Evidence:** [`frontend/index.html`](../frontend/index.html#L8-L13) loads stylesheets from `https://fonts.googleapis.com` and `https://fonts.gstatic.com`.
- **Why It Matters:** Strict enterprise Content Security Policies (CSP) or air-gapped deployments block external font requests, falling back silently or generating CSP violations.
- **Recommended Correction:** Self-host the font files (`@fontsource/*` or local `public/fonts/`) in production builds and define an explicit CSP header.

### `AUD-FE-04` — Client-Only Legacy `demoCommandCenterData` & Unused Template SVG Assets in Repository
- **Area:** Maintainability / Bundle Hygiene | **Severity:** Low | **Priority:** **P2** | **Blocks Public Production:** No
- **Actual Evidence:** [`frontend/src/data/demoCommandCenterData.ts`](../frontend/src/data/demoCommandCenterData.ts#L100-L589) retains `BASE_KPIS` and mock dashboard fallback tables (totaling `589` lines when only `NAV_ITEMS`, `WORKSPACES`, and `TIME_RANGES` are needed live), and [`frontend/src/assets/react.svg`](../frontend/src/assets/react.svg) / `vite.svg` remain in `src/assets/`. *(Note: Vite tree-shakes unimported exports during production build, so runtime bundle size is unaffected, though source maintenance carries dead mock definitions; `package.json` properly separates `dependencies` vs `devDependencies`.)*
- **Recommended Correction:** Split live navigation constants from legacy mock tables or delete dead mock datasets.

*(Positive Frontend Checks: `nexusApi.ts` enforces a `10000` ms `AbortController` timeout and clears stale workspace state on network disconnect in `useArchitectureIntelligence.ts:80-87`; Vite `rolldownOptions.output.codeSplitting` isolates `vendor-react`, `vendor-xyflow`, `vendor-recharts`, `vendor-motion`, `vendor-icons` cleanly with `lucide-react` tree-shaking.)*

---

## 6. Backend Audit

### `AUD-BE-01` — Synchronous Blocking Execution & Unbounded Telemetry Scan in Request Handlers
- **Area:** Backend Performance & Architecture | **Severity:** Medium | **Priority:** **P1** | **Blocks Public Production:** No
- **Actual Evidence:**
  - In [`workspaces.py`](../backend/app/api/v1/workspaces.py#L178-L216), `GET /workspaces/{workspace_id}/overview` synchronously calls `analyze_workspace_effective_topology`, `sync_structural_incidents`, `compute_resilience`, `evaluate_defense_layers`, `get_attack_pressure`, `compute_risk_matrix`, `get_shadowleak_status`, and `get_active_whatif_simulation`—running `analyze_architecture` multiple redundant times inside a single request (`compute_resilience`, `evaluate_defense_layers`, `compute_risk_matrix` each independently invoke `analyze_workspace_effective_topology`!).
  - In [`telemetry_service.py`](../backend/app/services/telemetry_service.py#L142-L145), `get_attack_pressure` calls `TelemetryRepository.list_events(conn, workspace_id)` with **no SQL `WHERE timestamp >= ?` filter and no row limit**, loading and Python-parsing every historical telemetry row on every `GET /overview`.
- **Why It Matters:** As `telemetry_events` grows over months of operation, `GET /overview` latency and memory will degrade linearly with all-time event history, and repeating NetworkX topology builds 4× per `overview` call wastes CPU.
- **Recommended Correction:** Filter telemetry rows in SQL by UTC ISO window (`WHERE workspace_id = ? AND timestamp >= ?`) + composite index, and share precomputed `effective_analysis` across downstream posture helpers per request.

---

## 7. Database & Persistence Audit

### `AUD-DB-01` — SQLite Concurrency Bottlenecks, Write-on-GET Side Effects & Absent Pool/Timeout Tuning
- **Area:** Database & Persistence | **Severity:** High | **Priority:** **P0** | **Blocks Public Production:** **Yes**
- **Actual Evidence:**
  - [`database.py`](../backend/app/db/database.py#L129-L151) opens a brand-new `sqlite3.connect(str(resolved), check_same_thread=False)` on **every HTTP request** (`get_db`) with default `5.0s` lock timeout (no explicit `PRAGMA busy_timeout` or `PRAGMA synchronous = NORMAL` tuning).
  - Read endpoints trigger database writes (`INSERT`/`UPDATE`/`DELETE`):
    - `GET /overview` calls `list_workspace_incidents(..., sync_first=True)` ([`workspaces.py#L192`](../backend/app/api/v1/workspaces.py#L192)) which `UPSERT`/`UPDATE`s `incidents`, `evaluate_defense_layers` which `UPSERT`s `defense_layers`, and `get_shadowleak_status` which `INSERT`s into `shadowleak_scans` on first access.
    - `GET /incidents`, `GET /defense-layers`, `GET /resilience`, and `GET /shadowleak` similarly execute writes on `GET`.
- **Why It Matters:** Under concurrent multi-user requests or multi-worker deployment (`uvicorn --workers > 1` or horizontally scaled containers), simultaneous `GET /overview` + `POST /quarantine` requests compete for SQLite's single writer lock, risking `sqlite3.OperationalError: database is locked` (`500`), and SQLite cannot share local file locks across separate container replicas.
- **Recommended Correction:** Separate pure read queries from background/mutation-triggered posture materialization, configure explicit `busy_timeout` for single-node SQLite, and plan PostgreSQL + SQLAlchemy/connection-pooling support for multi-worker/multi-instance deployments.

### `AUD-DB-02` — No Database Schema Migration Strategy
- **Area:** Database Maintainability | **Severity:** Medium | **Priority:** **P1** | **Blocks Public Production:** No
- **Actual Evidence:** [`database.py`](../backend/app/db/database.py#L12-L118) relies exclusively on `CREATE TABLE IF NOT EXISTS` in `SCHEMA_SQL`, with no schema version table or migration tool (e.g., Alembic).
- **Why It Matters:** Adding columns, constraints, or index updates to an already deployed database requires manual ad-hoc `ALTER TABLE` scripts or destructive recreation.
- **Recommended Correction:** Introduce versioned forward/rollback migrations (Alembic or explicit `schema_migrations` version table) before schema changes.

### `AUD-DB-03` — No Automated Backup, Retention, or Recovery Mechanism; Unbounded Append-Only Tables
- **Area:** Data Integrity & Ops | **Severity:** Medium | **Priority:** **P1** | **Blocks Public Production:** No
- **Actual Evidence:** `analysis_runs`, `telemetry_events`, `shadowleak_scans`, and `whatif_simulations` append rows indefinitely with no archival/retention policy (`repositories.py`), and no SQLite online backup (`sqlite3.Connection.backup` / WAL checkpoint) or restore script exists.
- **Why It Matters:** Unbounded append growth bloats `nexus.db` on disk over time, and local file corruption or host volume failure without tested backup/restore leads to permanent loss of workspace history.
- **Recommended Correction:** Implement scheduled WAL-safe backups (`sqlite3` backup API / PostgreSQL snapshots) and configurable retention pruning on historical scan/simulation snapshots.

---

## 8. Deployment Audit

### `AUD-DEP-01` — Empty `docker/` Directory & Complete Absence of Production Runtime Packaging
- **Area:** Deployment Readiness | **Severity:** Critical | **Priority:** **P0** | **Blocks Public Production:** **Yes**
- **Actual Evidence:**
  - `docker/` contains **0 files**.
  - No `Dockerfile` (backend or frontend), `docker-compose.yml`, `.dockerignore`, Nginx/Caddy static-asset & `/api` reverse-proxy configuration, systemd unit, or production WSGI/ASGI server (`gunicorn`) exists anywhere in the repo.
  - Setup in [`README.md`](../README.md#L73-L96) documents only `uvicorn app.main:app --host 127.0.0.1 --port 8000` and Vite `npm run dev`.
- **Why It Matters:** There is currently no reproducible container build, no static frontend hosting setup (Vite dev server must never run in production), and no TLS/reverse-proxy termination layer.
- **Recommended Correction:** Add multi-stage `Dockerfile`s (or combined static + FastAPI runtime container), production ASGI startup with bounded workers & proxy headers (`--proxy-headers`), Nginx/Caddy config serving `frontend/dist/` and proxying `/api/v1` with security headers (HSTS, CSP, `X-Frame-Options`).

---

## 9. Reliability, Observability & Performance Audit

### `AUD-REL-01` — Missing Structured Logging, Metrics, Request Tracing & Shallow Health Check
- **Area:** Monitoring & Reliability | **Severity:** High | **Priority:** **P0** | **Blocks Public Production:** **Yes**
- **Actual Evidence:**
  - `grep` across `backend/app/` shows **zero** imports or usages of `logging`, `structlog`, request-ID correlation middleware, or latency/error metrics.
  - `GET /api/v1/health` in [`health.py`](../backend/app/api/v1/health.py#L17-L24) returns static JSON `{"status": "ok", ...}` **without** checking SQLite connection health (`SELECT 1`), workspace table readiness, or disk availability.
- **Why It Matters:** Load balancers and orchestrators receive `"ok"` even if the SQLite database file is corrupted, locked, or unmounted, and operators have zero visibility into slow requests, `4xx`/`5xx` spikes, or failed mutations.
- **Recommended Correction:** Split liveness (`/health/live`) from DB-checked readiness (`/health/ready` executing `SELECT 1`), emit structured JSON logs with request IDs/timings, and expose basic HTTP/engine metrics.

### `AUD-REL-02` — Frontend E2E / Component Test Gap & Concurrency/Failure-Injection Gap
- **Area:** Reliability & Testing | **Severity:** Medium | **Priority:** **P1** | **Blocks Public Production:** No
- **Actual Evidence:** [`backend/tests/`](../backend/tests/) has `50` strong backend tests, while `frontend/package.json` defines `build` and `lint` scripts **with zero unit/component/E2E tests** (`vitest` / `@testing-library/react` / Playwright scripts are absent). Backend tests run via single-threaded `TestClient` with no concurrent write-load or DB lock tests.
- **Why It Matters:** UI regressions (broken workspace switches, print styles, offline banners) and SQLite concurrency errors are not caught automatically in CI.
- **Recommended Correction:** Add automated frontend smoke/component tests (Vitest + Testing Library or Playwright) and backend concurrent-request stress tests + CI workflow.

### `AUD-REL-03` — Dependency Currency & Pinned Version Audit Risk (`fastapi==0.165.2`, `react ^19.3.1`, `typescript ~6.0.3`, `vite ^8.4.0`)
- **Area:** Maintainability | **Severity:** Low | **Priority:** **P2** | **Blocks Public Production:** No
- **Actual Evidence:** [`backend/requirements.txt`](../backend/requirements.txt) pins `fastapi==0.165.2`, `uvicorn==0.56.0`, `pydantic==2.14.4`, `httpx==0.29.0` (which currently emits `StarletteDeprecationWarning` on every Pytest run inside `fastapi/testclient.py`), while [`frontend/package.json`](../frontend/package.json) uses caret `^` ranges (`^13.0.3`, `^15.0.1`, `^8.4.0`) plus `vite-plugin` build notice (`"use no memo"` directive warning in `react-compiler-runtime` chunk). No `pip-audit` / `npm audit` CI gate exists.
- **Why It Matters:** Unaudited transitive dependencies or unpinned ranges can drift across installs, and future dependency upgrades could break `TestClient` or Vite bundling.
- **Recommended Correction:** Add automated vulnerability scanning (`pip-audit`, `npm audit --omit=dev`) and lockfile integrity checks (`npm ci`, hash-pinned Python requirements) in CI.

### `AUD-REL-04` — Unimplemented Placeholder Routes Exposed Equally in Navigation
- **Area:** Maintainability / Product Scope | **Severity:** Low | **Priority:** **P2** | **Blocks Public Production:** No
- **Actual Evidence:** [`App.tsx`](../frontend/src/App.tsx#L169-L180) and [`demoCommandCenterData.ts`](../frontend/src/data/demoCommandCenterData.ts#L16-L75) expose `5` intentional placeholder routes (`/topology`, `/adversarial`, `/risk-intelligence`, `/research-lab`, `/settings`) via [`ModulePlaceholderPage.tsx`](../frontend/src/pages/ModulePlaceholderPage.tsx), whose copy still reads `"Only the Overview Command Center is implemented in Phase 1."` (stale phrasing even though `/shadowleak`, `/whatif`, and `/reports` are live).
- **Why It Matters:** Public production users clicking top-level sidebar items encounter dead-end "Pending Implementation" screens with outdated Phase 1 wording.
- **Recommended Correction:** Either implement or hide/feature-flag unfinished routes behind a `"Roadmap / Coming Soon"` toggle before public launch, and update stale Phase 1 copy.

---

## 10. Product UX & Accessibility Audit

### `AUD-UX-01` — No Custom Workspace / Architecture Upload Flow in UI (Seeded Demo Catalog Only)
- **Area:** Product UX & Onboarding | **Severity:** Medium | **Priority:** **P1** | **Blocks Public Production:** No *(for demo/pilot)* / **Yes** *(for self-serve SaaS onboarding)*
- **Actual Evidence:** [`workspaces.py`](../backend/app/api/v1/workspaces.py) offers `GET /workspaces` and analysis/mutation endpoints on existing workspaces, but **zero API endpoint or UI modal** exists to create a new persisted workspace or upload an `ArchitectureSchema` JSON file from the browser (`POST /api/v1/architectures/analyze` is stateless API-only). First-time load defaults directly to `'ws-enterprise-mesh'` (`useArchitectureIntelligence.ts:41`).
- **Why It Matters:** New production customers cannot onboard their own multi-agent architecture through the UI without editing backend `sample_systems/` seed files or writing to SQLite directly.
- **Recommended Correction:** Add workspace creation/JSON import endpoints (`POST /api/v1/workspaces`) with quota limits and a guided Architecture Upload / Onboarding modal in the UI.

### `AUD-UX-02` — Mobile / Narrow-Viewport Sidebar Layout Constraints
- **Area:** Responsive Behavior | **Severity:** Low | **Priority:** **P2** | **Blocks Public Production:** No
- **Actual Evidence:** [`Sidebar.tsx`](../frontend/src/components/layout/Sidebar.tsx#L45-L49) renders a fixed-flow sticky `<motion.aside>` (`76px` collapsed / `248px` expanded) inside [`CommandShell.tsx`](../frontend/src/components/layout/CommandShell.tsx#L74), with no responsive mobile drawer (`md:hidden` hamburger overlay). On `375px` mobile screens, a `248px` expanded sidebar leaves only ~`127px` for main content.
- **Why It Matters:** Usable at desktop (`1280×800`, `1440×900`) and tablet widths when collapsed, but cramped on mobile viewports if sidebar defaults to `expanded = true`.
- **Recommended Correction:** Default sidebar collapsed below `lg` or use a slide-over mobile drawer below `md` (`768px`).

### `AUD-UX-03` — Accessibility & Semantic Form/Contrast Polishing Gaps
- **Area:** Accessibility | **Severity:** Low | **Priority:** **P2** | **Blocks Public Production:** No
- **Actual Evidence:** While key interactive controls use `aria-label` (`TopNav`, `Sidebar`, `TopologyInspector`, `RiskMatrixPanel`) and `aria-pressed` (`ShadowLeakPanel`), some controls lack programmatic labels/focus indicators or clear keyboard guidance: `TopNav` native `<select>` relies on OS dropdown rendering; `AttackPressureChart` series toggles (`AttackPressureChart.tsx:109`) omit `aria-pressed`; custom `div`/canvas topology interactions rely primarily on pointer click rather than full keyboard node traversal.
- **Why It Matters:** Keyboard-only and screen-reader users experience reduced discoverability in charts and graph topology panels.
- **Recommended Correction:** Add `aria-pressed` to chart filter toggles, visible focus rings (`focus-visible:ring-2`), and accessible keyboard node list fallback in Topology Inspector.

### `AUD-UX-04` — Non-Actionable Secondary Routes & Persistent Error-Recovery Polish
- **Area:** Navigation & UX | **Severity:** Low | **Priority:** **P2** | **Blocks Public Production:** No
- **Actual Evidence:** Verified positive behavior on [`AttackPressureChart.tsx`](../frontend/src/components/overview/AttackPressureChart.tsx) (explicit empty state when `total_events === 0`), [`ReportsPage.tsx`](../frontend/src/pages/ReportsPage.tsx) (6-section dossier + JSON download + `@media print` PDF + stale-timestamp refresh), and [`CommandShell.tsx`](../frontend/src/components/layout/CommandShell.tsx#L176-L185) (Retry button on backend disconnect). Minor UX polish remains on unimplemented placeholder routes (see `AUD-REL-04`) and telemetry ingest validation (client form lacks inline range validation before submitting `containment_ms`).
- **Why It Matters:** Improves polish and prevents unnecessary round-trip validation `422` errors.
- **Recommended Correction:** Add inline form validation on telemetry ingestion and align placeholder route visibility with production scope.

---

## 11. Critical Blockers Summary (Must Resolve Before Public Deployment)

1. **`AUD-SEC-01` & `AUD-SEC-03`:** No authentication, authorization, or audit attribution on any API route.
2. **`AUD-SEC-02`:** No rate limiting, payload size caps, or graph node/edge bounds against NetworkX simple-path CPU DoS.
3. **`AUD-SEC-04`:** Hardcoded `localhost` CORS origins and unconfigurable Swagger/OpenAPI exposure.
4. **`AUD-DB-01`:** Single-file SQLite concurrency limits compounded by write side-effects on `GET` endpoints and unpooled per-request connections.
5. **`AUD-DEP-01`:** Empty `docker/` folder and zero production container, reverse-proxy, TLS, or static asset serving configs.
6. **`AUD-REL-01`:** No structured request/security logging and a static `/health` endpoint that never checks database health.

---

## 12. Prioritized Roadmap & Implementation Sequence (Stage 10B–10E)

| Stage | Target Scope | Addressed Findings | Exit Gate |
|---|---|---|---|
| **Stage 10B — Security & API Hardening** | Add configurable JWT/API-key auth + workspace authorization, request/graph complexity caps (`ArchitectureSchema` node/edge limits), rate limiting, environment-driven CORS/OpenAPI settings, and structured global exception handling + security logs. | `AUD-SEC-01`, `AUD-SEC-02`, `AUD-SEC-03`, `AUD-SEC-04`, `AUD-SEC-05`, `AUD-SEC-06` | All mutating/read endpoints require valid credentials (configurable for local dev), reject oversized graphs/unauthenticated requests with `401`/`403`/`413`/`422`/`429`. |
| **Stage 10C — Database & Concurrency Readiness** | Eliminate hidden DB writes inside HTTP `GET` handlers, tune SQLite WAL + `busy_timeout` + pooling (and introduce optional PostgreSQL adapter + Alembic migrations), implement backup/retention scripts, and optimize SQL-side telemetry time filtering. | `AUD-DB-01`, `AUD-DB-02`, `AUD-DB-03`, `AUD-BE-01` | Concurrent read/write load tests pass with zero `database is locked` errors; reversible DB migrations and backup/restore verified. |
| **Stage 10D — Deployment, Observability & Frontend Production Polish** | Populate `docker/` with multi-stage backend/frontend `Dockerfile`s, Nginx/Caddy TLS reverse proxy serving `frontend/dist/` + `/api/v1`, DB-verified `/health/ready` probe, structured JSON request logging, React `ErrorBoundary` + `*` route + runtime/same-origin API config + self-hosted fonts + updated placeholder copy. | `AUD-DEP-01`, `AUD-REL-01`, `AUD-FE-01`, `AUD-FE-02`, `AUD-FE-03`, `AUD-REL-04` | Clean containerized `docker compose up` serving HTTPS-ready SPA + FastAPI health-checked stack cleanly across env targets. |
| **Stage 10E — Onboarding, UX Polish, CI Tests & Security Verification** | Add custom workspace JSON import UI/API (`POST /workspaces`) if self-serve enabled, automated frontend tests + concurrent backend stress suite + `pip-audit`/`npm audit` CI checks, mobile drawer & accessibility fixes (`aria-pressed`, keyboard navigation). | `AUD-UX-01`, `AUD-UX-02`, `AUD-UX-03`, `AUD-UX-04`, `AUD-REL-02`, `AUD-REL-03`, `AUD-FE-04` | Full CI gate (Pytest concurrency, Vitest/Playwright, dependency audit, containerized smoke verification) passes with updated deployment & ops runbook. |
