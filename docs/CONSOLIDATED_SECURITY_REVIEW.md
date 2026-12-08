# NEXUS-AI Stage 10B.2D — Consolidated Security Regression Review

**Review Scope:** Stages 10B.1 (Authentication & Workspace RBAC), 10B.1.1 (Auth Remediation), 10B.2A (Request Validation & Graph Limits), 10B.2B (Rate Limiting), and 10B.2C (Production Security Configuration, Error Handling, & Audit Logging).  
**Review Method:** Static inspection of route definitions, dependency chains, exception handlers, audit logging, and runtime config + automated execution of the full 83-test backend suite, frontend static analysis/production build, and deterministic E1–E4 benchmark parity verification.

---

## 1. Executive Verdict & Readiness Decision

**Status: READY FOR STAGE 10C (with documented operational preconditions and low-severity backlog items).**

- **Critical Findings:** `0`
- **High Findings:** `0`
- **Medium Findings:** `0`
- **Low Findings:** `4` (account lifecycle domain-error logging symmetry, ephemeral dev key across multi-worker dev setups & unpruned expired session rows, `bootstrap_admin_from_env` existing-user role precondition, Redis live-daemon integration untested locally)
- **Informational Notes:** `3` (inert `role` claim in JWT payload, `sessionStorage` bearer token storage in SPA, stdout JSON audit stream durability)

Across all **33** registered FastAPI operations under `/api/v1`, **31** enforce authenticated server-side session checks (`get_current_user`, `require_admin`, `require_workspace_read`, or `require_workspace_write`), while only **`GET /api/v1/health`** and **`POST /api/v1/auth/login`** remain intentionally unauthenticated (with `/auth/login` protected by per-IP rate limiting). All production fail-closed checks (`NEXUS_ENV=production` without `NEXUS_AUTH_SECRET`, explicit CORS origin checks without wildcard+credentials, disabled `/docs`/`/redoc`/`/openapi.json` by default, and fail-closed rate limiting) are verified by automated regression tests.

---

## 2. Complete API Route & Authorization Matrix (33 Operations)

Every route registered across `backend/app/api/v1/*.py` (excluding `HEAD` and `OPTIONS`) is accounted for below and verified by [`test_complete_api_route_inventory_has_only_intended_public_routes`](../backend/tests/test_stage10_consolidated_security.py).

### 2.1 Public Routes (2)

| Method & Path | Route File | Dependency Chain | Rate Limit |
| :--- | :--- | :--- | :--- |
| `GET /api/v1/health` | [health.py](../backend/app/api/v1/health.py) | `[]` (Public liveness probe) | None |
| `POST /api/v1/auth/login` | [auth.py](../backend/app/api/v1/auth.py#L54) | `enforce_login_rate_limit`, `get_db` | `login` (`10 / 60s` per IP) |

### 2.2 Authenticated User Routes (7)

| Method & Path | Route File | Auth / Access Control | Rate Limit |
| :--- | :--- | :--- | :--- |
| `POST /api/v1/auth/logout` | [auth.py](../backend/app/api/v1/auth.py#L85) | `get_current_user`, `get_db` | None |
| `GET /api/v1/auth/me` | [auth.py](../backend/app/api/v1/auth.py#L104) | `get_current_user` | None |
| `POST /api/v1/auth/change-password` | [auth.py](../backend/app/api/v1/auth.py#L213) | `get_current_user`, `get_db` | `auth_sensitive` (`15 / 60s` per user) |
| `GET /api/v1/architectures/sample` | [architectures.py](../backend/app/api/v1/architectures.py) | `get_current_user` | None |
| `POST /api/v1/architectures/validate` | [architectures.py](../backend/app/api/v1/architectures.py) | `get_current_user` | `analysis` (`15 / 60s` per user) |
| `POST /api/v1/architectures/analyze` | [architectures.py](../backend/app/api/v1/architectures.py) | `get_current_user` | `analysis` (`15 / 60s` per user) |
| `GET /api/v1/workspaces` | [workspaces.py](../backend/app/api/v1/workspaces.py) | `get_current_user` (filters non-`ADMIN` results by `workspace_roles`), `get_db` | None |

### 2.3 ADMIN-Only Routes (6)

All 6 endpoints enforce [`require_admin`](../backend/app/api/v1/deps.py#L74).

| Method & Path | Route File | Rate Limit |
| :--- | :--- | :--- |
| `GET /api/v1/auth/users` | [auth.py](../backend/app/api/v1/auth.py#L115) | None |
| `POST /api/v1/auth/users` | [auth.py](../backend/app/api/v1/auth.py#L128) | `auth_sensitive` (`15 / 60s` per user) |
| `PATCH /api/v1/auth/users/{user_id}` | [auth.py](../backend/app/api/v1/auth.py#L154) | `auth_sensitive` (`15 / 60s` per user) |
| `POST /api/v1/auth/users/{user_id}/reset-password` | [auth.py](../backend/app/api/v1/auth.py#L186) | `auth_sensitive` (`15 / 60s` per user) |
| `PUT /api/v1/auth/workspaces/{workspace_id}/members/{user_id}` | [auth.py](../backend/app/api/v1/auth.py#L252) | `auth_sensitive` (`15 / 60s` per user) |
| `DELETE /api/v1/auth/workspaces/{workspace_id}/members/{user_id}` | [auth.py](../backend/app/api/v1/auth.py#L287) | `auth_sensitive` (`15 / 60s` per user) |

### 2.4 Workspace-Scoped Read Routes (10)

All 10 endpoints enforce [`require_workspace_read`](../backend/app/api/v1/deps.py#L92) (`ADMIN`, workspace `OWNER`, or workspace `VIEWER`).

- `GET /api/v1/workspaces/{workspace_id}/architecture` ([workspaces.py](../backend/app/api/v1/workspaces.py))
- `GET /api/v1/workspaces/{workspace_id}/overview` ([workspaces.py](../backend/app/api/v1/workspaces.py))
- `GET /api/v1/workspaces/{workspace_id}/resilience` ([posture.py](../backend/app/api/v1/posture.py))
- `GET /api/v1/workspaces/{workspace_id}/defense-layers` ([posture.py](../backend/app/api/v1/posture.py))
- `GET /api/v1/workspaces/{workspace_id}/risk-matrix` ([posture.py](../backend/app/api/v1/posture.py))
- `GET /api/v1/workspaces/{workspace_id}/attack-pressure` ([telemetry.py](../backend/app/api/v1/telemetry.py))
- `GET /api/v1/workspaces/{workspace_id}/incidents` ([incidents.py](../backend/app/api/v1/incidents.py))
- `GET /api/v1/workspaces/{workspace_id}/shadowleak` ([shadowleak.py](../backend/app/api/v1/shadowleak.py))
- `GET /api/v1/workspaces/{workspace_id}/whatif/scenarios` ([whatif.py](../backend/app/api/v1/whatif.py))
- `GET /api/v1/workspaces/{workspace_id}/whatif/active` ([whatif.py](../backend/app/api/v1/whatif.py))

### 2.5 Workspace-Scoped Mutation Routes (8)

All 8 endpoints enforce [`require_workspace_write`](../backend/app/api/v1/deps.py#L114) (`ADMIN` or workspace `OWNER`; `VIEWER` receives `403`).

| Method & Path | Route File | Rate Limit Policy |
| :--- | :--- | :--- |
| `POST /api/v1/workspaces/{workspace_id}/analyze` | [workspaces.py](../backend/app/api/v1/workspaces.py) | `analysis` (`15 / 60s` per user) |
| `POST /api/v1/workspaces/{workspace_id}/nodes/{node_id}/quarantine` | [workspaces.py](../backend/app/api/v1/workspaces.py) | `mutation` (`30 / 60s` per user) |
| `PATCH /api/v1/workspaces/{workspace_id}/defense-layers/{layer_id}` | [posture.py](../backend/app/api/v1/posture.py) | `mutation` (`30 / 60s` per user) |
| `POST /api/v1/workspaces/{workspace_id}/telemetry/events` | [telemetry.py](../backend/app/api/v1/telemetry.py) | `mutation` (`30 / 60s` per user) |
| `PATCH /api/v1/workspaces/{workspace_id}/incidents/{incident_id}` | [incidents.py](../backend/app/api/v1/incidents.py) | `mutation` (`30 / 60s` per user) |
| `POST /api/v1/workspaces/{workspace_id}/shadowleak/scan` | [shadowleak.py](../backend/app/api/v1/shadowleak.py) | `analysis` (`15 / 60s` per user) |
| `POST /api/v1/workspaces/{workspace_id}/whatif/run` | [whatif.py](../backend/app/api/v1/whatif.py) | `analysis` (`15 / 60s` per user) |
| `DELETE /api/v1/workspaces/{workspace_id}/whatif/active` | [whatif.py](../backend/app/api/v1/whatif.py) | `mutation` (`30 / 60s` per user) |

---

## 3. Domain-by-Domain Verification Summary

### 3.1 Authentication, Session Revocation, & RBAC
- **Password & Token Security:** [`hash_password`](../backend/app/services/auth_service.py#L45) / [`verify_password`](../backend/app/services/auth_service.py#L52) and [`validate_access_token`](../backend/app/services/auth_service.py#L116) enforce JWT signature & expiry plus live DB verification of `auth_sessions` (`jti`, revocation, expiry) and `users` (`is_active`, current DB `role`, and `workspace_memberships`).
- **Fresh Role Enforcement:** Verified by `test_stale_jwt_role_claim_cannot_retain_downgraded_privileges` in [test_stage10_consolidated_security.py](../backend/tests/test_stage10_consolidated_security.py): a token minted with an `ADMIN` claim is immediately downgraded when the database row is updated to `VIEWER`, returning `403` on admin/write calls.
- **Session Revocation & Last-Admin Guard:** Logout ([`revoke_session`](../backend/app/services/auth_service.py#L146)), deactivation ([`update_user_lifecycle`](../backend/app/services/auth_service.py#L197)), self password change ([`change_own_password`](../backend/app/services/auth_service.py#L270)), and admin password reset ([`admin_reset_user_password`](../backend/app/services/auth_service.py#L250)) revoke affected sessions in the database; last-admin deactivation/demotion and self-deactivation are rejected.
- **Cross-Workspace Isolation:** Tested across all 18 workspace-scoped endpoints (`10` read + `8` write) against unauthenticated callers (`401`), non-member outsiders (`403`), `VIEWER` (`200` on read / `403` on write), cross-workspace `OWNER` (`403`), assigned `OWNER` (`200`), and `ADMIN` (`200`).
- **Frontend UI Defense-in-Depth:** Client read-only gating matches backend RBAC (`test_finding_l1_frontend_viewer_readonly_gating_wired_across_all_panels`), while backend dependencies remain authoritative on every route.

### 3.2 Input Validation, Payload Limits, & Graph Complexity Bounds
- **Body Size Middleware:** `RequestBodySizeLimitMiddleware` in [main.py](../backend/app/main.py) wraps the router inside `CORSMiddleware` and enforces request body byte limits before parsing (`HTTP 413` on oversized bodies, zero partial DB mutations verified in `test_oversized_and_malformed_requests_cause_zero_partial_db_mutations`).
- **Schema & Graph Complexity Bounds:** Verified in [test_stage10_limits.py](../backend/tests/test_stage10_limits.py): node/edge counts, ID/label lengths, metadata size/depth, permission counts/lengths, and structural graph traversal bounds are enforced while preserving all seeded workspaces and benchmark fixtures.

### 3.3 Rate Limiting & Abuse Protection
- **Shared Storage & Fail-Closed Production Behavior:** Implemented in [rate_limit_service.py](../backend/app/services/rate_limit_service.py) with `SqliteRateLimitStore` (atomic multi-instance SQLite store), `RedisRateLimitStore` (Lua sliding/fixed window script; tested with mocked `eval` client), and dev-only `InMemoryRateLimitStore`. Production mode (`NEXUS_ENV=production`) fails closed on startup if rate limiting is disabled or configured with non-shared memory storage, and returns `503` on storage backend failure.
- **Verified Production Defaults:** Verified under unmodified defaults in `test_default_production_rate_limit_thresholds_exact`:
  - `login`: `10` requests / `60s` per client IP (with trusted-proxy IP normalization in [`resolve_client_ip`](../backend/app/services/rate_limit_service.py#L295)).
  - `analysis`: `15` requests / `60s` per authenticated user.
  - `mutation`: `30` requests / `60s` per authenticated user.
  - `auth_sensitive`: `15` requests / `60s` per authenticated user.

### 3.4 CORS, OpenAPI Docs, Error Handling, & Security Audit Logging
- **CORS & Middleware Ordering:** Verified in [`create_app`](../backend/app/main.py#L316-L367): `RequestCorrelationMiddleware` wraps `CORSMiddleware`, which wraps `RequestBodySizeLimitMiddleware` and the FastAPI router, ensuring CORS headers and `X-Request-ID` are present even on `413` / `500` error responses. Production rejects missing/wildcard `NEXUS_CORS_ORIGINS`.
- **OpenAPI / Docs Exposure:** `/docs`, `/redoc`, and `/openapi.json` default to disabled in `production` (`test_openapi_docs_disabled_in_prod_by_default_and_overridable`) unless explicitly enabled.
- **Sanitized Error Responses:** Exception handlers in [main.py](../backend/app/main.py) scrub unhandled internal errors (`HTTP 500`) and correlate responses via validated `X-Request-ID` headers ([`sanitize_incoming_request_id`](../backend/app/core/logging_utils.py#L46)). Verified `ValueError` messages across the codebase do not expose SQL queries, credentials, tokens, or filesystem paths.
- **Security Audit Logging:** [`emit_security_audit_event`](../backend/app/core/logging_utils.py#L137) emits correlated JSON/text events via `_scrub_metadata` (redacting keys such as `password`, `token`, `secret`, `authorization`) across auth events (`auth.py`), access control & rate-limit decisions (`deps.py`), and workspace/posture mutations (`workspaces.py`, `posture.py`, `telemetry.py`, `incidents.py`, `shadowleak.py`, `whatif.py`).

---

## 4. Verification Results (Post-Final-Edit)

All automated checks were executed after the final edit to [`test_stage10_consolidated_security.py`](../backend/tests/test_stage10_consolidated_security.py):

1. **Backend Test Suite (`backend/.venv/bin/pytest backend/tests -v`):**
   - **Result:** **`83 passed, 1 warning in 8.56s`** (`0` failures, `0` skipped; single warning is third-party `StarletteDeprecationWarning` on `httpx` in `fastapi/testclient.py`).
   - Includes `test_stage10_auth_rbac.py` (`5`), `test_stage10_remediation.py` (`5`), `test_stage10_limits.py`, `test_stage10_rate_limits.py` (`6`), `test_stage10_prod_security.py` (`4`), `test_stage10_consolidated_security.py` (`5`), plus all Stage 1–9 intelligence, persistence, E2E, and benchmark tests.
2. **Frontend Static Analysis & Production Build (`cd frontend && npx tsc --noEmit && npm run lint && npm run build`):**
   - **Result:** Passed with exit code `0` (`tsc --noEmit`, `eslint .`, `tsc -b && vite build`).
3. **Research & Benchmark Integrity:**
   - Executed `run_e1_shadowleak_classification()`, `run_e2_metadata_sensitivity()`, `run_e3_whatif_simulation()`, and `run_e4_defense_and_mitigation()` from [run_benchmarks.py](../benchmark/run_benchmarks.py) in memory against [`results.json`](../benchmark/results.json): **`E1==True`, `E2==True`, `E3==True`, `E4==True`**.
   - SHA-256 checksum of [`results.json`](../benchmark/results.json) (preserved unchanged):  
     `31e08953e68058504546c6b9ea62758666b36a396b73cf3bbf20988b23464bd0`

---

## 5. Remaining Risks & Recommendations

### Critical / High / Medium
None identified in the reviewed codebase.

### Low
1. **Audit Symmetry on User-Lifecycle Validation Denials (`PATCH /api/v1/auth/users/{user_id}`):** Rejection of self-deactivation or last-admin demotion raises `ValueError` -> `HTTP 400` via [`map_domain_error`](../backend/app/api/v1/deps.py#L36) without a dedicated `emit_security_audit_event` entry in `auth.py`. *Recommendation:* emit an explicit `auth.user.lifecycle_denied` audit event in future audit-stream hardening.
2. **Expired `auth_sessions` Accumulation & Dev Multi-Worker Ephemeral Secret:** Revoked/expired rows in `auth_sessions` are rejected at validation time but not periodically pruned; additionally, when `NEXUS_AUTH_SECRET` is omitted in `development`, each worker process generates its own ephemeral secret. *Recommendation:* schedule periodic expired-session cleanup in Stage 10C ops maintenance and set `NEXUS_AUTH_SECRET` for multi-worker dev setups.
3. **Environment Bootstrap Admin Role Assumption ([`bootstrap_admin_from_env`](../backend/app/services/auth_service.py#L365)):** If `NEXUS_BOOTSTRAP_ADMIN_EMAIL` matches a pre-existing non-`ADMIN` row on startup, seeded workspace `OWNER` grants are applied without asserting `existing.role == "ADMIN"`. *Recommendation:* fail closed or skip membership grant unless `existing.role == "ADMIN"`.
4. **Redis Rate-Limit Backend Live Integration Untested Locally:** `RedisRateLimitStore` was verified with a mocked Lua `eval` client (`test_stage10_rate_limits.py`) because the optional `redis` Python package and a local Redis daemon are absent from `backend/.venv`. *Recommendation:* validate against a live Redis instance in Stage 10C container/staging checks before selecting `NEXUS_RATE_LIMIT_BACKEND=redis` in production.

### Informational
- **Inert `role` Claim in JWT Payload:** Access tokens still carry a `role` claim for diagnostic readability, while [`validate_access_token`](../backend/app/services/auth_service.py#L116) always replaces it with the live DB `role` (`test_stale_jwt_role_claim_cannot_retain_downgraded_privileges`).
- **SPA Bearer Token in `sessionStorage`:** [nexusApi.ts](../frontend/src/services/nexusApi.ts) stores the short-lived bearer token in `window.sessionStorage`; strict XSS hygiene / Content-Security-Policy headers in Stage 10C proxy configuration are recommended (or migration to `HttpOnly; Secure; SameSite` cookies if long-term browser hardening requires zero JS token readability).
- **Structured Audit Stream Persistence:** `emit_security_audit_event` writes structured records to the Python logger (`nexus.security.audit`); Stage 10C deployment should ship stdout logs to a centralized, append-only log sink.
