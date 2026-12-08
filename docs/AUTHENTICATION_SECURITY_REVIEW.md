# NEXUS-AI Stage 10B.1 Authentication & RBAC Security Review

**Review Type:** Focused Read-Only Source Code Security Review  
**Scope:** Stage 10B.1 Authentication, Session Lifecycle, Workspace RBAC, Frontend Token Handling, and Complete API Route Coverage  
**Review Verdict:** **PASS WITH HARDENING RECOMMENDATIONS (0 Critical, 0 High, 2 Medium, 4 Low, 2 Informational)**  
**Baseline Integrity:** No authentication logic, backend/frontend source code, SQLite database (`backend/data/nexus.db`), or benchmark outputs (`benchmark/results.json`) were modified during this review.

---

## Executive Summary

Stage 10B.1 eliminates the primary Stage 10A release blocker by enforcing fail-closed Bearer JWT authentication, server-side SQLite session revocation, Argon2id credential verification, and workspace-scoped RBAC (`ADMIN`, `OWNER`, `VIEWER`) across all protected endpoints and the React UI shell.

Code inspection confirms that **core access-control boundaries hold**:
- Every authenticated request re-loads `users.role`, `users.is_active`, and `workspace_memberships` directly from SQLite (`_to_authenticated_user`), preventing stale privilege retention inside JWTs.
- Logout immediately marks the session row revoked (`revoked_at`) in `auth_sessions`, invalidating further token reuse on the same session ID (`jti`).
- Self-registration, self-assignment of workspace memberships, cross-workspace `OWNER` privilege escalation, and `ADMIN` assignment inside workspace memberships are blocked at the route, service, Pydantic schema, and SQLite `CHECK`-constraint layers.
- Frontend workspace data is never fetched or rendered prior to verified authentication, and DOM scanning confirms zero `dangerouslySetInnerHTML`, `innerHTML`, `eval`, or `localStorage` sinks in `frontend/src/`.

However, inspection identified **two Medium-severity lifecycle/RBAC hygiene gaps** and **four Low-severity hardening items** that should be addressed alongside Stage 10B.2 / Stage 10C hardening before multi-tenant internet-facing deployment.

---

## 1. Area-by-Area Verification Results

### 1.1 JWT Role Freshness & Active-User Enforcement
- **Result:** **PASS** (1 Informational hygiene note: `INFO-01`)
- **Database lookup per request:** Yes. Every protected endpoint depends on [`get_current_user`](../backend/app/api/v1/deps.py#L38-L56), which delegates to [`validate_access_token`](../backend/app/services/auth_service.py#L112-L139). After verifying the HS256 JWT signature and required claims (`sub`, `jti`, `exp`), `validate_access_token` checks [`SessionRepository.is_session_active`](../backend/app/db/auth_repository.py#L210-L229), queries [`UserRepository.get_by_id`](../backend/app/db/auth_repository.py#L86-L97), and constructs `AuthenticatedUser` via [`_to_authenticated_user`](../backend/app/services/auth_service.py#L56-L70), which queries [`WorkspaceMembershipRepository.get_user_workspace_roles`](../backend/app/db/auth_repository.py#L168-L180).
- **Stale `ADMIN` / `OWNER` privilege retention:** **Prevented.** Although [`authenticate_user`](../backend/app/services/auth_service.py#L97-L103) embeds `"role": user.role` in the signed JWT payload, `validate_access_token` ignores that claim completely. Any database change to `users.role` or `workspace_memberships` takes effect on the very next HTTP request using an existing token.
- **Inactive user rejection:** **Immediate.** [`validate_access_token`](../backend/app/services/auth_service.py#L136-L137) rejects `user is None or not user.is_active` with `AuthenticationError` (`HTTP 401`). [`authenticate_user`](../backend/app/services/auth_service.py#L80-L81) also rejects inactive users at login.

### 1.2 Session Invalidation
- **Result:** **PARTIAL / LIFECYCLE GAPS** (`FINDING-M2`, `FINDING-L2`, `FINDING-L3`)
- **Logout revocation:** **Verified immediate.** [`logout`](../backend/app/api/v1/auth.py#L53-L63) calls [`revoke_session`](../backend/app/services/auth_service.py#L142-L145) -> [`SessionRepository.revoke_session`](../backend/app/db/auth_repository.py#L231-L237), populating `revoked_at` in `auth_sessions` for that `jti`. Subsequent requests with that token fail [`SessionRepository.is_session_active`](../backend/app/db/auth_repository.py#L226-L227) with `HTTP 401`.
- **Account deactivation:** **Enforced at request validation via `is_active`, but API lifecycle & bulk session revocation are missing (`FINDING-M2`).** [`SessionRepository.revoke_all_user_sessions`](../backend/app/db/auth_repository.py#L239-L242) exists in the repository layer, yet grep confirms it is **not called anywhere** in `backend/app/`, and there is no `PATCH /api/v1/auth/users/{user_id}` endpoint to deactivate or reactivate accounts via the API.
- **Password change / reset:** **Not yet implemented (`FINDING-M2`).** There is no self-service password-change endpoint (`/auth/password`) or admin password-reset endpoint in [`auth.py`](../backend/app/api/v1/auth.py) or [`auth_service.py`](../backend/app/services/auth_service.py). Rotating a compromised password and revoking all outstanding user sessions cannot currently be performed through the API.

### 1.3 Privilege Escalation
- **Result:** **CORE RBAC SOUND; SIDE-EFFECT WRITE GAP ON `GET` ROUTES** (`FINDING-M1`, `FINDING-L4`)
- **Can an `ADMIN` create another `ADMIN`?** **Yes (by design).** [`CreateUserRequest`](../backend/app/models/auth.py#L56-L63) allows `role: UserRole` (`"ADMIN" | "OWNER" | "VIEWER"`), and [`POST /api/v1/auth/users`](../backend/app/api/v1/auth.py#L89-L103) is restricted exclusively to `require_admin` (`current_user.role == "ADMIN"`). Public registration is disabled.
- **Explicit role validation:** **Verified across three layers.** Pydantic restricts global roles to `UserRole` (`"ADMIN" | "OWNER" | "VIEWER"`) and workspace memberships to `WorkspaceMembershipRole` (`"OWNER" | "VIEWER"`) in [`models/auth.py`](../backend/app/models/auth.py#L10-L11); SQLite enforces matching `CHECK` constraints in [`database.py`](../backend/app/db/database.py#L122-L135); [`assign_workspace_member`](../backend/app/services/auth_service.py#L193-L205) verifies both user and workspace existence before upserting memberships.
- **Can users assign themselves workspace memberships?** **No.** Membership assignment (`PUT`) and revocation (`DELETE`) routes in [`auth.py`](../backend/app/api/v1/auth.py#L106-L146) enforce `Depends(require_admin)`. `OWNER` and `VIEWER` accounts receive `HTTP 403`.
- **Can an `OWNER` grant access to a workspace they do not own?** **No.** Only `ADMIN` can invoke membership management routes, and all workspace data routes resolve access against `user.workspace_roles.get(workspace_id)` in [`authorize_workspace_access`](../backend/app/services/auth_service.py#L223-L242). Workspace enumeration in [`GET /api/v1/workspaces`](../backend/app/api/v1/workspaces.py#L64-L66) filters non-ADMIN users strictly to `ws.id in current_user.workspace_roles`.
- **Can a `VIEWER` perform any write operation through an overlooked endpoint?**
  - **Direct `POST`/`PATCH`/`DELETE`/`PUT` workspace endpoints:** **Blocked (`HTTP 403`).** Every explicit mutation route uses `require_workspace_write`.
  - **Overlooked write side effects in `GET` routes (`FINDING-M1`):** `VIEWER`-accessible `GET` endpoints protected by `require_workspace_read` (`GET /overview`, `GET /incidents`, `GET /defense-layers`, `GET /shadowleak`) invoke service routines that perform SQLite writes (`incidents` upserts/status sync, `defense_layers` upserts, and initial `shadowleak_scans` persistence), committed automatically by [`get_db`](../backend/app/api/v1/deps.py#L23-L26).
  - **Stateless `/api/v1/architectures/*` routes:** `GET /sample`, `POST /validate`, and `POST /analyze` in [`architectures.py`](../backend/app/api/v1/architectures.py#L18-L87) require `get_current_user` (permitting `VIEWER`). They perform no SQLite reads or writes and evaluate only caller-supplied or sample JSON in memory.

### 1.4 Frontend Session Security
- **Result:** **GOOD CLIENT HYGIENE WITH STANDARD SPA STORAGE TRADE-OFFS** (`FINDING-L1`, `INFO-02`)
- **`sessionStorage` usage:** [`nexusApi.ts`](../frontend/src/services/nexusApi.ts#L37-L67) stores the raw Bearer token under key `'nexus_ai_access_token'` in `window.sessionStorage` (tab-scoped; cleared automatically when the browser tab/window closes) and injects `Authorization: Bearer <token>` in [`requestJson`](../frontend/src/services/nexusApi.ts#L137-L148).
- **XSS / DOM & Logging Scan:** Grep across `frontend/src/` confirmed **zero** occurrences of `dangerouslySetInnerHTML`, `innerHTML`, `outerHTML`, `eval(`, `new Function`, `localStorage`, `window.location`, or `document.cookie`. Grep across `backend/app/` confirmed zero logging/printing of passwords or JWT strings (`bootstrap.py` logs only email/ID/workspace counts). Still, storing a Bearer JWT in JS-readable `sessionStorage` carries standard SPA XSS token-exfiltration exposure if an XSS vector were ever introduced (`INFO-02`).
- **Session lifecycle behaviors:**
  - **Failed login:** [`signIn`](../frontend/src/hooks/useArchitectureIntelligence.ts#L439-L463) calls `clearStoredAccessToken()`, resets `currentUser` to `null`, sets `authStatus` to `'unauthenticated'`, displays the sanitized error message on [`LoginScreen`](../frontend/src/components/auth/LoginScreen.tsx#L49-L57), and never calls `loadWorkspaceBundle`.
  - **Expired / `401` session:** [`requestJson`](../frontend/src/services/nexusApi.ts#L164-L166) intercepts any non-login `401` response and calls `notifyAuthExpired(message)`, which removes the token from `sessionStorage` and triggers the listener in [`useArchitectureIntelligence.ts`](../frontend/src/hooks/useArchitectureIntelligence.ts#L480-L489) to abort in-flight fetches, call [`clearCachedWorkspaceState()`](../frontend/src/hooks/useArchitectureIntelligence.ts#L87-L96), reset `currentUser` to `null`, and switch immediately back to `LoginScreen`.
  - **Explicit logout:** [`signOut`](../frontend/src/hooks/useArchitectureIntelligence.ts#L465-L478) aborts in-flight loads, calls `POST /api/v1/auth/logout`, clears `sessionStorage` in a `finally` block (even if offline/expired), wipes cached workspace React state, and transitions to `LoginScreen`.
  - **Page refresh:** [`bootstrapAuth`](../frontend/src/hooks/useArchitectureIntelligence.ts#L491-L523) starts with `authStatus = 'checking'` ([`App.tsx`](../frontend/src/App.tsx#L93-L99)), validates any existing `sessionStorage` token via `GET /api/v1/auth/me`, and only loads workspaces after `/me` succeeds (`401` clears the stale token and shows `LoginScreen`).
  - **Zero pre-auth workspace exposure:** [`App.tsx`](../frontend/src/App.tsx#L93-L110) renders only the verification splash (`checking`) or `LoginScreen` (`unauthenticated`), and `loadWorkspaceBundle` returns immediately if `getStoredAccessToken()` is falsy ([`useArchitectureIntelligence.ts`](../frontend/src/hooks/useArchitectureIntelligence.ts#L132-L134)).

---

## 2. Detailed Security Findings

### [FINDING-M1] `GET` Endpoints Accessible to `VIEWER` Trigger SQLite Write Side Effects
- **Severity:** **Medium**
- **Affected Files & Lines:**
  - [`backend/app/api/v1/workspaces.py`](../backend/app/api/v1/workspaces.py#L192-L214) (`GET /api/v1/workspaces/{workspace_id}/overview`, dependency `require_workspace_read`)
  - [`backend/app/api/v1/incidents.py`](../backend/app/api/v1/incidents.py#L30-L51) (`GET /api/v1/workspaces/{workspace_id}/incidents`, dependency `require_workspace_read`)
  - [`backend/app/api/v1/posture.py`](../backend/app/api/v1/posture.py#L51-L64) (`GET /api/v1/workspaces/{workspace_id}/defense-layers`, dependency `require_workspace_read`)
  - [`backend/app/api/v1/shadowleak.py`](../backend/app/api/v1/shadowleak.py#L22-L35) (`GET /api/v1/workspaces/{workspace_id}/shadowleak`, dependency `require_workspace_read`)
  - Services: [`incident_service.py`](../backend/app/services/incident_service.py#L109-L171), [`defense_service.py`](../backend/app/services/defense_service.py#L204-L215), [`shadowleak_engine.py`](../backend/app/services/shadowleak_engine.py#L527-L535)
- **Root Cause & Evidence:**  
  `get_db()` wraps every request in `connection_scope()`, which commits automatically on return ([`database.py`](../backend/app/db/database.py#L175-L180)). Meanwhile, the read-gated endpoints above invoke write-performing sync/upsert calls:
  - `list_workspace_incidents(..., sync_first=True)` runs `sync_structural_incidents`, executing `IncidentRepository.upsert_incident(...)` and `UPDATE incidents SET status = 'INVESTIGATING' ...`.
  - `evaluate_defense_layers` executes `DefenseLayerRepository.upsert_defense_layer(...)` on every read.
  - `get_shadowleak_status` calls `run_shadowleak_scan(...)` when no prior scan exists, inserting a row into `shadowleak_scans`.
- **Impact:**  
  A read-only `VIEWER` loading workspace views triggers database mutations (`INSERT`/`UPDATE` + `COMMIT`), violating strict read-only separation (`VIEWER` cannot tamper with arbitrary parameters, but causes unintended persistent state updates and SQLite write lock contention under concurrent readers).
- **Recommended Correction:**  
  Make `GET` handlers strictly read-only when serving read queries: read precomputed/synced rows from SQLite (triggering syncs on startup seeding and explicit write mutations such as quarantine, scan, telemetry ingest, what-if run/reset, and analyze), or open `GET` routes with a read-only connection dependency (`PRAGMA query_only = ON`) after verifying `sync_first=False` behavior.

---

### [FINDING-M2] Missing Account Deactivation & Password Change/Reset Lifecycle (Unused Bulk Session Revocation)
- **Severity:** **Medium**
- **Affected Files & Lines:**
  - [`backend/app/db/auth_repository.py`](../backend/app/db/auth_repository.py#L239-L242) (`SessionRepository.revoke_all_user_sessions` defined but unreferenced)
  - [`backend/app/api/v1/auth.py`](../backend/app/api/v1/auth.py#L77-L146) (no `PATCH /users/{user_id}` or `/password` endpoints)
  - [`backend/app/services/auth_service.py`](../backend/app/services/auth_service.py#L142-L173)
- **Root Cause & Evidence:**  
  `auth.py` provides user creation (`POST /auth/users`), listing (`GET /auth/users`), and membership assignment/removal, but lacks endpoints or service functions to deactivate an account (`users.is_active = 0`), update a user's global role, or change/reset a user's password. Because `SessionRepository.revoke_all_user_sessions` has zero call sites in `backend/app/`, any future or manual deactivation leaves `auth_sessions` rows unrevoked until expiry, and compromised credentials cannot be rotated through the API.
- **Impact:**  
  Operational inability to cleanly revoke compromised passwords or disable operator accounts via the admin API; if a deactivated user were later re-enabled via SQLite before token expiry, unrevoked `auth_sessions` rows could become valid again.
- **Recommended Correction:**  
  Add:
  1. `PATCH /api/v1/auth/users/{user_id}` (`require_admin`, with last-active-admin safeguard) that updates `is_active`/`role` and calls `SessionRepository.revoke_all_user_sessions(conn, user_id)` whenever `is_active=False` or `role` is downgraded.
  2. `POST /api/v1/auth/change-password` (`get_current_user`, verifying current password) and/or admin reset that updates `password_hash` and immediately revokes all existing sessions (optionally keeping only the caller's current `session_jti`).

---

### [FINDING-L1] Panel-Level Frontend Mutation Controls Remain Enabled for `VIEWER` Users
- **Severity:** **Low** (UI/UX & defense-in-depth consistency; backend still enforces `HTTP 403`)
- **Affected Files & Lines:**
  - Enforced in [`frontend/src/components/layout/TopNav.tsx`](../frontend/src/components/layout/TopNav.tsx#L219-L266) (`canWriteWorkspace`)
  - Omitted in [`TopologyInspector.tsx`](../frontend/src/components/overview/topology/TopologyInspector.tsx#L172-L188), [`IncidentStreamPanel.tsx`](../frontend/src/components/overview/IncidentStreamPanel.tsx#L149-L175), [`DefenseLayersPanel.tsx`](../frontend/src/components/overview/DefenseLayersPanel.tsx#L94-L150), [`WhatIfPanel.tsx`](../frontend/src/components/overview/WhatIfPanel.tsx#L89-L162), [`AttackPressureChart.tsx`](../frontend/src/components/overview/AttackPressureChart.tsx#L129-L177), [`ShadowLeakPanel.tsx`](../frontend/src/components/overview/ShadowLeakPanel.tsx#L139-L141), and [`ArchitectureIntelligencePanel.tsx`](../frontend/src/components/overview/ArchitectureIntelligencePanel.tsx#L81-L85)
- **Impact:**  
  No security bypass occurs because the FastAPI backend rejects all mutating requests from `VIEWER` with `HTTP 403`, but `VIEWER` operators see enabled action buttons inside command-center subpanels (node quarantine, incident triage, defense policy editing, telemetry ingestion, ShadowLeak rescan, and WhatIf run/reset) and receive error banners upon clicking them.
- **Recommended Correction:**  
  Pass `canWriteWorkspace` from `App.tsx` / `CommandShell.tsx` down to workspace panels and disable/hide mutating controls consistently when `!canWriteWorkspace`.

---

### [FINDING-L2] No Rate Limiting or Account Lockout on `POST /api/v1/auth/login`
- **Severity:** **Low** (Operational / brute-force exposure; mitigated partially by Argon2id cost)
- **Affected Files & Lines:**
  - [`backend/app/api/v1/auth.py`](../backend/app/api/v1/auth.py#L34-L50)
  - [`backend/app/services/auth_service.py`](../backend/app/services/auth_service.py#L73-L109)
- **Root Cause & Evidence:**  
  `POST /api/v1/auth/login` places no IP-based rate limiting or per-account failed-attempt throttling before invoking Argon2id verification.
- **Impact:**  
  Online password-guessing or Argon2id CPU-exhaustion DoS attempts against `/api/v1/auth/login` are unthrottled at the application layer.
- **Recommended Correction:**  
  Add per-IP and per-email sliding-window rate limiting (e.g., via reverse proxy or FastAPI middleware/dependency) and exponential backoff on repeated failures, alongside Stage 10B.2 audit logging.

---

### [FINDING-L3] Ephemeral Dev Secret Breaks Multi-Worker Validation & Expired `auth_sessions` Never Prune
- **Severity:** **Low**
- **Affected Files & Lines:**
  - [`backend/app/core/config.py`](../backend/app/core/config.py#L87-L103)
  - [`backend/app/db/auth_repository.py`](../backend/app/db/auth_repository.py#L191-L242)
- **Root Cause & Evidence:**
  1. When `NEXUS_ENV=development` and `NEXUS_AUTH_SECRET` is unset, `get_auth_secret()` generates `self._ephemeral_dev_secret = secrets.token_urlsafe(48)` per Python process ([`config.py`](../backend/app/core/config.py#L96-L99)). Running uvicorn with `--workers > 1` in development mode without `NEXUS_AUTH_SECRET` would cause intermittent `401` rejections across workers. (Production mode fails closed as required.)
  2. `auth_sessions` grows monotonically (`CREATE TABLE` / `INSERT` / `UPDATE revoked_at`), with no periodic cleanup of expired/revoked rows.
- **Recommended Correction:**  
  Document single-worker constraint when relying on ephemeral dev keys, and add periodic cleanup of expired rows (`DELETE FROM auth_sessions WHERE expires_at < ?`).

---

### [FINDING-L4] `bootstrap_admin_from_env` Grants Seeded Ownership Without Verifying Existing Account Is `ADMIN`
- **Severity:** **Low** (Requires privileged host env/CLI control)
- **Affected Files & Lines:**
  - [`backend/app/services/auth_service.py`](../backend/app/services/auth_service.py#L273-L289)
  - [`backend/app/db/bootstrap.py`](../backend/app/db/bootstrap.py#L46-L50)
- **Root Cause & Evidence:**  
  If `existing = UserRepository.get_by_email(conn, email)` matches an already-provisioned non-ADMIN user (e.g., a `VIEWER`), `bootstrap_admin_from_env` and CLI `bootstrap.py` still invoke `assign_seeded_workspace_ownership(..., role="OWNER")` without asserting `existing.role == "ADMIN"` (and `bootstrap_admin_from_env` ignores the configured `NEXUS_BOOTSTRAP_ADMIN_PASSWORD` when `existing` already exists).
- **Recommended Correction:**  
  Assert `existing.role == "ADMIN"` before granting bootstrap ownership (or fail loudly with a clear operator warning).

---

### [INFO-01] Inert `"role"` Claim Embedded Inside Signed JWT Payload
- **Severity:** **Informational**
- **Location:** [`backend/app/services/auth_service.py`](../backend/app/services/auth_service.py#L97-L103)
- **Observation:** `"role": user.role` is placed inside the HS256 JWT claims, though `validate_access_token` ignores it and reads `user.role` from SQLite. Omit `"role"` from the token claims if strict token minimization is desired so downstream clients or logs never misinterpret stale JWT payload strings.

### [INFO-02] Tab-Scoped `sessionStorage` Token Storage Trade-Off
- **Severity:** **Informational**
- **Location:** [`frontend/src/services/nexusApi.ts`](../frontend/src/services/nexusApi.ts#L37-L67)
- **Observation:** `window.sessionStorage` protects against persistent cross-session leakage (cleared on tab close and explicit logout/401) and prevents `localStorage` persistence. However, as with any JS-accessible storage, any future XSS vulnerability could read `nexus_ai_access_token`. For internet-facing production deployments, consider migrating access/refresh tokens to `HttpOnly; Secure; SameSite=Lax` cookies with CSRF protection (explicitly outside Stage 10B.1 scope) alongside strict CSP headers.

---

## 3. Complete API Route Coverage Enumeration (30 / 30 Routes)

All FastAPI routes registered under `app.include_router(..., prefix="/api/v1")` in [`backend/app/main.py`](../backend/app/main.py#L53-L61) were enumerated directly from source (`backend/app/api/v1/*.py`):

| # | Method | Full Path | Auth / RBAC Dependency | Source Location | Assessment |
| :-: | :--- | :--- | :--- | :--- | :--- |
| 1 | `GET` | `/api/v1/health` | *Public* (`deps=[]`) | [`health.py`](../backend/app/api/v1/health.py#L11-L24) | Intentional liveness probe; returns static service metadata only (no tenant/user/secret data). |
| 2 | `POST` | `/api/v1/auth/login` | *Public* (`deps=['get_db']`) | [`auth.py`](../backend/app/api/v1/auth.py#L34-L50) | Intentional login endpoint; uniform `401` on bad email/pw/inactive (`FINDING-L2`: add rate limit). |
| 3 | `POST` | `/api/v1/auth/logout` | `get_current_user` | [`auth.py`](../backend/app/api/v1/auth.py#L53-L63) | Protected; revokes caller's current `session_jti`. |
| 4 | `GET` | `/api/v1/auth/me` | `get_current_user` | [`auth.py`](../backend/app/api/v1/auth.py#L66-L74) | Protected; returns DB-fresh role & workspace role map. |
| 5 | `GET` | `/api/v1/auth/users` | `require_admin` | [`auth.py`](../backend/app/api/v1/auth.py#L77-L86) | ADMIN-only; `OWNER` & `VIEWER` receive `403`. |
| 6 | `POST` | `/api/v1/auth/users` | `require_admin` | [`auth.py`](../backend/app/api/v1/auth.py#L89-L103) | ADMIN-only; Argon2id hashed; role validated. |
| 7 | `PUT` | `/api/v1/auth/workspaces/{workspace_id}/members/{user_id}` | `require_admin` | [`auth.py`](../backend/app/api/v1/auth.py#L106-L128) | ADMIN-only; `OWNER`/`VIEWER` roles validated; self-assignment blocked for non-ADMINs. |
| 8 | `DELETE` | `/api/v1/auth/workspaces/{workspace_id}/members/{user_id}` | `require_admin` | [`auth.py`](../backend/app/api/v1/auth.py#L131-L146) | ADMIN-only membership revocation. |
| 9 | `GET` | `/api/v1/architectures/sample` | `get_current_user` | [`architectures.py`](../backend/app/api/v1/architectures.py#L18-L39) | Authenticated read of static sample schema; no tenant data. |
| 10 | `POST` | `/api/v1/architectures/validate` | `get_current_user` | [`architectures.py`](../backend/app/api/v1/architectures.py#L42-L64) | Authenticated stateless schema check; no DB reads/writes. |
| 11 | `POST` | `/api/v1/architectures/analyze` | `get_current_user` | [`architectures.py`](../backend/app/api/v1/architectures.py#L67-L87) | Authenticated stateless NetworkX analysis; no DB reads/writes. |
| 12 | `GET` | `/api/v1/workspaces` | `get_current_user` | [`workspaces.py`](../backend/app/api/v1/workspaces.py#L54-L90) | Protected; non-ADMIN filtered strictly to `ws.id in current_user.workspace_roles`. |
| 13 | `GET` | `/api/v1/workspaces/{workspace_id}/architecture` | `require_workspace_read` | [`workspaces.py`](../backend/app/api/v1/workspaces.py#L93-L121) | Read-only NetworkX evaluation + DB read; tenant-isolated (`403` if unassigned). |
| 14 | `POST` | `/api/v1/workspaces/{workspace_id}/analyze` | `require_workspace_write` | [`workspaces.py`](../backend/app/api/v1/workspaces.py#L124-L144) | `ADMIN` / assigned `OWNER` only; `VIEWER` & outsiders receive `403`. |
| 15 | `POST` | `/api/v1/workspaces/{workspace_id}/nodes/{node_id}/quarantine` | `require_workspace_write` | [`workspaces.py`](../backend/app/api/v1/workspaces.py#L147-L189) | `ADMIN` / assigned `OWNER` only; `VIEWER` & outsiders receive `403`. |
| 16 | `GET` | `/api/v1/workspaces/{workspace_id}/overview` | `require_workspace_read` | [`workspaces.py`](../backend/app/api/v1/workspaces.py#L192-L232) | Tenant-isolated, **but invokes write-performing sync/upsert helpers** (`FINDING-M1`). |
| 17 | `GET` | `/api/v1/workspaces/{workspace_id}/resilience` | `require_workspace_read` | [`posture.py`](../backend/app/api/v1/posture.py#L34-L48) | Read-only SQLite + NetworkX computation; tenant-isolated. |
| 18 | `GET` | `/api/v1/workspaces/{workspace_id}/defense-layers` | `require_workspace_read` | [`posture.py`](../backend/app/api/v1/posture.py#L51-L64) | Tenant-isolated, **but calls `upsert_defense_layer` during read** (`FINDING-M1`). |
| 19 | `PATCH` | `/api/v1/workspaces/{workspace_id}/defense-layers/{layer_id}` | `require_workspace_write` | [`posture.py`](../backend/app/api/v1/posture.py#L67-L87) | `ADMIN` / assigned `OWNER` only (`403` for `VIEWER`/outsiders). |
| 20 | `GET` | `/api/v1/workspaces/{workspace_id}/risk-matrix` | `require_workspace_read` | [`posture.py`](../backend/app/api/v1/posture.py#L90-L103) | Read-only NetworkX + quarantine evaluation; tenant-isolated. |
| 21 | `GET` | `/api/v1/workspaces/{workspace_id}/attack-pressure` | `require_workspace_read` | [`telemetry.py`](../backend/app/api/v1/telemetry.py#L27-L41) | Read-only telemetry aggregation; tenant-isolated. |
| 22 | `POST` | `/api/v1/workspaces/{workspace_id}/telemetry/events` | `require_workspace_write` | [`telemetry.py`](../backend/app/api/v1/telemetry.py#L44-L66) | `ADMIN` / assigned `OWNER` only (`403` for `VIEWER`/outsiders). |
| 23 | `GET` | `/api/v1/workspaces/{workspace_id}/incidents` | `require_workspace_read` | [`incidents.py`](../backend/app/api/v1/incidents.py#L30-L51) | Tenant-isolated, **but passes `sync_first=True` writing incidents** (`FINDING-M1`). |
| 24 | `PATCH` | `/api/v1/workspaces/{workspace_id}/incidents/{incident_id}` | `require_workspace_write` | [`incidents.py`](../backend/app/api/v1/incidents.py#L54-L74) | `ADMIN` / assigned `OWNER` only (`403` for `VIEWER`/outsiders). |
| 25 | `GET` | `/api/v1/workspaces/{workspace_id}/shadowleak` | `require_workspace_read` | [`shadowleak.py`](../backend/app/api/v1/shadowleak.py#L22-L35) | Tenant-isolated, **writes scan row if no prior scan exists** (`FINDING-M1`). |
| 26 | `POST` | `/api/v1/workspaces/{workspace_id}/shadowleak/scan` | `require_workspace_write` | [`shadowleak.py`](../backend/app/api/v1/shadowleak.py#L38-L51) | `ADMIN` / assigned `OWNER` only (`403` for `VIEWER`/outsiders). |
| 27 | `GET` | `/api/v1/workspaces/{workspace_id}/whatif/scenarios` | `require_workspace_read` | [`whatif.py`](../backend/app/api/v1/whatif.py#L33-L48) | Read-only scenario listing; tenant-isolated. |
| 28 | `GET` | `/api/v1/workspaces/{workspace_id}/whatif/active` | `require_workspace_read` | [`whatif.py`](../backend/app/api/v1/whatif.py#L51-L70) | Read-only active simulation fetch; tenant-isolated. |
| 29 | `POST` | `/api/v1/workspaces/{workspace_id}/whatif/run` | `require_workspace_write` | [`whatif.py`](../backend/app/api/v1/whatif.py#L73-L92) | `ADMIN` / assigned `OWNER` only (`403` for `VIEWER`/outsiders). |
| 30 | `DELETE` | `/api/v1/workspaces/{workspace_id}/whatif/active` | `require_workspace_write` | [`whatif.py`](../backend/app/api/v1/whatif.py#L95-L114) | `ADMIN` / assigned `OWNER` only (`403` for `VIEWER`/outsiders). |

**Summary of Route Coverage:**  
- **30 / 30** routes verified: `2` intentional unauthenticated endpoints (`GET /api/v1/health`, `POST /api/v1/auth/login`), `6` `get_current_user` endpoints (`/auth/logout`, `/auth/me`, `3` stateless `/architectures/*` routes, and filtered `GET /workspaces`), `4` `require_admin` endpoints (`/auth/users` GET/POST and `/auth/workspaces/{workspace_id}/members/{user_id}` PUT/DELETE), `10` `require_workspace_read` endpoints, and `8` `require_workspace_write` endpoints (`2 + 6 + 4 + 10 + 8 = 30`). Zero accidentally public mutating endpoints exist.

---

## 4. Verification Status During Review

- **Backend test suite:** `backend/.venv/bin/pytest backend/tests -q` passed (`55 passed, 1 warning`).
- **Benchmark integrity:** `benchmark/results.json` SHA-256 confirmed unchanged (`31e08953e68058504546c6b9ea62758666b36a396b73cf3bbf20988b23464bd0`).
- **Source & DB immutability:** Zero code, config, or SQLite database mutations were performed during this security review.
