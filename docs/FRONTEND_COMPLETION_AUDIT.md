# NEXUS-AI Complete Frontend Implementation Audit & Roadmap

**Audit Date:** 2026-12-08  
**Scope:** Read-only architecture audit of all `9` frontend navigation routes, component reuse, backend FastAPI / intelligence engine / RBAC capabilities, functionality gaps, and phased completion roadmap.  
**Audit Constraints:** Preserve the existing dark cybernetic UI, preserve all ShadowLeak/WhatIf/NetworkX/scoring semantics, preserve authentication/RBAC protections, and never introduce fabricated metrics or simulated data presented as observed telemetry.

---

## 1. Task 1 — Frontend Route & Navigation Audit

Inspected [App.tsx](../frontend/src/App.tsx), [Sidebar.tsx](../frontend/src/components/layout/Sidebar.tsx), [TopNav.tsx](../frontend/src/components/layout/TopNav.tsx), [demoCommandCenterData.ts](../frontend/src/data/demoCommandCenterData.ts), [ModulePlaceholderPage.tsx](../frontend/src/pages/ModulePlaceholderPage.tsx), [OverviewCommandCenter.tsx](../frontend/src/pages/OverviewCommandCenter.tsx), [ReportsPage.tsx](../frontend/src/pages/ReportsPage.tsx), [useArchitectureIntelligence.ts](../frontend/src/hooks/useArchitectureIntelligence.ts), and [nexusApi.ts](../frontend/src/services/nexusApi.ts).

| # | Route | Sidebar Label | Badge | Current Component | Classification | Audit Findings |
| :-: | :--- | :--- | :---: | :--- | :--- | :--- |
| 1 | `/` | Overview | `LIVE` | [OverviewCommandCenter.tsx](../frontend/src/pages/OverviewCommandCenter.tsx) | **Fully Implemented** | Wired to live `/overview`, `/analyze`, `/quarantine`, `/defense-layers/{id}`, `/incidents/{id}`, `/shadowleak/scan`, `/whatif/run`, `/telemetry/events`, `/architectures/validate`, and `/architectures/analyze`. |
| 2 | `/topology` | Agent Topology | — | [ModulePlaceholderPage.tsx](../frontend/src/pages/ModulePlaceholderPage.tsx) | **Placeholder** | Displays `"Workspace Pending Implementation"` despite full `AgentTopologyPanel`, `TopologyInspector`, and `mapBackendArchitectureToTopology` already existing. |
| 3 | `/whatif` | WhatIf Simulation | `LAB` | [WhatIfPanel.tsx](../frontend/src/components/overview/WhatIfPanel.tsx) (`fullPage`) | **Partially Implemented** | Renders the overview panel full-page without target-node selection UI (even though `WhatIfRunRequest.target_node_id` exists in backend), live cascade topology overlay, or multi-scenario comparison. |
| 4 | `/shadowleak` | ShadowLeak | `LIVE` | [ShadowLeakPanel.tsx](../frontend/src/components/overview/ShadowLeakPanel.tsx) (`fullPage`) | **Partially Implemented** | Renders the overview panel full-page without `onFocusNode`, filtering/search by severity/bridge/control/sink, path graph context, or inline quarantine remediation. |
| 5 | `/adversarial` | Adversarial Testing | — | [ModulePlaceholderPage.tsx](../frontend/src/pages/ModulePlaceholderPage.tsx) | **Placeholder** | Displays pending placeholder; no UI for structural red-team probe runs, attack payload classification telemetry, or boundary stress sweeps. |
| 6 | `/risk-intelligence` | Risk Intelligence | — | [ModulePlaceholderPage.tsx](../frontend/src/pages/ModulePlaceholderPage.tsx) | **Placeholder** | Displays pending placeholder despite live backend `/risk-matrix`, `/resilience`, `/defense-layers`, and `/incidents` endpoints already serving rich structured data. |
| 7 | `/research-lab` | Research Lab | — | [ModulePlaceholderPage.tsx](../frontend/src/pages/ModulePlaceholderPage.tsx) | **Placeholder** | Displays pending placeholder despite reproducible `E1`–`E5` benchmarks ([results.json](../benchmark/results.json)), methodology formulas, and custom schema `/analyze` API existing. |
| 8 | `/reports` | Reports | `LIVE` | [ReportsPage.tsx](../frontend/src/pages/ReportsPage.tsx) | **Implemented (Minor Enhancements Optional)** | 6-section provenance-tagged executive & technical dossier with JSON export and print/PDF workflow; lacks inline format/filter polish and historical snapshot comparison. |
| 9 | `/settings` | Settings | — | [ModulePlaceholderPage.tsx](../frontend/src/pages/ModulePlaceholderPage.tsx) | **Placeholder** | Displays pending placeholder while `7` authenticated user/RBAC management routes (`POST /auth/change-password`, `/auth/users*`, `/auth/workspaces/.../members/*`) and `/health/ready` remain completely unwired in `nexusApi.ts`. |

**Summary Count (`9` routes):** `2` Implemented (`/`, `/reports`), `2` Partial/Thin Reuse (`/whatif`, `/shadowleak`), **`5` Placeholders** (`/topology`, `/adversarial`, `/risk-intelligence`, `/research-lab`, `/settings`).

> **Unused Phase-1 Static Data Warning:** [demoCommandCenterData.ts](../frontend/src/data/demoCommandCenterData.ts#L77-L589) still exports `WORKSPACES`, `BASE_KPIS`, `BASE_RESILIENCE`, `BASE_DEFENSE_LAYERS`, `BASE_INCIDENTS`, `ATTACK_PRESSURE_BY_RANGE`, `BASE_RISK_MATRIX`, `BASE_PRIVACY_EXPOSURE`, `SIMULATION_SCENARIOS`, and `BASE_NOTIFICATIONS`. Only `NAV_ITEMS` and `TIME_RANGES` are imported today. New pages must **never** fall back to those hardcoded static objects.

---

## 2. Task 2 — Backend Capability Mapping

Backend exposes **`34` FastAPI HTTP operations** across `9` router modules plus reproducible benchmark & research assets:

| Backend Capability / Endpoint(s) | Auth / RBAC | Existing Frontend Consumer | Target Frontend Module(s) |
| :--- | :--- | :--- | :--- |
| `POST /api/v1/auth/login`, `/logout`, `GET /me` | Public / Token | [LoginScreen.tsx](../frontend/src/components/auth/LoginScreen.tsx), [useArchitectureIntelligence.ts](../frontend/src/hooks/useArchitectureIntelligence.ts) | Global Auth Shell |
| `POST /api/v1/auth/change-password` | Any active user | **Unwired** | **Settings** (`/settings`) |
| `GET /api/v1/auth/users`, `POST /users`, `PATCH /users/{id}`, `POST /users/{id}/reset-password` | `ADMIN` only | **Unwired** | **Settings** (`/settings`) |
| `PUT` / `DELETE /api/v1/auth/workspaces/{id}/members/{uid}` | `ADMIN` only | **Unwired** | **Settings** (`/settings`) |
| `GET /api/v1/health`, `GET /api/v1/health/ready` | Public | `/health` only in hook (`health/ready` **Unwired**) | **Settings** / System Health (`/settings`) |
| `GET /api/v1/architectures/sample`, `POST /validate`, `POST /analyze` | Authenticated | [ArchitectureIntelligencePanel.tsx](../frontend/src/components/overview/ArchitectureIntelligencePanel.tsx) (Overview only) | **Agent Topology**, **Adversarial Testing**, **Research Lab** |
| `GET /api/v1/workspaces`, `GET /{id}/architecture`, `POST /{id}/analyze`, `POST /{id}/nodes/{nid}/quarantine` | Read / Write RBAC | Overview (`/`) | **Agent Topology**, **ShadowLeak**, **WhatIf Simulation** |
| `GET /api/v1/workspaces/{id}/overview` | Read RBAC | Overview (`/`), Reports (`/reports`) | Shared Workspace Store |
| `GET /api/v1/workspaces/{id}/resilience`, `GET /defense-layers`, `PATCH /defense-layers/{lid}`, `GET /risk-matrix` | Read / Write RBAC | Overview (`/`) via `/overview` (`PATCH` wired) | **Risk Intelligence**, **Settings** |
| `GET /api/v1/workspaces/{id}/incidents`, `PATCH /incidents/{id}` | Read / Write RBAC | [IncidentStreamPanel.tsx](../frontend/src/components/overview/IncidentStreamPanel.tsx) | **Risk Intelligence**, **Overview** |
| `GET /api/v1/workspaces/{id}/attack-pressure`, `POST /{id}/telemetry/events` | Read / Write RBAC | [AttackPressureChart.tsx](../frontend/src/components/overview/AttackPressureChart.tsx) | **Adversarial Testing**, **Risk Intelligence** |
| `GET /api/v1/workspaces/{id}/shadowleak`, `POST /{id}/shadowleak/scan` | Read / Write RBAC | [ShadowLeakPanel.tsx](../frontend/src/components/overview/ShadowLeakPanel.tsx) | **ShadowLeak**, **Adversarial Testing**, **Reports** |
| `GET /api/v1/workspaces/{id}/whatif/scenarios`, `GET /active`, `POST /run`, `DELETE /active` | Read / Write RBAC | [WhatIfPanel.tsx](../frontend/src/components/overview/WhatIfPanel.tsx) | **WhatIf Simulation**, **Adversarial Testing**, **Reports** |
| Reproducible `E1`–`E5` results ([benchmark/results.json](../benchmark/results.json)) & `sample_systems/*.json` | **No API endpoint yet** | None | **Research Lab** (`/research-lab`) |

---

## 3. Task 3 — Functionality Gap Analysis by Module

### 3.1 Agent Topology (`/topology`) — Priority 1
- **Present:** Full `@xyflow/react` graph engine ([AgentTopologyPanel.tsx](../frontend/src/components/overview/topology/AgentTopologyPanel.tsx), [AgentNode.tsx](../frontend/src/components/overview/topology/AgentNode.tsx), [CyberEdge.tsx](../frontend/src/components/overview/topology/CyberEdge.tsx), [TrustBoundaryNode.tsx](../frontend/src/components/overview/topology/TrustBoundaryNode.tsx), [TopologyInspector.tsx](../frontend/src/components/overview/topology/TopologyInspector.tsx)) + backend `/architecture`, `/analyze`, `/nodes/{id}/quarantine`.
- **Missing:** Dedicated full-viewport topology workspace page; trust-zone / node-type / classification / SPOF-only filters; trust-boundary edge crossing table (`trust_boundary_crossings`); attack/sensitive-path overlay toggles (e.g., highlight shortest paths, SPOF blast radius, or quarantined disconnected edges); node comparison / JSON schema editor drawer wired to `/architectures/validate` and `/architectures/analyze`.

### 3.2 WhatIf Simulation (`/whatif`) — Priority 2
- **Present:** Scenario list, run/clear controls, `cascade`, `mitigations`, and `explanation` tabs inside `WhatIfPanel.tsx`.
- **Missing:** Target node override selector (`target_node_id` is supported by `WhatIfRunRequest` in [command_center.py](../backend/app/models/command_center.py) & [whatif_engine.py](../backend/app/services/whatif_engine.py), never exposed in UI!); side-by-side interactive topology highlighting of compromised vs `CONTAINED_BY_CONTROL` vs `quarantined` nodes; clickable `onFocusNode` links; defense-layer stress heatmap chart; multi-scenario comparison history (ephemeral client comparison across runs).

### 3.3 ShadowLeak (`/shadowleak`) — Priority 3
- **Present:** Vector list, exposure gauge, read-then-exfiltrate badges, and `ExplainableFinding` drawer inside `ShadowLeakPanel.tsx`.
- **Missing:** Full-page privacy exposure triage filters (by severity, origin classification `pii`/`secret`/`confidential`, `read_then_exfiltrate_bridge` toggle, unmitigated vs mitigated); sink/hop control breakdown showing exact guardrail tokens matched vs missing; interactive path graph/topology focus (`onFocusNode` currently omitted in `App.tsx`); direct **"Quarantine Exposed Sink / Bridge Agent"** action wired to `setNodeQuarantine` for `OWNER`/`ADMIN`.

### 3.4 Risk Intelligence (`/risk-intelligence`) — Priority 4
- **Present:** Compact `RiskMatrixPanel`, `DefenseLayersPanel`, `ResilienceCore`, and `IncidentStreamPanel` on Overview; backend computes component-level `risk_score`, `blast_radius`, `single_points_of_failure`, `critical_components`, `resilience` sub-metrics (`containment`, `recovery`, `surface`), defense layer effectiveness, and structural incidents.
- **Missing:** Dedicated page aggregating: (1) interactive 5x5 risk matrix + full ranked component vulnerability/risk table (`risk_score`, `trust_level`, `data_classification`, SPOF badge, upstream/downstream reachability); (2) defense layer guardrail matrix with `OWNER`/`ADMIN` inline policy-note editor (`PATCH /defense-layers/{layer_id}`); (3) incident triage workspace (`GET/PATCH /incidents` with severity & search filters); (4) clear separation of `COMPUTED` risk vs `OBSERVED` incident/telemetry posture.

### 3.5 Adversarial Testing (`/adversarial`) — Priority 5
- **Present:** Backend supports counterfactual compromise scenarios (`/whatif/scenarios`, `/whatif/run`), ShadowLeak bridge detection (`/shadowleak/scan`), real telemetry ingestion (`/telemetry/events` with attack categories), and arbitrary architecture probing (`/architectures/validate`, `/architectures/analyze`).
- **Missing:** Dedicated Adversarial Testing page that cleanly models **deterministic structural red-team probes** (e.g., evaluating how prompt-injection ingress, tool-privilege escalation, vector-store poisoning, and unauthorized egress propagate across declared nodes/permissions) WITHOUT simulating fake live LLM prompt execution or fake blocked attacks:
  - Interactive probe matrix derived from workspace attack surfaces + `WhatIf` scenarios + `ShadowLeak` read-then-exfil bridges (`SIMULATED` / `COMPUTED`).
  - Explicit **Adversarial Telemetry Recorder** form wired to `POST /telemetry/events` when an operator records actual observed probe results (`OBSERVED` telemetry strictly isolated from `SIMULATED` predictions).
  - Structural hardening tester (test toggling node `permissions` / `sandboxed` / `quarantine` in a scratch schema via `/architectures/validate` + `/architectures/analyze` to verify remediation).

### 3.6 Research Lab (`/research-lab`) — Priority 6
- **Present:** Locked reproducible benchmark artifacts in [benchmark/results.json](../benchmark/results.json) (`E1`–`E5` accuracy, precision/recall, counterexamples, repeatability, hop attenuation, runtime scaling), mathematical documentation ([RESEARCH_METHODOLOGY.md](../research/RESEARCH_METHODOLOGY.md)), and live `/architectures/sample` + `/architectures/analyze`.
- **Missing:**
  - Lightweight read-only backend endpoint (e.g., `GET /api/v1/research/benchmarks`) returning verified `benchmark/results.json` metadata (`E1`–`E5` summaries, environment metadata, exact SHA-256 provenance) cleanly without modifying `benchmark/results.json` or running destructive benchmarks inside HTTP request paths.
  - Interactive Research Lab UI: `E1`–`E5` reproducible benchmark explorer (charts with Recharts: `E1` architecture vs finding precision/recall, `E4` hop attenuation curve, `E5` node-scaling latency), reference methodology/formula card (`CASCADE_PROPAGATION_FORMULA`, `evidence_strength`), and Custom Graph Sandbox allowing operators to load `sample_systems/*.json` or edit JSON and run live NetworkX `POST /architectures/validate` + `/architectures/analyze`.

### 3.7 Reports (`/reports`) — Priority 7
- **Present:** Solid 6-section provenance-tagged dossier ([ReportsPage.tsx](../frontend/src/pages/ReportsPage.tsx)) with JSON download and browser print/PDF.
- **Missing / Polish:** Markdown dossier export option (`.md`), section quick-jump TOC, visible provenance filter pills (`ALL`, `COMPUTED`, `OBSERVED`, `SIMULATED`), explicit active-quarantine justification list (`quarantined_nodes`), and graceful print-layout verification.

### 3.8 Settings (`/settings`) — Priority 8
- **Present:** Login/logout only in TopNav; `nexusApi.ts` exposes zero account, RBAC, or diagnostic endpoints.
- **Missing:** Multi-tab Settings & Access Control workspace:
  - **My Profile & Security (All Roles):** Display current user identity (`id`, `email`, `role`, `workspace_roles`), `POST /api/v1/auth/change-password` form with automatic re-auth UX on session revocation.
  - **Workspace Policy Controls (`OWNER` / `ADMIN`):** Configure defense-layer policy notes (`PATCH /defense-layers/{layer_id}`) and workspace guardrail overview.
  - **User & Workspace RBAC Management (`ADMIN` Only):** List users (`GET /auth/users`), create user (`POST /auth/users`), activate/deactivate or change role (`PATCH /auth/users/{id}`), reset password (`POST /auth/users/{id}/reset-password`), assign/revoke workspace memberships (`PUT/DELETE /auth/workspaces/{ws}/members/{uid}`).
  - **System & Dependency Readiness (Authenticated Diagnostics):** Poll `/api/v1/health` and `/api/v1/health/ready` (`database`, `schema_version`, `rate_limit_backend`, `redis`) with clear read-only status indicators.

---

## 4. Task 4 — Phased Implementation Roadmap

> Implementation order follows the strict priority requested, preserving dark futuristic tokens (`#050914`, `#0B1226`, `#22E4FF`, `#8B5CF6`, `#FF4D6A`, `#10B981`), RBAC (`canWriteWorkspace`, `currentUser.role === 'ADMIN'`), and clear `COMPUTED` / `OBSERVED` / `SIMULATED` / `BENCHMARK` badges.

### Phase 1: Agent Topology (`/topology`)
- **Reuse:** `AgentTopologyPanel`, `TopologyInspector`, `mapBackendArchitectureToTopology`, `/workspaces/{id}/architecture`, `/analyze`, `/nodes/{id}/quarantine`, `/architectures/validate`, `/architectures/analyze`.
- **New Frontend:** `src/pages/TopologyPage.tsx`, topology filter bar (node type, trust zone, classification, SPOF/critical-only), trust-boundary crossings table, and custom schema modal/drawer.
- **Backend Changes:** None required.
- **Interactions:** Filter graph nodes/edges, click node to open full `TopologyInspector`, toggle quarantine (`OWNER`/`ADMIN`), click crossing edge to highlight source/target nodes, validate/analyze custom JSON topology.
- **Acceptance Criteria:** Zero placeholder message; graph resizes cleanly on full viewport; quarantine updates effective SPOFs and blast radius immediately; `VIEWER` sees read-only controls with tooltip/disabled state.
- **Regression Tests:** Frontend `tsc`/`eslint`/`vite build`; Vitest/Playwright or component/API tests verifying topology load, filter, and quarantine RBAC enforcement.

### Phase 2: WhatIf Simulation (`/whatif`)
- **Reuse:** `WhatIfPanel`, `AgentTopologyPanel` (read/highlight mode), `/whatif/scenarios`, `/whatif/active`, `/whatif/run`, `/whatif/active` (`DELETE`).
- **New Frontend:** `src/pages/WhatIfPage.tsx`, target-node selector wired to `WhatIfRunRequest.target_node_id`, cascade path graph overlay (highlighting compromised vs contained nodes), and client-side multi-run comparison strip.
- **Backend Changes:** None required (`target_node_id` already supported by backend).
- **Interactions:** Select scenario + optional specific target node, execute counterfactual simulation (`OWNER`/`ADMIN`), click impacted node to jump to cascade path, inspect ranked mitigations, clear simulation cleanly.
- **Acceptance Criteria:** Every simulated metric explicitly tagged `SIMULATED`; clearing simulation restores baseline `COMPUTED` posture without mutating incidents/telemetry.
- **Regression Tests:** Backend existing Stage 6/9 WhatIf tests + browser/API test verifying custom `target_node_id` run & `DELETE /whatif/active` clean state reset.

### Phase 3: ShadowLeak (`/shadowleak`)
- **Reuse:** `ShadowLeakPanel`, `/shadowleak`, `/shadowleak/scan`, `/nodes/{id}/quarantine`.
- **New Frontend:** `src/pages/ShadowLeakPage.tsx`, vector filter bar (severity, origin sensitivity, `read_then_exfiltrate_bridge`, mitigated vs unmitigated), hop-chain control matrix (shows satisfied vs missing control tokens per hop), and sink/bridge quarantine button.
- **Backend Changes:** None required.
- **Interactions:** Run fresh ShadowLeak scan (`OWNER`/`ADMIN`), filter vectors, inspect 6-part `ExplainableFinding`, jump to node in `/topology?node=<id>`, quarantine exposed sink node directly.
- **Acceptance Criteria:** Explicit scope banner distinguishes structural `COMPUTED` exposure paths from runtime inspection; quarantine reduces downstream ShadowLeak score deterministically.
- **Regression Tests:** Verify ShadowLeak scan parity (`E1` metrics unchanged) and interactive quarantine-to-rescan reduction.

### Phase 4: Risk Intelligence (`/risk-intelligence`)
- **Reuse:** `RiskMatrixPanel`, `DefenseLayersPanel`, `IncidentStreamPanel`, `ResilienceCore`, `/overview`, `/risk-matrix`, `/resilience`, `/defense-layers`, `PATCH /defense-layers/{layer_id}`, `/incidents`, `PATCH /incidents/{id}`.
- **New Frontend:** `src/pages/RiskIntelligencePage.tsx`, sortable component risk table (`risk_score`, `blast_radius`, SPOF badge, edge degree), severity-filtered incident workbench, and resilience component formula breakdown.
- **Backend Changes:** None required.
- **Interactions:** Click 5x5 matrix cell -> filters component table; edit defense layer policy note (`OWNER`/`ADMIN`); update incident status (`OPEN` -> `INVESTIGATING` -> `MITIGATED`).
- **Acceptance Criteria:** Empty/0-incident workspaces render honest empty state; `VIEWER` cannot mutate policy notes or incident state.
- **Regression Tests:** Policy update & incident status transition persistence tests against backend + UI RBAC disabled-control assertions.

### Phase 5: Adversarial Testing (`/adversarial`)
- **Reuse:** `/whatif/scenarios`, `/whatif/run`, `/shadowleak/scan`, `/telemetry/events`, `/architectures/validate`, `/architectures/analyze`.
- **New Frontend:** `src/pages/AdversarialTestingPage.tsx`, deterministic Structural Red-Team Probe Matrix (mapping prompt-injection ingress paths, read-then-exfil bridges, and tool-privilege escalation vectors with provenance badges `COMPUTED` / `SIMULATED`), Scratch Hardening Sandbox (edit node `permissions`/`sandboxed` copy and compare pre/post blast scores via `/architectures/analyze`), and explicit **Record Observed Probe Telemetry** form (`OBSERVED` -> `POST /telemetry/events`).
- **Backend Changes:** None strictly required for v1 (all graph, bridge, scenario, and telemetry endpoints exist); optional future extension only if persisted probe-suite history table is desired.
- **Interactions:** Select attack vector template -> execute structural/WhatIf probe -> inspect impacted boundary & missing guardrails -> test scratch mitigation or record real observed test event.
- **Acceptance Criteria:** Zero fabricated telemetry or mocked LLM completions; UI clearly separates structural probe predictions (`COMPUTED`/`SIMULATED`) from operator-submitted `OBSERVED` events.
- **Regression Tests:** Verify telemetry submission increments `/attack-pressure` cleanly and never mutates workspace baseline when scratch JSON is analyzed.

### Phase 6: Research Lab (`/research-lab`)
- **Reuse:** `ArchitectureIntelligencePanel` validate/analyze helpers, `/architectures/sample`, `/architectures/validate`, `/architectures/analyze`, Recharts visualization library.
- **New Backend (Minimal Read-Only):** Add `GET /api/v1/research/benchmarks` (authenticated `get_current_user`) serving read-only verified summary & experiment series from `benchmark/results.json` plus methodology constants and SHA-256 verification metadata (never mutating `results.json` or running heavy loops on request).
- **New Frontend:** `src/pages/ResearchLabPage.tsx`, `E1`–`E5` Benchmark Charts (Recharts bar/line charts for E1 precision/recall, E4 hop attenuation, E5 latency scaling), H1–H5 Hypothesis Verdicts table, and Interactive Topology Sandbox (load reference workspace or upload/paste JSON -> inspect NetworkX metrics).
- **Interactions:** Explore `E1`–`E5` empirical figures, inspect limitations from `RESEARCH_METHODOLOGY.md`, test synthetic topology scaling in sandbox.
- **Acceptance Criteria:** Benchmark data flagged `BENCHMARK` with exact SHA-256 and scope warnings; `benchmark/results.json` remains immutable.
- **Regression Tests:** Backend pytest asserting `GET /api/v1/research/benchmarks` matches `benchmark/results.json` read-only and requires authentication; `verify_ci_benchmarks.py` continues passing.

### Phase 7: Reports (`/reports` Polish)
- **Reuse:** [ReportsPage.tsx](../frontend/src/pages/ReportsPage.tsx).
- **New Frontend:** Markdown (`.md`) dossier export alongside existing JSON and Print/PDF buttons, quick-jump section pills, explicit quarantined-node reason summary, and historical `WhatIf` / `ShadowLeak` timestamp metadata display.
- **Backend Changes:** None required.
- **Acceptance Criteria:** Downloaded JSON/Markdown and Print PDF accurately isolate `COMPUTED`, `OBSERVED`, and `SIMULATED` provenance sections cleanly.
- **Regression Tests:** Verify JSON and Markdown exports download cleanly without stale cached state after workspace switches.

### Phase 8: Settings (`/settings`)
- **Reuse:** Existing RBAC models and all `7` auth management routes in [auth.py](../backend/app/api/v1/auth.py) + `/health` & `/health/ready` ([health.py](../backend/app/api/v1/health.py)) + `/defense-layers` ([posture.py](../backend/app/api/v1/posture.py)).
- **New Frontend:** Add typed helpers in `nexusApi.ts` (`changeOwnPassword`, `listUsers`, `createUserAccount`, `updateUserLifecycle`, `adminResetPassword`, `assignWorkspaceMembership`, `revokeWorkspaceMembership`, `fetchReadiness`) and `src/pages/SettingsPage.tsx` with tabbed panels (`Account & Password`, `System Readiness`, `Workspace Guardrails`, and `ADMIN` `User & Workspace RBAC`).
- **Backend Changes:** None required (every endpoint already implemented, audited, and rate-limited!).
- **Interactions:** Change own password (prompts re-login after session revocation), `ADMIN` creates/deactivates users or assigns `OWNER`/`VIEWER` workspace memberships, view `/health/ready` dependency status (`database`, `schema_version`, `rate_limit_backend`, `redis`).
- **Acceptance Criteria:** Non-admin users never see admin mutation forms (and backend returns `403` regardless); password change/deactivation revokes active JWTs immediately.
- **Regression Tests:** Test `change-password` session revocation + re-login, `ADMIN` user/membership lifecycle CRUD, and `VIEWER`/`OWNER` `403` protection.

---

## 5. Task 5 — Cross-Cutting Production Quality Contract

1. **Consistent States Across All 9 Routes:** Every page must render explicit skeleton loading, backend-offline/permission error, honest zero-data empty state (never `BASE_*` mock fallbacks), and audited success feedback.
2. **Strict Provenance Discipline:** Retain `COMPUTED`, `OBSERVED`, `SIMULATED`, `BENCHMARK`, and `NOT RUN` `StatusPill` tags on every metric card and chart.
3. **RBAC Enforcement:** Disable/annotate mutating controls when `!canWriteWorkspace` or `currentUser.role !== 'ADMIN'` while relying on backend dependencies as the security boundary.
4. **UI & Theme Fidelity:** Use existing `CyberPanel`, `StatusPill`, Tailwind dark palette (`#050914`, `#0B1226`, `#1E2B52`, `#22E4FF`, `#8B5CF6`, `#FF4D6A`, `#10B981`), typography (`font-display`, `font-mono`, `font-sans`), responsive flex/grid breakpoints, and `@xyflow/react` / Recharts components.
