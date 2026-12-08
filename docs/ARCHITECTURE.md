# NEXUS-AI Technical Architecture Documentation

This document describes the **actual implemented Stage 1–8 architecture** of NEXUS-AI based directly on the backend FastAPI/NetworkX/SQLite source code and the React/TypeScript frontend codebase.

> **Scope Distinction:** NEXUS-AI performs deterministic structural graph analysis (`COMPUTED`), counterfactual failure/attack modeling (`SIMULATED`), and telemetry aggregation (`OBSERVED`). It does **not** perform runtime payload inspection, live packet/DLP enforcement, or automated production attack prevention.

---

## 1. System Overview & High-Level Architecture

NEXUS-AI is organized as a client–server architecture consisting of a Vite/React/TypeScript Single Page Application communicating over HTTP+JSON with a stateless FastAPI API layer backed by deterministic NetworkX graph intelligence engines and a local SQLite database (`WAL` mode + `PRAGMA foreign_keys = ON`).

```mermaid
flowchart LR
  subgraph Client["Frontend (React 19 + TypeScript + Vite 8)"]
    UI["Pages & Overview Panels\n(OverviewCommandCenter, ShadowLeakPanel,\nWhatIfPanel, ReportsPage, React Flow, Recharts)"]
    Hook["State & Lifecycle Hook\n(useArchitectureIntelligence)"]
    ApiClient["Centralized HTTP Client\n(nexusApi.ts · 10s timeout · NexusApiError)"]
    UI --> Hook --> ApiClient
  end

  subgraph Backend["Backend (FastAPI + Python 3.14 + NetworkX 3.7)"]
    Routers["8 API v1 Routers\n(22 unique paths / 23 operations)"]
    Services["Intelligence Services\n(graph_engine, shadowleak_engine, whatif_engine,\nresilience_engine, risk_engine, defense_service,\nincident_service, telemetry_service)"]
    Repos["Typed Repository Layer\n(repositories.py)"]
    DB[("SQLite DB\n8 Tables · Foreign Keys ON")]
    Routers --> Services --> Repos --> DB
  end

  ApiClient -- "HTTP /api/v1 (CORS enabled)" --> Routers
```

---

## 2. Frontend Architecture & Component Relationships

- **Entry & Routing ([`frontend/src/App.tsx`](../frontend/src/App.tsx)):** Wraps `<NexusAppContent />` in `<BrowserRouter>` and `<CommandShell />`. Heavy routes and large visualization widgets are code-split using `React.lazy` + `<Suspense>` alongside Vite/Rolldown vendor chunk groups (`vendor-react`, `vendor-xyflow`, `vendor-recharts`, `vendor-motion`, `vendor-icons`) configured in [`frontend/vite.config.ts`](../frontend/vite.config.ts).
  - Active live routes:
    - `/` → `OverviewCommandCenter`
    - `/shadowleak` → `ShadowLeakPanel` (`fullPage`)
    - `/whatif` → `WhatIfPanel` (`fullPage`)
    - `/reports` → `ReportsPage` (includes JSON dossier download & `@media print` Save-as-PDF layout)
  - Intentionally unimplemented placeholder routes (`/topology`, `/adversarial`, `/risk-intelligence`, `/research-lab`, `/settings`) → `ModulePlaceholderPage` (defined from `NAV_ITEMS` in [`frontend/src/data/demoCommandCenterData.ts`](../frontend/src/data/demoCommandCenterData.ts)).
- **Shell & Navigation ([`CommandShell.tsx`](../frontend/src/components/layout/CommandShell.tsx), [`TopNav.tsx`](../frontend/src/components/layout/TopNav.tsx), [`Sidebar.tsx`](../frontend/src/components/layout/Sidebar.tsx)):**
  - `TopNav` hosts workspace selection (`ws-enterprise-mesh`, `ws-finops-swarm`, `ws-support-rag`), time-range switching (`1H`, `24H`, `7D`, `30D`), search filtering, backend health indicator (`API ONLINE` / `CONNECTING` / `API OFFLINE`), workspace analysis button, simulation trigger/clear buttons, and an active incident popover.
  - `CommandShell` renders the global provenance bar (`OBSERVED TELEMETRY`, `COMPUTED INTELLIGENCE`, `SIMULATED WHATIF`) and dismissible error/status banner with a `Retry` button for network disconnections.
- **Overview Modules ([`OverviewCommandCenter.tsx`](../frontend/src/pages/OverviewCommandCenter.tsx)):**
  - `KpiStrip`: 6 KPI cards with provenance tags (`OBSERVED`, `COMPUTED`, `SIMULATED`, `NOT RUN`).
  - `ResilienceCore`: Displays overall survivability, containment, recovery, blast-radius reduction, SPOF count, and quarantine count.
  - `AgentTopologyPanel` + `TopologyInspector`: Transforms backend `ArchitectureSchema` and `ArchitectureAnalysisResponse` into React Flow trust-boundary groups (`TZ-01`, `TZ-02`, `TZ-03`), custom `AgentNode` nodes, and `CyberEdge` flows via `mapBackendArchitectureToTopology` ([`topologyMapper.ts`](../frontend/src/utils/topologyMapper.ts)), supporting persistent node quarantine/release.
  - `RiskMatrixPanel`: Interactive 5×5 likelihood × impact heatmap grid with cell drilldown and topology node focus.
  - `ArchitectureIntelligencePanel`: Displays structural summary, SPOFs, trust crossings, and sensitive flow paths from snapshot/on-demand analysis.
  - `DefenseLayersPanel`: Displays the 4 defense guardrails with inline `policy_note` editing (`PATCH`).
  - `AttackPressureChart`: Recharts time-bucketed telemetry chart (`OBSERVED`) showing an explicit empty state when `total_events === 0` and an `Ingest Event` form (`POST /telemetry/events`).
  - `IncidentStreamPanel`: Lists structural, ShadowLeak, telemetry, and WhatIf incidents with status transitions (`Contain`, `Mitigate`, `Reopen`), disabling manual lifecycle buttons on `source_type === 'whatif'` rows.
  - `PrivacyAndSimulationPanels` (`ShadowLeakPanel` + `WhatIfPanel`): Interactive finding selection, differentiated node-role flow paths, baseline vs. counterfactual bars, multi-hop cascade propagation list, defense-layer stress breakdown, ranked mitigations, and 6-part explainable reasoning.

---

## 3. Frontend-to-Backend Data Flow

1. **Bootstrap & Workspace Loading (`useArchitectureIntelligence.ts`):**
   On mount (`initialWorkspaceId = 'ws-enterprise-mesh'`), workspace switch (`selectWorkspace`), time-range change (`selectTimeRange`), or post-mutation refresh (`loadWorkspaceBundle`), the hook aborts any superseded request and issues `Promise.all` across 5 coordinated `GET` endpoints:
   - `GET /api/v1/health`
   - `GET /api/v1/workspaces`
   - `GET /api/v1/workspaces/{workspace_id}/architecture`
   - `GET /api/v1/workspaces/{workspace_id}/overview?range={timeRange}`
   - `GET /api/v1/workspaces/{workspace_id}/whatif/scenarios`
2. **Error & Offline Handling (`nexusApi.ts` + `useArchitectureIntelligence.ts`):**
   - `requestJson` enforces a `10000` ms `AbortController` timeout (`didTimeout` flag distinguishes timeouts from user/lifecycle cancellations) and parses HTTP `detail` payloads into `NexusApiError`.
   - When `apiErr.isNetworkError === true` (backend offline or timed out), `handleApiError` sets `connectionStatus = 'disconnected'` and **clears stale `architecture`, `overview`, `savedAnalysis`, and `scenarios` state** so panels display explicit offline/retry states rather than stale cached data.
   - When HTTP `400`/`404`/`422` validation errors occur on mutations, the active workspace state stays intact and an informative error banner displays the backend `detail` message.

---

## 4. Backend Architecture & API Endpoints

[`backend/app/main.py`](../backend/app/main.py) creates the FastAPI app via `create_app()`, initializes and seeds SQLite in its `lifespan` context manager (`initialize_and_seed_database()`), configures CORS (`http://localhost:5173`, `http://127.0.0.1:5173`, `http://localhost:4173`, `http://127.0.0.1:4173`), and mounts 8 routers under `/api/v1`.

Domain exceptions (`ValueError`) are translated by `map_domain_error` in [`deps.py`](../backend/app/api/v1/deps.py): messages containing `"not found"`, `"does not exist"`, or `"unknown "` map to HTTP `404`; other domain `ValueError` exceptions map to HTTP `400`; Pydantic schema failures return HTTP `422`.

### Registered `/api/v1` Endpoints (`22` unique paths, `23` operations)

| Router | Method & Path | Response Model | Purpose |
|---|---|---|---|
| `health` | `GET /api/v1/health` | `HealthResponse` | Liveness and `networkx` engine check |
| `architectures` | `GET /api/v1/architectures/sample` | `ArchitectureSchema` | Load reference sample JSON |
| `architectures` | `POST /api/v1/architectures/validate` | `ValidationResponse` | Validate schema & report structural warnings |
| `architectures` | `POST /api/v1/architectures/analyze` | `ArchitectureAnalysisResponse` | Ad-hoc stateless NetworkX analysis |
| `workspaces` | `GET /api/v1/workspaces` | `WorkspacesListResponse` | List seeded workspaces with summary counts |
| `workspaces` | `GET /api/v1/workspaces/{workspace_id}/architecture` | `WorkspaceArchitectureResponse` | Effective topology, quarantines & snapshot meta |
| `workspaces` | `POST /api/v1/workspaces/{workspace_id}/analyze` | `ArchitectureAnalysisResponse` | Run & save `analysis_runs` snapshot |
| `workspaces` | `POST /api/v1/workspaces/{workspace_id}/nodes/{node_id}/quarantine` | `QuarantineResponse` | Persist isolate/release & recalculate posture |
| `workspaces` | `GET /api/v1/workspaces/{workspace_id}/overview?range=` | `WorkspaceOverviewResponse` | Aggregated workspace command center snapshot |
| `posture` | `GET /api/v1/workspaces/{workspace_id}/resilience?range=` | `ResilienceResponse` | Compute resilience & counterfactual delta overlay |
| `posture` | `GET /api/v1/workspaces/{workspace_id}/defense-layers` | `DefenseLayersResponse` | Evaluate the 4 defense guardrails |
| `posture` | `PATCH /api/v1/workspaces/{workspace_id}/defense-layers/{layer_id}` | `DefenseLayerItem` | Persist updated `policy_note` |
| `posture` | `GET /api/v1/workspaces/{workspace_id}/risk-matrix` | `RiskMatrixResponse` | Compute 5×5 likelihood × impact risk heatmap |
| `telemetry` | `GET /api/v1/workspaces/{workspace_id}/attack-pressure?range=` | `AttackPressureResponse` | Time-bucketed SQLite telemetry aggregation |
| `telemetry` | `POST /api/v1/workspaces/{workspace_id}/telemetry/events` (`201`) | `TelemetryEventCreatedResponse` | Validate & persist telemetry event |
| `incidents` | `GET /api/v1/workspaces/{workspace_id}/incidents?severity=&q=` | `IncidentsResponse` | Sync structural/ShadowLeak incidents & filter |
| `incidents` | `PATCH /api/v1/workspaces/{workspace_id}/incidents/{incident_id}` | `IncidentItemResponse` | Update status (`CONTAINED` / `MITIGATED` / `INVESTIGATING`) |
| `shadowleak` | `GET /api/v1/workspaces/{workspace_id}/shadowleak` | `ShadowLeakScanResponse` | Retrieve latest scan or compute if none |
| `shadowleak` | `POST /api/v1/workspaces/{workspace_id}/shadowleak/scan` | `ShadowLeakScanResponse` | Execute & persist new ShadowLeak scan |
| `whatif` | `GET /api/v1/workspaces/{workspace_id}/whatif/scenarios` | `WhatIfScenariosResponse` | List component-applicable WhatIf scenarios |
| `whatif` | `GET /api/v1/workspaces/{workspace_id}/whatif/active` | `WhatIfActiveResponse` | Retrieve active persisted simulation (`is_active=1`) |
| `whatif` | `POST /api/v1/workspaces/{workspace_id}/whatif/run` | `WhatIfSimulationResponse` | Run deterministic counterfactual & persist active |
| `whatif` | `DELETE /api/v1/workspaces/{workspace_id}/whatif/active` | `WhatIfClearResponse` | Deactivate simulations & remove `whatif` incidents |

---

## 5. SQLite Database Schema & Workspace Scoping

Defined in [`backend/app/db/database.py`](../backend/app/db/database.py) (`SCHEMA_SQL`) with `PRAGMA foreign_keys = ON;` and `PRAGMA journal_mode = WAL;` (default file `backend/data/nexus.db`, overridable via `NEXUS_DB_PATH`).

| Table | Primary Key | Foreign Keys & Cascade | Stored Data & Indexes |
|---|---|---|---|
| `workspaces` | `id` | — | Workspace metadata & validated `architecture_json` |
| `node_quarantines` | `(workspace_id, node_id)` | `workspace_id -> workspaces(id) ON DELETE CASCADE` | Active node isolation reason & timestamp |
| `analysis_runs` | `id` | `workspace_id -> workspaces(id) ON DELETE CASCADE` | Snapshots of `ArchitectureAnalysisResponse`; index `idx_analysis_runs_workspace_created` |
| `defense_layers` | `(id, workspace_id)` | `workspace_id -> workspaces(id) ON DELETE CASCADE` | Layer `policy_note`, status, counters, effectiveness |
| `telemetry_events` | `id` (`AUTOINCREMENT`) | `workspace_id -> workspaces(id) ON DELETE CASCADE` | Recorded events (`category`, `blocked`, `containment_ms`, node refs, `defense_layer_id`); index `idx_telemetry_events_workspace_ts` |
| `incidents` | `id` | `workspace_id -> workspaces(id) ON DELETE CASCADE` | Synchronized & simulated incident records; index `idx_incidents_workspace_created` |
| `shadowleak_scans` | `id` | `workspace_id -> workspaces(id) ON DELETE CASCADE` | Scan exposure % and serialized `vectors_json`; index `idx_shadowleak_workspace_created` |
| `whatif_simulations` | `id` | `workspace_id -> workspaces(id) ON DELETE CASCADE` | Counterfactual `result_json`, `is_active` flag; index `idx_whatif_workspace_created` |

- **Idempotent Seeding ([`seed.py`](../backend/app/db/seed.py)):** Seeds `ws-enterprise-mesh`, `ws-finops-swarm`, and `ws-support-rag` from `sample_systems/*.json` whenever absent.
- **Tenant Scoping:** Every repository query predicates by `workspace_id`. Cross-workspace node IDs (in telemetry/WhatIf), scenario IDs, or incident IDs fail domain lookup with HTTP `404`.
- **Quarantine Isolation ([`topology_utils.py`](../backend/app/services/topology_utils.py)):** `apply_quarantine_isolation` strips all edges where `edge.source in quarantined or edge.target in quarantined` and tags `metadata["quarantined"]`, producing an isolated effective `ArchitectureSchema` used dynamically by all downstream intelligence engines.

---

## 6. Intelligence Engine Methodologies & Exact Formulas

### 6.1 Structural Graph Intelligence (`graph_engine.py`)
- **Graph Construction:** `build_architecture_graph` builds a NetworkX `DiGraph`, aggregating parallel edges by retaining the maximum `CLASSIFICATION_RANK` (`public: 0`, `internal: 1`, `confidential: 2`, `pii: 3`, `secret: 4`) and logical OR of `trust_boundary_crossing`.
- **SPOF Identification (`identify_single_points_of_failure`):** Union of undirected `nx.articulation_points` (for `|V| >= 3`) and directed cut-vertices (nodes where `in_degree > 0` and `out_degree > 0` whose removal eliminates at least one `predecessor -> successor` directed path).
- **Blast Radius (`compute_blast_radius`):** For each node, computes `downstream = nx.descendants(graph, node_id)`, `reach_percent = (len(downstream) / max(1, |V| - 1)) * 100.0`, sensitive destinations (`type in {"database", "vector_database", "memory", "external_tool"}` or sink receiving sensitive classification):
  ```text
  structural_blast_radius_score = min(100.0,
      reach_percent * 0.45
    + min(25.0, len(sensitive_dests) * 8.5)
    + (15.0 if crosses_boundary else 0.0)
    + (15.0 if node_id in spof_ids else 0.0)
  )
  ```
- **Sensitive Directed Flows (`identify_sensitive_data_flow_paths`):** Enumerates `nx.all_simple_paths` from `entry_nodes` (`in_degree == 0`) to sink candidates with `cutoff = min(max(|V|, 2), 8)` (capped at `100` discovered / top `50` returned), ensuring at least one edge has classification in `{"confidential", "pii", "secret"}`.

### 6.2 ShadowLeak Privacy Exposure & Read-Then-Exfiltrate Detection (`shadowleak_engine.py`)
1. **Path Sources:**
   - **Read-Then-Exfiltrate Bridges (`identify_read_exfil_bridges` in `graph_engine.py`):** Identifies `agent`/`orchestrator`/`llm` nodes with an edge to/from a sensitive store (`database`, `vector_database`, `memory` carrying `confidential`/`pii`/`secret` or `contains_pii=True`) AND a simple path (`cutoff=4`) to any egress node (`type == "external_tool"`, `trust_level in {"low", "untrusted"}`, or `metadata["egress"] == True`), forming logical paths `[store, bridge_node, ..., egress]` (`bridge_type = "read_then_exfiltrate"`).
   - **Directed Graph Flows:** Incorporates `sensitive_data_flow_paths`, tagging inbound `api -> trusted` paths without egress as `ingress_context` and other flows as `directed_flow`.
2. **Redundant Relay Suppression (`_suppress_redundant_prefixes`):** Suppresses contiguous prefix paths terminating on intermediate `agent`/`orchestrator` relays (`!reaches_external`) whenever a longer path shares the prefix with `>=` classification rank, tracking `suppressed_redundant_count`.
3. **Localized Protection Evaluation (`_evaluate_localized_controls`):** Evaluates permissions and metadata per hop/role rather than globally across the whole path (`STORAGE_CONTROL_TOKENS`: `+6.5`/`+6.0`, `encryption_at_rest`/`encrypted`: `+4.5`, `sandbox`: `+2.5`, `AGENT_CONTROL_TOKENS`: `+2.5`, `EGRESS_CONTROL_TOKENS`: `+5.5`, `ingress_context` non-egress credit: `+6.0`, capped at `28.0`), recording missing controls in `unprotected_hops`.
4. **Exposure & Overall Score (`evaluate_shadowleak`):**
   - `base` (`public: 2.0`, `internal: 8.0`, `confidential: 20.0`, `pii: 32.0`, `secret: 42.0`) + `egress_penalty` (`22.0` if `reaches_external`) + `bridge_penalty` (`8.0` if `read_then_exfiltrate`) + `trust_drop_penalty` (`min(14.0, trust_drop * 4.5)`) + `boundary_penalty` (`10.0` if `crosses_boundary` and `trust_drop == 0`) + `hop_penalty` (`max(0, len(path) - 2) * 2.5`) + `unprotected_penalty` (`min(12.0, len(unprotected_hops) * 3.5)`) − `mitigation_credit`.
   - Internal paths (`!reaches_external`) with `mitigation_credit >= 10.0` are capped at `<= 36.0` before clamping `[2.0, 95.0]`.
   - `overall_exposure_percent = min(95.0, top_vectors[0].leak_risk_percent * 0.5 + mean(top_vectors[:8]) * 0.5)`.
5. **Context-Aware Severity (`_risk_to_severity`):**
   - `FLAGGED` if (`reaches_external` and `highest in {"secret", "pii"}` and `unprotected_count > 0`) or `risk_percent >= 42.0`; `GUARDED` if `>= 20.0`; else `MASKED`.
   - Severity maps to `CRITICAL` (`FLAGGED` and (`>= 65.0` or external `secret`)), `HIGH` (`FLAGGED`), `MEDIUM` (`GUARDED`), `LOW` (`MASKED`).
6. **Evidence Strength (`_compute_evidence_strength`):**
   - `cls_w` (`0.35` secret/pii, `0.25` confidential, `0.15` else) + `boundary_w` (`0.25` crossing/trust drop, `0.10` else) + `meta_w` (`0.20` store/egress metadata present, `0.05` else) + `ctrl_w` (`0.20` if `>= min(2, len)` nodes declare permissions, `0.10` else), labeled `HIGH` (`>= 0.80`), `MODERATE` (`>= 0.55`), `LIMITED` (`< 0.55`). Explicit structural-only caveat in `evidence_note`.

### 6.3 WhatIf Counterfactual Simulation & Cascade Propagation (`whatif_engine.py`)
1. **Component-Applicable Scenarios (`get_available_scenarios`):** Synthesizes `WHATIF-SL-01` (`egress_breach` targeting primary agent) and `WHATIF-TP-02` (`privilege_escalation` targeting primary orchestrator), plus `WHATIF-MP-03` (`memory_poisoning`) only if `vector_database`/`memory` exists—or `WHATIF-DB-03` (`compromise`) if only a `database` exists.
2. **Baseline Isolation:** Before running, `run_whatif_simulation` clears any prior active simulation (`WhatIfRepository.clear_active_simulation`) and deletes all `source_type = 'whatif'` incidents so consecutive runs always compare against a clean unsimulated baseline and never stack `SIM-*` markers.
3. **Counterfactual Graph Mutation (`_build_counterfactual_architecture`):** Degrades target `trust_level` (`"untrusted"` or `"low"`). If target is **not** quarantined, appends synthetic edges: `whatif_covert_exfiltration_channel` (`secret` -> active `external_tool`s), `whatif_escalated_direct_access` (`pii` -> active `database`/`external_tool`s), or `whatif_tainted_embedding_propagation` (`confidential` -> active `agent`/`llm`s).
4. **Multi-Hop Cascade Propagation (`_compute_cascade_propagation`, `max_hops = 5`):**
   - If target is quarantined: returns single node with `propagated_impact_score = 0.0` (`CONTAINED_BY_CONTROL`).
   - Otherwise BFS starts at `best_impact[target] = 100.0`. Across edge `(curr -> nxt)`:
     ```text
     transfer = clamp(
         CASCADE_CLASSIFICATION_WEIGHT[cls] (0.60..0.85)
       + (0.10 if trust_crossing or trust_delta else 0.0)
       - (0.14 if nxt.metadata.sandbox else 0.0)
       - (0.12 if nxt.permissions matches CASCADE_MITIGATION_TOKENS else 0.0),
       0.15, 0.92
     )
     candidate_impact = round(best_impact[curr] * transfer, 1)
     best_impact[nxt] = max(best_impact.get(nxt, 0.0), candidate_impact)  # if >= 10.0
     ```
   - Uses `max` across converging paths to prevent duplicate impact summing.
5. **Defense-Layer Stress & Granular Blast Metrics:**
   - `_compute_defense_layer_stresses` computes per-layer stress penalties (`0.0` when target is quarantined; otherwise weighted by scenario category, touched component roles, and `newly_exposed_paths`) stored in `result_json` and consumed by `defense_service.evaluate_defense_layers`.
   - Computes `target_blast_radius_delta`, `mean_blast_radius_delta`, `cascading_affected_count` (`hop >= 1` and `impact >= 25.0`), and `exposed_trust_boundaries_count`.
   - Counterfactual resilience prevents adversarial bypass edges from lowering effective SPOF count below baseline (`merged_spofs`).
6. **Mitigation Ranking (`_rank_counterfactual_mitigations`):** Re-evaluates candidate remediations (quarantining target, enforcing egress DLP/allowlist/signing, isolating top downstream hub) via `analyze_architecture` + `evaluate_shadowleak` + `compute_resilience_from_state`, ranking by `estimated_resilience_gain + (estimated_exposure_reduction * 0.5)`.

### 6.4 Resilience, Defense, Risk Matrix & Incident Sync
- **Resilience (`compute_resilience_from_state` & `compute_resilience` in [`resilience_engine.py`](../backend/app/services/resilience_engine.py)):**
  - `containment_success` (`telemetry_total_events > 0`): `telemetry_block_rate * 0.55 + avg_defense_effectiveness * 0.40 + min(5.0, quarantined_count * 2.5)`
  - `containment_success` (`telemetry_total_events == 0`): `avg_defense_effectiveness * 0.88 + 8.0 + min(6.0, quarantined_count * 3.0) - shadowleak_exposure * 0.12`
  - `recovery_success`: `78.0 + (1 - spof_ratio) * 18.0 + mitigated_ratio * 8.0 + min(6.0, quarantined_count * 2.0) - critical_ratio * 12.0 - min(12.0, open_critical_incidents * 2.5)`
  - `structural_health`: `95.0 - max_blast_radius_score * 0.25 - spof_ratio * 20.0`
  - `overall_score`: `_clamp_score(structural_health * 0.28 + containment_success * 0.38 + recovery_success * 0.34 - shadowleak_exposure * 0.12)` (`[10.0, 99.5]`).
  - If an active WhatIf simulation exists, `compute_resilience` overlays `delta.resilience_delta`, `containment_delta`, and `recovery_delta` and sets `provenance = "SIMULATED"`.
- **Risk Matrix ([`risk_engine.py`](../backend/app/services/risk_engine.py)):** Populates 25 `1..5 × 1..5` cells from active structural blast/SPOF items, sensitive egress/undeclared crossings, and non-`MITIGATED` SQLite incidents (`CRITICAL: >=15`, `HIGH: >=10`, `MEDIUM: >=6`, `LOW: <6`).
- **Incidents ([`incident_service.py`](../backend/app/services/incident_service.py)):** `sync_structural_incidents` auto-marks `INVESTIGATING` incidents on quarantined nodes as `CONTAINED` (`resolved_at` stays `NULL`) and automatically reopens them to `INVESTIGATING` upon quarantine release if `resolved_at is None`. Manual `PATCH` updates set `resolved_at` (rejecting manual mutation of `source_type == 'whatif'` incidents with HTTP `400`).

---

## 7. Provenance Classifications & `ExplainableFinding` Structure

| Provenance | Meaning in NEXUS-AI | Sources |
|---|---|---|
| `OBSERVED` | Strictly backed by ingested `telemetry_events` SQLite records | `AttackPressureChart`, `Attacks Blocked`, `Mean Time to Contain` |
| `COMPUTED` | Deterministically calculated from workspace topology, metadata, and persisted states | `Graph Engine`, `ShadowLeak`, `Risk Matrix`, `Resilience Core` (baseline), `Defense Layers`, structural incidents |
| `SIMULATED` | Counterfactual WhatIf deltas and active scenario impact overlays | `WhatIf` response, stressed defense layers, overlaid `Resilience Core`, `SIM-*` markers |
| `NOT RUN` | Standby / unexecuted state or disconnected backend state | Idle WhatIf panel, unanalyzed snapshot placeholder, offline fallbacks |

Both `ShadowLeakVector.explanation` and `WhatIfSimulationResponse.explanation` conform to `ExplainableFinding`, exposing `finding_id`, `category`, `severity`, `evidence_strength` (`0.0..1.0`), `evidence_strength_label`, explicit `evidence_note`, `evidence_formula`, `data_at_risk`, `origin`, `affected_components`, `propagation_or_flow_path`, `trust_boundary_exit`, `evidence_items`, `reasoning` (6 structured items), `recommended_mitigations`, and `provenance`.

---

## 8. Implemented Capabilities vs. Actual Limitations

- **Static Metadata Scope:** Analysis depends on user- or seed-declared nodes, edges, `data_classification`, `trust_level`, `permissions`, and `metadata`. Missing or inaccurate edge classifications directly affect findings.
- **No Runtime Inspection or Prevention:** Does not monitor live LLM prompts, payloads, network packets, or block live tool invocations.
- **Vocabulary & Graph Cutoff Constraints:** Protection credits match specific tokens (`STORAGE_CONTROL_TOKENS`, `AGENT_CONTROL_TOKENS`, `EGRESS_CONTROL_TOKENS`, `CASCADE_MITIGATION_TOKENS`); path enumeration truncates at `cutoff <= 8` (`100` discovered / `50` returned; bridges capped at `24` with `cutoff=4`; WhatIf cascade capped at `max_hops = 5`).
- **Single-Node Persistence & Security Boundary:** Uses local single-file SQLite (`nexus.db`) without distributed replication, multi-user authentication, or RBAC (future Stage/production workstream).
- **5 Secondary Route Placeholders:** Beyond `/`, `/shadowleak`, `/whatif`, and `/reports`, the remaining 5 sidebar routes (`/topology`, `/adversarial`, `/risk-intelligence`, `/research-lab`, `/settings`) intentionally render `ModulePlaceholderPage`.

---

## 9. Request Validation, Payload Limits & Graph Complexity Protection (Stage 10B.2A)

FastAPI startup validates runtime limits via `settings.validate_runtime_config()` ([`config.py`](../backend/app/core/config.py)), ASGI body-size middleware (`RequestBodySizeLimitMiddleware` in [`main.py`](../backend/app/main.py)) rejects oversized payloads with HTTP `413`, and Pydantic schemas ([`architecture.py`](../backend/app/models/architecture.py), [`command_center.py`](../backend/app/models/command_center.py)) reject malformed/excessive structures with HTTP `422`:

| Setting Env Var | Default | Startup Validation Range | Enforcement Point |
|---|---:|---|---|
| `NEXUS_MAX_ARCH_NODES` | `128` | `1..2000` | `ArchitectureSchema.nodes` (`HTTP 422`) |
| `NEXUS_MAX_ARCH_EDGES` | `1024` | `0..20000` | `ArchitectureSchema.edges` (`HTTP 422`) |
| `NEXUS_MAX_ID_LENGTH` | `128` | `16..512` | Node/arch/query/request identifiers (`HTTP 422`, charset `^[A-Za-z0-9._:/-]+$` on node & arch IDs) |
| `NEXUS_MAX_NAME_LENGTH` | `160` | `16..512` | `ArchitectureSchema.name`, `ArchitectureNode.name` |
| `NEXUS_MAX_RELATIONSHIP_LENGTH` | `96` | `16..256` | `ArchitectureEdge.relationship` |
| `NEXUS_MAX_DESCRIPTION_LENGTH` | `1024` | `64..8192` | `ArchitectureSchema.description` |
| `NEXUS_MAX_NODE_PERMISSIONS` | `32` | `1..256` | `ArchitectureNode.permissions` count |
| `NEXUS_MAX_PERMISSION_LENGTH` | `128` | `8..512` | Each entry in `ArchitectureNode.permissions` |
| `NEXUS_MAX_METADATA_BYTES` | `4096` | `256..65536` | UTF-8 compact JSON size of `ArchitectureNode.metadata` |
| `NEXUS_MAX_METADATA_KEYS` | `32` | `1..256` | Total keys/elements across nested metadata |
| `NEXUS_MAX_METADATA_DEPTH` | `4` | `1..16` | Maximum nested object/array depth in metadata |
| `NEXUS_MAX_ARCH_BODY_BYTES` | `524288` | `4096..10485760` | ASGI limit for `/api/v1/architectures/{analyze,validate}` (`HTTP 413`) |
| `NEXUS_MAX_REQUEST_BODY_BYTES` | `1048576` | `4096..10485760` | Global ASGI request body limit (`HTTP 413`) |
| `NEXUS_GRAPH_PATH_CUTOFF` | `8` | `2..12` | `nx.all_simple_paths` cutoff in `identify_sensitive_data_flow_paths` |
| `NEXUS_GRAPH_BRIDGE_CUTOFF` | `4` | `2..8` | `nx.all_simple_paths` cutoff in `identify_read_exfil_bridges` |
| `NEXUS_GRAPH_MAX_PATH_INSPECTIONS` | `5000` | `100..100000` | Hard iteration ceiling across `nx.all_simple_paths` scans (`graph_engine.py`) |
| `NEXUS_WHATIF_MAX_HOPS` | `5` | `1..10` | Maximum cascade hop depth in `_compute_cascade_propagation` (`whatif_engine.py`) |

---

## 10. API Rate Limiting & Abuse Protection (Stage 10B.2B)

Rate limiting ([`rate_limit_service.py`](../backend/app/services/rate_limit_service.py), [`deps.py`](../backend/app/api/v1/deps.py)) uses configurable fixed-window policies backed by shared storage:

- **Shared Storage Backends:**
  - `sqlite` (default): Atomic `INSERT ... ON CONFLICT DO UPDATE ... RETURNING` counters in `rate_limit_buckets` ([`database.py`](../backend/app/db/database.py)) using isolated WAL-mode transactions so failed `401`/`429` calls still consume quota across multi-worker `uvicorn` processes.
  - `redis` (optional multi-instance horizontal scale): Atomic Lua `INCR` + `PEXPIRE` via `NEXUS_RATE_LIMIT_BACKEND=redis` and `NEXUS_REDIS_URL` (requires the optional `redis` Python package in multi-node production deployments).
  - `memory` (development-only): Rejected at startup whenever `NEXUS_ENV != 'development'`. Disabling rate limiting (`NEXUS_RATE_LIMIT_ENABLED=false`) or setting `NEXUS_RATE_LIMIT_FAIL_CLOSED=false` in production also fails closed at startup.
- **Policies & Identity Keying:**
  - `auth_login` (`NEXUS_RATE_LIMIT_LOGIN_MAX=10` / `60s`): `POST /auth/login` keyed by normalized client IP (`resolve_client_ip`, honoring `X-Forwarded-For` right-to-left only when the direct TCP peer matches `NEXUS_TRUSTED_PROXIES`).
  - `auth_sensitive` (`NEXUS_RATE_LIMIT_AUTH_SENSITIVE_MAX=15` / `60s`): `POST /auth/users`, `PATCH /auth/users/{id}`, password reset/change, and membership PUT/DELETE keyed by `user.id`.
  - `analysis` (`NEXUS_RATE_LIMIT_ANALYSIS_MAX=15` / `60s`): `POST /architectures/{analyze,validate}`, `POST /workspaces/{id}/analyze`, `POST /shadowleak/scan`, `POST /whatif/run` keyed by `user.id`.
  - `mutation` (`NEXUS_RATE_LIMIT_MUTATION_MAX=30` / `60s`): telemetry ingestion, node quarantine, incident/defense-layer `PATCH`, and `DELETE /whatif/active` keyed by `user.id`.
- **Responses:** Exceeding a policy returns `HTTP 429` with `Retry-After` and `X-RateLimit-*` headers; backend unavailability returns sanitized `HTTP 503` when fail-closed.

---

## 11. Production Security Configuration, Error Handling & Audit Logging (Stage 10B.2C)

- **Environment-Driven CORS ([`config.py`](../backend/app/core/config.py), [`main.py`](../backend/app/main.py)):** Production requires explicit `NEXUS_CORS_ORIGINS` (failing startup if omitted or containing `*`), restricts `NEXUS_CORS_ALLOW_METHODS` (`GET,POST,PUT,PATCH,DELETE,OPTIONS`) and `NEXUS_CORS_ALLOW_HEADERS` (`Authorization,Content-Type,X-Request-ID`), and exposes only `NEXUS_CORS_EXPOSE_HEADERS` (`X-Request-ID`, `X-RateLimit-*`, `Retry-After`).
- **OpenAPI / API Docs:** `/docs`, `/redoc`, and `/openapi.json` are enabled by default in `development` and disabled by default in `production` (`NEXUS_ENABLE_API_DOCS=true` acts as an explicit override for controlled internal environments).
- **Sanitized Errors & Correlation IDs ([`logging_utils.py`](../backend/app/core/logging_utils.py), [`main.py`](../backend/app/main.py)):** `RequestCorrelationMiddleware` assigns/validates `X-Request-ID` (`NEXUS_REQUEST_ID_HEADER`) on all requests and responses. Global handlers return `{detail, error_code, request_id}`, scrub `RequestValidationError` input/context values, and return generic `HTTP 500` responses without tracebacks, SQL, file paths, or secrets.
- **Structured Security Audit Logs:** Dedicated `nexus.security.audit` JSON logs (`NEXUS_LOG_LEVEL`, `NEXUS_LOG_FORMAT=json|text`) record login success/failure, logout, user creation/lifecycle, password changes/resets, membership updates, authorization denials, rate-limit rejections, and workspace mutations using opaque `actor_id` and `request_id` without logging credentials or tokens. Operational logs are standard stdout/collector streams (not WORM tamper-proof storage).



