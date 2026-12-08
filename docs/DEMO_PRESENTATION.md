# NEXUS-AI Technical Demonstration & Presentation Guide

This guide structures a **12–15 minute live technical walkthrough** of **NEXUS-AI**, grounded strictly in the implemented Stage 1–9 system (`frontend/`, `backend/`, `benchmark/`).

> **Key Framing Principle for Presenters:** Always state clearly what NEXUS-AI **is** (`COMPUTED` graph/structural intelligence + `SIMULATED` counterfactual failure modeling + `OBSERVED` telemetry aggregation) and what it **is not** (it does **not** perform runtime LLM prompt filtering, live payload DLP inspection, or exploit proof).

---

## 1. Pre-Demo Checklist

1. **Backend Running:**
   ```bash
   backend/.venv/bin/uvicorn app.main:app --app-dir backend --host 127.0.0.1 --port 8000
   ```
   Verify `GET /api/v1/health` returns `{"status": "ok", ...}` (Swagger UI available at `http://127.0.0.1:8000/docs`).
2. **Frontend Running:**
   ```bash
   cd frontend && npm run dev -- --host 127.0.0.1 --port 5173
   ```
   Open `http://127.0.0.1:5173/`.
3. **Clean Baseline Check:** Confirm `TopNav` shows `API ONLINE`, workspace is set to `Enterprise Copilot Mesh` (`ws-enterprise-mesh`), and no active WhatIf simulation overlay is left active from prior testing.

---

## 2. Suggested 12-Minute Presentation Flow

| Timing | Topic | Screen / Route | What to Show & Explain |
|---|---|---|---|
| **0:00 – 1:30** | **1. Overview & Provenance** | `/` (`TopNav` + `CommandShell`) | Point out the global provenance strip (`OBSERVED TELEMETRY`, `COMPUTED INTELLIGENCE`, `SIMULATED WHATIF`), KPI strip provenance tags, and live API indicator. Emphasize that telemetry numbers strictly reflect real SQLite `telemetry_events` rows—zero synthetic/mock noise. |
| **1:30 – 3:00** | **2. Architecture & Workspace Isolation** | `/` (`TopNav` workspace selector + `AgentTopologyPanel`) | Switch between `Enterprise Copilot Mesh`, `FinOps Autonomous Swarm`, and `Customer RAG Pipeline`. Highlight React Flow trust-boundary groups (`TZ-01`..`TZ-03`), custom node roles (`orchestrator`, `agent`, `llm`, `database`, `vector_database`, `memory`, `external_tool`), and workspace-scoped API calls. |
| **3:00 – 4:30** | **3. Security Posture, Quarantine & Resilience** | `/` (`TopologyInspector`, `ResilienceCore`, `RiskMatrixPanel`) | Select an agent or external connector in the topology, click **Quarantine**, and point out immediate persistence: severed edges on the effective NetworkX graph, updated `Resilience Core`, `5×5 Risk Matrix`, and auto-contained node incidents (`IncidentStreamPanel`). Release the node to show dynamic recovery. |
| **4:30 – 6:30** | **4–5. ShadowLeak & Explainable Findings** | `/shadowleak` (or Overview `ShadowLeakPanel`) | Trigger **Run Scan** (`POST /shadowleak/scan`). Open a vector showing `read_then_exfiltrate` or direct external egress. Walk through: category/severity (`CRITICAL`/`HIGH`), `data_at_risk`, origin, differentiated node-role path diagram, `trust_boundary_exit`, deterministic `evidence_strength` formula + explicit `"not a statistical probability"` note, `6`-part reasoning trace, and mitigation advice. |
| **6:30 – 8:30** | **6–7. WhatIf Counterfactuals, Stress & Mitigations** | `/whatif` (or Overview `WhatIfPanel`) | Launch a counterfactual scenario (e.g., `WHATIF-MP-03` Memory Poisoning or `WHATIF-SL-01` Egress Breach). Highlight: baseline vs. counterfactual resilience bars, multi-hop non-additive cascade propagation (`max` path rule bounded `<= 92.0` per hop), per-layer defense stress (`DL-01..DL-04`), and ranked counterfactual mitigations (`Quarantine`, `Egress DLP`, hub isolation). Then click **Clear Simulation** and confirm exact baseline recovery (`0` residual `SIM-*` markers). |
| **8:30 – 9:45** | **8. Reporting & PDF Export** | `/reports` | Show all 6 provenance-separated dossier sections (Posture, Resilience, Defense Layers, Observed Telemetry, ShadowLeak, WhatIf). Demonstrate **Export JSON** and print-ready **Export PDF** (`@media print` layout). Note that the 5 secondary sidebar items (`/topology`, `/adversarial`, `/risk-intelligence`, `/research-lab`, `/settings`) remain intentional placeholders. |
| **9:45 – 11:30** | **9. Benchmark Methodology & Stage 9C Results** | Terminal / [`docs/EVALUATION_AND_BENCHMARKS.md`](EVALUATION_AND_BENCHMARKS.md) | Present key empirical numbers from [`benchmark/results.json`](../benchmark/results.json): **E1** (`1.00` architecture-level P/R across 22 binary cases; transparent raw `0.4118` vs adjudicated `0.5000` raw-alert / `0.9412` deduplicated unique-exposure precision, 3 ambiguous cases reported separately); **E2** (`8/16` monotonic + 8 honest counterexamples); **E3** (`0.0` repeatability variance & `0.0` clear error); **E4** (`11.0`/`23.0`/`26.0` pp + `9.0` pp scoped counterexample below `10` pp exploratory bar, `100%` ranking stability); **E5** (`5.09 ms -> 98.86 ms` sparse, `6.85 ms -> 149.16 ms` denser median up to 64 nodes). |
| **11:30 – 12:30** | **10. Limitations & Future Work** | [`research/LIMITATIONS_AND_FUTURE_WORK.md`](../research/LIMITATIONS_AND_FUTURE_WORK.md) | Summarize core limits: dependence on declared JSON metadata/permissions, permission token matching, bounded graph cutoffs (`cutoff=8`/`4`, `max_hops=5`), synthetic benchmark scope, and future work (IaC ingestion, OpenTelemetry runtime correlation, external red-team dataset calibration). |

---

## 3. Core Visual Narratives by Topic

### 1. NEXUS-AI Overview
- Unifies multi-agent security around a single **effective directed graph model** $G = (V, E)$ persisted in SQLite (`8` tables, foreign keys ON, WAL mode).
- Eliminates dashboard ambiguity by tagging every panel card as `OBSERVED`, `COMPUTED`, `SIMULATED`, or `NOT RUN`.

### 2. ShadowLeak Structural Exposure Analysis
- Solves a structural blind spot in directed graphs: when an architecture models DB queries as `agent -> database`, pure source-to-sink traversals miss the exfiltration pair `database <-> agent -> external_tool`.
- `identify_read_exfil_bridges` pairs sensitive reads with downstream egress paths, `_evaluate_localized_controls` prevents global credit leakage across hops, and `_suppress_redundant_prefixes` trims internal relay prefixes.

### 3. Explainable Findings & Evidence Provenance
- Both ShadowLeak and WhatIf emit unified `ExplainableFinding` schemas with deterministic formula transparency (`evidence_strength`, `evidence_formula`, and `6` numbered reasoning items).
- `evidence_strength` intentionally measures **specification richness** (classification, boundary signal, store/egress metadata, permission declaration coverage), explicitly warning users it is **not** a breach likelihood probability.

### 4. WhatIf Counterfactual Simulation & Mitigation Ranking
- Degrades compromised node trust and injects scenario-specific bypass/exfil/poisoning links strictly when the target is unquarantined.
- Uses breadth-first **non-additive max-path attenuation** (`max_hops = 5`) so converging diamond DAGs never overcount impact above a single hop's maximum transfer (`<= 92.0`).
- Ranks candidate mitigations by actually cloning the effective topology and re-running structural + ShadowLeak + resilience evaluation (`delta_resilience + 0.5 * delta_exposure_reduction`).

---

## 4. Technical Defense Q&A Preparation

**Q1: Does ShadowLeak detect actual runtime prompt injections or block live data leaks?**  
**A:** No. ShadowLeak inspects static declared architecture JSON (`ArchitectureSchema`) using NetworkX. It identifies *structural exposure pathways* (`COMPUTED`)—where sensitive classifications could reach external/low-trust components given declared trust tiers and missing permission tokens—not live HTTP payloads or model outputs. Live observations only enter through `POST /api/v1/telemetry/events` (`OBSERVED`).

**Q2: Why did raw finding-level Precision in Experiment E1 measure `0.4118` when architecture-level Precision was `1.0000`?**  
**A:** Because `identify_sensitive_data_flow_paths` emits all direct sensitive 2-node edges (even when an end-to-end multi-hop path already covers them) and `_suppress_redundant_prefixes` only suppresses internal relay prefixes—not external trailing suffixes or cyclic multi-entry unrollings. Manual adjudication of all `20` extra flagged paths showed `15` are redundant duplicate paths, `2` are valid additional read-then-exfiltrate bridges missed in initial labels, `2` are ambiguous internal storage reads, and `1` (`ag -> llm`) is a genuine false positive. Even after adjudication, we explicitly report conservative raw-alert precision (`0.5000`) alongside deduplicated unique-exposure precision (`0.9412`) because duplicates still produce alert noise in the unmodified engine.

**Q3: Why wasn't Hypothesis H2 (metadata monotonicity) supported?**  
**A:** By design, single-variable metadata changes interact with realistic non-linear rules: resolving an *undeclared* trust crossing (`trust_boundary_crossing=True` on differing trust tiers) eliminates an undeclared-drift penalty (`exposure -1.1%`, `resilience +0.6%`); shared token branches (`allowlist` and `egress_dlp` share ShadowLeak's `+5.5` branch) cause `0.0%` ShadowLeak deltas when one control remains; internal non-egress caps (`<= 36.0`) and `top-8` averaging create plateaus or sign shifts when low-risk paths are pruned (`api` quarantine).

**Q4: Why did hop-level cascade attenuation for scoped permissions only reach `9.0` percentage points when Stage 9B set an exploratory `10.0` pp threshold?**  
**A:** On a `secret` boundary crossing, raw transfer is `0.85 + 0.10 = 0.95`, which `_compute_cascade_propagation` upper-clamps to `0.92` (`92.0`) when unguarded. Applying a `-0.12` scoped-permission reduction before clamping yields `0.95 - 0.12 = 0.83` (`83.0`), producing `92.0 - 83.0 = 9.0` pp (`< 10.0` pp). Stage 9B explicitly framed `10` pp as an exploratory benchmark threshold rather than a guaranteed invariant, so we report `9.0` pp transparently.

**Q5: How do you guarantee WhatIf simulations don't corrupt workspace baselines or inflate metrics on repeated runs?**  
**A:** Before every WhatIf run (`run_whatif_simulation`), any prior active simulation is deactivated and all `source_type = 'whatif'` incidents are deleted, so the simulation always diffs against the unsimulated effective topology. Verified in Experiment E3 across 5 back-to-back runs: variance across all deltas was `0.0`, active simulated incidents remained `1`, and `clear_whatif_simulation` restored baseline resilience (`67.3%`) and all 4 defense layers with `0.0` error and `0` residual incidents.

**Q6: Do `8..64`-node sub-second benchmarks (`<= 151.78 ms` max at `64` denser nodes) generalize to arbitrary dense enterprise graphs?**  
**A:** Not unconditionally. Latency stays bounded under `160 ms` because of explicit backend cutoffs (`cutoff <= 8` / `100` discovered / `50` returned sensitive paths, `cutoff=4` / `24` bridges, `max_hops=5` cascade BFS) and E5's forward-ordered lookahead `<= 3` denser mesh construction. Exhaustive simple-path search on dense cyclic graphs lacking sensitive labels until long hops could still degrade latency—a concrete target for future optimization.
