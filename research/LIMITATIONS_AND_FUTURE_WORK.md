# NEXUS-AI Limitations & Future Work

This document records the concrete engineering and scientific boundaries of the Stage 1–8 NEXUS-AI implementation alongside potential future extensions.

---

## 1. Current Technical & Scientific Limitations

### 1.1 Structural Analysis vs. Runtime Monitoring & Payload Inspection
- **No Runtime Interception:** `graph_engine.py`, `shadowleak_engine.py`, and `whatif_engine.py` inspect static validated `ArchitectureSchema` JSON specifications (`nodes`, `edges`, `permissions`, `metadata`). NEXUS-AI does **not** parse LLM prompts, inspect live tool inputs/outputs, intercept HTTP webhooks, or enforce inline Data Loss Prevention (DLP).
- **No Proof of Actual Exfiltration or Exploitation:** `ShadowLeakScanResponse` reports *structural exposure paths* where sensitive data classifications could reach low-trust or external sinks given declared edges. Similarly, `WhatIfSimulationResponse` models *hypothetical counterfactual deltas* (`SIMULATED`). Observed runtime incidents occur only when external monitors ingest records into `POST /telemetry/events` (`OBSERVED`).

### 1.2 Dependence on Declared Architecture Metadata & Vocabulary Sensitivity
- **Metadata Completeness Risk:** Findings rely directly on accurate `data_classification`, `trust_level`, `trust_boundary_crossing`, `metadata` (`contains_pii`, `encryption_at_rest`, `sandbox`, `external_ingestion`, `egress`), and `permissions`. Unlabeled `secret`/`pii` edges or missing egress tags cause false negatives; overly broad `pii` tags on inbound API edges can elevate scores unless recognized by directionality heuristics.
- **Keyword/Token Coupling:** Localized defense scoring in `shadowleak_engine.py`, `defense_service.py`, and `whatif_engine.py` matches specific permission tokens (`STORAGE_CONTROL_TOKENS`, `EGRESS_CONTROL_TOKENS`, `AGENT_CONTROL_TOKENS`, `CASCADE_MITIGATION_TOKENS`). Real enterprise policies using non-matching custom permission naming conventions will not receive automatic mitigation credit without mapping rules.

### 1.3 Graph Traversal Cutoffs & Scoring Approximations
- **Bounded Path Search:** `identify_sensitive_data_flow_paths` caps path length at `cutoff = min(max(|V|, 2), 8)` with `100` discovered / top `50` returned; `identify_read_exfil_bridges` limits egress tails to `cutoff = 4` (`24` bridges max); `_compute_cascade_propagation` stops at `max_hops = 5` and prunes propagated scores `< 10.0`. Ultra-deep (>8-hop) exfiltration chains or >5-hop cascades are intentionally bounded out.
- **Heuristic Weight Calibration:** Numerical scoring constants (`CLASSIFICATION_BASE_RISK`, `CASCADE_CLASSIFICATION_WEIGHT`, `resilience_engine.py` formula coefficients `0.28`/`0.38`/`0.34`, and evidence-strength weights) are deterministic engineering heuristics rather than parameters fit to empirical breach telemetry.
- **Simulated Defense Effectiveness:** Per-layer defense stress (`_compute_defense_layer_stresses`) and resilience telemetry blends (`(block_rate - 0.8) * 15.0`) represent structured posture models, not empirically calibrated incident survival curves.

### 1.4 Evaluation & Dataset Boundaries
- **Synthetic Benchmark Fixtures Only:** The 3 seeded workspaces (`sample_systems/*.json`) and Stage 7 test fixtures (`test_stage7_intelligence_benchmarks.py`) are synthetic benchmark graphs authored inside this repository. There is **no** validation yet against independent production incident postmortems or third-party enterprise topology corpora.
- **Boundary Ambiguity:** Stage 7's 6 fixtures demonstrated `1.00` precision/recall on distinct hazardous vs. hardened extremes; partial-control edge cases require explicit expansion in Stage 9C (`benchmark/`) before drawing broader classification generalizations.

### 1.5 Platform, Persistence & Security Constraints
- **Single-Node SQLite Persistence:** Persisted state (`backend/data/nexus.db`) runs on local single-file SQLite (`WAL` mode) without horizontal replication, multi-region failover, or concurrent high-throughput write clustering.
- **No Authentication / Authorization (RBAC):** FastAPI endpoints isolate workspace data by `workspace_id` path scoping (`404` on foreign resources), but do not enforce JWT/OAuth identity, role-based access control, API rate limiting, or multi-tenant cryptographic isolation.
- **Unimplemented Secondary UI Views:** While `/`, `/shadowleak`, `/whatif`, and `/reports` are live, 5 sidebar routes (`/topology`, `/adversarial`, `/risk-intelligence`, `/research-lab`, `/settings`) render `ModulePlaceholderPage`.

---

## 2. Potential Future Work (Post-Stage 9 Roadmap)

1. **Automated Architecture Discovery & Policy Normalization:** Ingest Kubernetes/service-mesh/Terraform/LangGraph manifests and map vendor-specific IAM policies into canonical control capabilities rather than relying on substring permission tokens.
2. **Hybrid Structural + Runtime Telemetry Correlation:** Connect live OpenTelemetry/AI-gateway DLP logs (`OBSERVED`) directly onto traversed edges $(u, v) \in E$ to highlight discrepancies between declared topology and observed runtime calls.
3. **Empirical Weight Calibration & External Benchmark Validation:** Calibrate ShadowLeak and WhatIf transfer weights against public agentic red-team suites (e.g., *InjecAgent* / *ToolEmu* derived execution traces) and real incident taxonomies.
4. **Enterprise Auth, Multi-Tenant DB & Interactive Remediation Exports:** Add OIDC/RBAC middleware, PostgreSQL backend adapter alongside SQLite, and standalone WhatIf scenario extraction / IaC guardrail diff generation.
