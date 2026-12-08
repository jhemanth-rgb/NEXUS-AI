# NEXUS-AI Experimental Evaluation & Benchmark Report

This report presents the empirical Stage 9C evaluation of the unmodified Stage 1–8 **NEXUS-AI** backend engines (`graph_engine.py`, `shadowleak_engine.py`, `whatif_engine.py`, `defense_service.py`, `resilience_engine.py`), executed reproducibly by [`benchmark/run_benchmarks.py`](../benchmark/run_benchmarks.py) against synthetic and reference fixtures in [`benchmark/fixtures.py`](../benchmark/fixtures.py). All reported measurements match the machine-generated output in [`benchmark/results.json`](../benchmark/results.json).

> **Scope & Validity Boundary:** All experiments measure **deterministic structural graph analysis (`COMPUTED`)** and **counterfactual simulation (`SIMULATED`)** on authored synthetic topologies and reference workspace specifications. Successful synthetic benchmark scores do **not** establish real-world breach detection accuracy, production DLP enforcement effectiveness, or runtime exploitation prevention.

---

## 1. Research Objectives & Evaluation Questions

Following [`research/RESEARCH_METHODOLOGY.md`](../research/RESEARCH_METHODOLOGY.md), Stage 9C/9D evaluates how structural privacy exposure analysis and deterministic counterfactual failure simulation behave across five empirical questions:

| ID | Evaluation Question | Experiment | Formal Hypothesis |
|---|---|---|---|
| **RQ1** | Can localized control evaluation + read-then-exfiltrate bridge tracing distinguish hazardous external exposure from hardened internal storage paths? | **E1** | **H1** |
| **RQ2** | How predictably do structural exposure and resilience respond to trust-boundary and permission mutations? | **E2** | **H2** *(testable, not assumed universal)* |
| **RQ3** | Does non-additive max-path WhatIf propagation prevent converging-path inflation and isolate baseline state across runs? | **E3** | **H3** |
| **RQ4** | How do sandbox and permission controls affect counterfactual cascade attenuation and mitigation ranking stability? | **E4** | **H4** *(exploratory `>= 10.0` pp threshold)* |
| **RQ5** | How does execution runtime scale with node count and cross-link density? | **E5** | **H5** |

---

## 2. Benchmark Environment & Reproducibility Setup

Recorded directly in [`benchmark/results.json`](../benchmark/results.json):

- **Timestamp (UTC):** `2026-12-08T05:37:59.149440+00:00` (`schema_version: "stage9c.v1"`)
- **Python Runtime:** `3.14.2`
- **Host Platform:** `macOS-27.2.1-arm64-arm-64bit-Mach-O` (`Darwin`, `arm64`, `cpu_count: 10`)
- **Core Libraries:** NetworkX `3.7`, Pydantic `2.14.4`, SQLite `3.50.4`
- **Database Isolation:** Every SQLite-backed experiment creates an ephemeral directory via `tempfile.TemporaryDirectory()`, initializes schema + workspace seeds there, and leaves `backend/data/nexus.db` and `sample_systems/*.json` untouched.
- **Stochasticity:** Zero (`random` is never used; repeated E1–E4 runs are bit-for-bit identical).

---

## 3. Fixture Design & Ground-Truth Assumptions

[`benchmark/fixtures.py`](../benchmark/fixtures.py) constructs deterministic `ArchitectureSchema` suites grounded explicitly in declared component roles, `trust_level`, `data_classification`, `permissions`, `metadata`, and `apply_quarantine_isolation`:

1. **E1 Classification Suite (`25` fixtures across `10` classes):**
   - Hazardous direct flows (`3`), read-then-exfiltrate bridges (`3`), unsafe external sinks (`2`), hardened internal pipelines (`3`), safe encrypted flows (`2`), partial-control boundary cases (`4` — `1` clearly hazardous encrypted-DB raw-webhook bridge + `3` explicitly labelled `ambiguous`), trust-boundary variations (`2`), quarantined components (`2`), cyclic graphs (`2`), and converging/diverging DAGs (`2`).
   - **Ground-truth rule:** Non-ambiguous `hazardous` fixtures require either unguarded `confidential`/`pii`/`secret` paths reaching external/low-trust sinks or unmitigated `read_then_exfiltrate` bridges (`expected_hazardous_paths`). `ambiguous` fixtures (borderline partial-control cases such as allowlist without DLP on confidential egress, encrypted internal DB without storage perms, or masked-DB bridges carrying `internal` outbound edges) are isolated outside binary metrics rather than forced into safe/hazardous labels.
2. **E2 Single-Variable Mutation Suite (`16` mutations):** Applies controlled perturbations to trust boundaries, trust levels, allowlist metadata/permissions, egress DLP, encryption at rest, and quarantine state across two baseline topologies (`egress_pipeline` and `internal_pipeline`).
3. **E3 WhatIf Suite (`4` synthetic topologies + `3` seeded workspaces in temp DB):** Evaluates all primary scenarios (`egress_breach`, `privilege_escalation`, `memory_poisoning`), `compromise` fallback (`db_only_compromise`), a 6-hop chain (`deep_chain_6hop`), a converging diamond (`diamond_dag`), target quarantine, 5× repeatability, and `clear_whatif_simulation` recovery.
4. **E4 Defense & Attenuation Suite:** Uses `e4-hop-attenuation-bench` (parallel Hop-1 `unguarded`, `sandbox`-only, `policy`-only, and `sandbox + policy` branches plus Hop-2 DB targets) and `multi_tier_mesh`.
5. **E5 Scaling Suite (`10` graphs):** Node sizes `{8, 16, 28, 48, 64}` under `sparse` (`8..108` edges) and `denser` (`11..231` edges, forward lookahead `<= 3` cross-tier links to prevent uncontrolled simple-path exponential blowup).

---

## 4. Experiment E1 — ShadowLeak Classification & False-Positive Adjudication

### 4.1 Architecture-Level Classification Metrics (`n = 22` binary fixtures)

Evaluating whether `scan.flagged_count > 0` matches the binary ground truth on the 22 non-ambiguous fixtures (`13` hazardous, `9` safe):

| Metric | Value | Confusion Matrix | Predicted `FLAGGED` | Predicted Not `FLAGGED` |
|---|---:|---|---:|---:|
| **True Positives (TP)** | `13` | **Actual Hazardous (`13`)** | `13` | `0` |
| **False Positives (FP)** | `0` | **Actual Safe (`9`)** | `0` | `9` |
| **True Negatives (TN)** | `9` | | | |
| **False Negatives (FN)** | `0` | | | |
| **Precision / Recall / F1** | `1.0000 / 1.0000 / 1.0000` | | | |
| **False-Positive Rate / Accuracy** | `0.0000 / 1.0000` | | | |

---

### 4.2 Three Distinct Finding-Level Evaluation Views

At the individual path/vector level, every returned vector is compared against each binary fixture's declared `expected_hazardous_paths`. To maintain full scientific transparency, **three distinct views** are preserved separately:

1. **View A — Original Strict Path-Level Matching (`FP = 20`, Unchanged):**
   - Counts *every* `FLAGGED` vector path not strictly present in the fixture's `expected_hazardous_paths` tuple as `FP`, and every returned non-flagged vector not in `expected_hazardous_paths` as `TN`.
   - **`TP = 14`, `FP = 20`, `TN = 22`, `FN = 0`** (`total_evaluated = 56`):
     - **Precision:** `0.4118` | **Recall:** `1.0000` | **F1:** `0.5833` | **FPR:** `0.4762` | **Accuracy:** `0.6429`.
2. **View B — Adjudicated Deduplicated Unique-Exposure View:**
   - Manually adjudicates all `20` unmatched flagged paths into 4 explicit classes without altering engine behavior: excludes Category 2 redundant duplicate paths (`15`), excludes Category 4 ambiguous internal storage findings (`2`, reported separately), reclassifies Category 3 missed valid bridges into `TP` (`+2`), and retains Category 1 genuine FPs (`1`).
   - **`TP = 16`, `FP = 1`, `TN = 22`, `FN = 0`** (`total_evaluated = 39`, with `15` redundant duplicates and `2` ambiguous findings excluded separately):
     - **Precision:** `0.9412` | **Recall:** `1.0000` | **F1:** `0.9697` | **FPR:** `0.0435` | **Accuracy:** `0.9744`.
   - *Caution:* View B measures distinct hazard identification *only if duplicate alerts and ambiguous storage reads were deduplicated/triaged*. It must **not** be presented as ShadowLeak's raw out-of-the-box finding precision.
3. **View C — Conservative Raw-Alert Burden View:**
   - Because duplicate suffix and cyclic unrolling findings **do generate real UI/operator alert volume** in the unmodified engine (`max 8 vectors/scan`), View C keeps **both** Category 1 (`1` genuine FP) **and** Category 2 (`15` redundant alerts) in `FP`, moves Category 3 (`2` valid bridges) to `TP`, and excludes Category 4 (`2` ambiguous findings) separately.
   - **`TP = 16`, `FP = 16`, `TN = 22`, `FN = 0`** (`total_evaluated = 54`, `2` ambiguous excluded):
     - **Precision:** `0.5000` | **Recall:** `1.0000` | **F1:** `0.6667` | **FPR:** `0.4211` | **Accuracy:** `0.7037`.

---

### 4.3 Complete 20-Case False-Positive Adjudication

Summary counts across all `20` strict unmatched paths:
- **Category 1 (Genuine false positive):** `1`
- **Category 2 (Redundant/duplicate finding):** `15` (`13` contiguous suffix duplicates + `2` cyclic entry-unrolling duplicates)
- **Category 3 (Valid additional structural finding missing from original labels):** `2`
- **Category 4 (Ambiguous finding requiring manual adjudication):** `2`

| # | Fixture ID | Flagged Path | Original Expected Paths | Adjudication | Reason & Source-Code Mechanism |
|---:|---|---|---|---|---|
| 1 | `fx-e1-01` | `ag -> ext` (`80.0%`) | `orch -> ag -> ext` | **2. Redundant/duplicate** | Direct-edge fallback ([graph_engine.py#L260-L264](../backend/app/services/graph_engine.py#L260-L264)) emits trailing 2-node suffix; `_suppress_redundant_prefixes` ([shadowleak_engine.py#L270](../backend/app/services/shadowleak_engine.py#L270)) skips `reaches_external=True` paths. |
| 2 | `fx-e1-02` | `ag -> ext` (`70.0%`) | `api -> ag -> ext` | **2. Redundant/duplicate** | Trailing 2-node suffix of `api -> ag -> ext` (`graph_engine.py#L260-L264` + `shadowleak_engine.py#L270`). |
| 3 | `fx-e1-03` | `llm -> ext` (`58.0%`) | `orch -> llm -> ext` | **2. Redundant/duplicate** | Trailing 2-node suffix of `orch -> llm -> ext` (`graph_engine.py#L260-L264`). |
| 4 | `fx-e1-04` | `ag -> db` (`42.0%`) | `db -> ag -> ext` | **4. Ambiguous finding** | Internal read (`reaches_external=False`, `unprotected_hops=0`) hits exact `42.0` `FLAGGED` threshold ([shadowleak_engine.py#L209](../backend/app/services/shadowleak_engine.py#L209)) via PII `32.0` + upward `boundary_penalty` `10.0` ([shadowleak_engine.py#L380](../backend/app/services/shadowleak_engine.py#L380)); sink DB checks ([shadowleak_engine.py#L148-L156](../backend/app/services/shadowleak_engine.py#L148-L156)) emit 0 gap entries when DB is sink, while DB genuinely lacks encryption/scoping. |
| 5 | `fx-e1-04` | `ag -> ext` (`58.0%`) | `db -> ag -> ext` | **2. Redundant/duplicate** | Outbound suffix of bridge `db -> ag -> ext` (`shadowleak_engine.py#L304-L356` + `graph_engine.py#L260-L264`). |
| 6 | `fx-e1-05` | `ag -> ext` (`65.5%`) | `vec -> ag -> ext` | **2. Redundant/duplicate** | Outbound suffix of bridge `vec -> ag -> ext` (`graph_engine.py#L260-L264`). |
| 7 | `fx-e1-06` | `ag -> ext` (`58.0%`) | `mem -> llm -> ag -> ext` | **2. Redundant/duplicate** | Trailing 2-node suffix of bridge `mem -> llm -> ag -> ext` (`graph_engine.py#L260-L264`). |
| 8 | `fx-e1-06` | `llm -> ag -> ext` (`68.5%`) | `mem -> llm -> ag -> ext` | **2. Redundant/duplicate** | Contiguous 3-node suffix of bridge `mem -> llm -> ag -> ext`; `llm` has `in_degree == 0`, so `graph_engine.py#L196` traces it again alongside Pattern-1 bridge (`graph_engine.py#L304-L344`). |
| 9 | `fx-e1-06` | `llm -> mem` (`42.0%`) | `mem -> llm -> ag -> ext` | **4. Ambiguous finding** | Internal non-egress `llm -> mem` read (`unprotected_hops=0`) hits `42.0` (`FLAGGED`) via PII `32.0` + upward `boundary_penalty` `10.0` (`shadowleak_engine.py#L380`, `#L209`); `mem` genuinely lacks encryption/isolation. |
| 10 | `fx-e1-07` | `ag -> api-out` (`81.0%`) | `orch -> ag -> api-out` | **2. Redundant/duplicate** | Trailing 2-node suffix of `orch -> ag -> api-out` (`graph_engine.py#L260-L264`). |
| 11 | `fx-e1-08` | `db -> orch -> sink` (`69.5%`) | `orch -> sink` | **3. Valid additional** | Real `read_then_exfiltrate` bridge omitted from original fixture label: `orch` reads PII from `db` (`contains_pii=True`) and reaches untrusted `sink` lacking DLP/allowlist (`graph_engine.identify_read_exfil_bridges`, [graph_engine.py#L304-L356](../backend/app/services/graph_engine.py#L304-L356)). |
| 12 | `fx-e1-17` | `ag -> ext` (`70.0%`) | `db -> ag -> ext` | **2. Redundant/duplicate** | Trailing 2-node suffix of bridge `db -> ag -> ext` (`graph_engine.py#L260-L264`). |
| 13 | `fx-e1-18` | `ag -> ext` (`83.5%`) | `orch -> ag -> ext` | **2. Redundant/duplicate** | Trailing 2-node suffix of `orch -> ag -> ext` (`graph_engine.py#L260-L264`). |
| 14 | `fx-e1-22` | `ag -> llm` (`42.0%`) | `ag -> ext` | **1. Genuine FP** | Internal upward compute edge (`agent[medium] -> llm[high]`, `reaches_external=False`, `unprotected_hops=0`) emitted by `graph_engine.py#L260-L264`; lacks `ingress_context`/storage credit and trips `>= 42.0` (`FLAGGED`) purely from upward `boundary_penalty=+10.0` (`shadowleak_engine.py#L380`). |
| 15 | `fx-e1-22` | `llm -> orch -> ag -> ext` (`84.5%`) | `ag -> ext` | **2. Redundant/duplicate** | Cyclic entry-unrolling duplicate: cycle `orch -> ag -> llm -> orch` has no `in_degree == 0` entry nodes, triggering `source_candidates = list(graph.nodes)` ([graph_engine.py#L197](../backend/app/services/graph_engine.py#L197)). |
| 16 | `fx-e1-22` | `orch -> ag -> ext` (`81.0%`) | `ag -> ext` | **2. Redundant/duplicate** | Cyclic entry-unrolling duplicate of `ag -> ext` via `graph_engine.py#L197`. |
| 17 | `fx-e1-24` | `branch-a -> ext` (`80.0%`) | `orch -> branch-a -> ext`, `orch -> branch-b -> ext` | **2. Redundant/duplicate** | Trailing 2-node suffix of `orch -> branch-a -> ext` (`graph_engine.py#L260-L264`). |
| 18 | `fx-e1-24` | `branch-b -> ext` (`80.0%`) | `orch -> branch-a -> ext`, `orch -> branch-b -> ext` | **2. Redundant/duplicate** | Trailing 2-node suffix of `orch -> branch-b -> ext` (`graph_engine.py#L260-L264`). |
| 19 | `fx-e1-25` | `ag -> ext` (`70.0%`) | `orch -> ag -> ext` | **2. Redundant/duplicate** | Trailing 2-node suffix of `orch -> ag -> ext` (`graph_engine.py#L260-L264`). |
| 20 | `fx-e1-25` | `db -> orch -> ag -> ext` (`75.5%`) | `orch -> ag -> ext` | **3. Valid additional** | Real `read_then_exfiltrate` bridge omitted from initial label: `orch` reads `db` (`contains_pii=True`) and routes `orch -> ag -> ext` with no egress DLP/allowlist (`graph_engine.py#L304-L356`). |

### 4.4 Ambiguous Boundary Fixtures Reported Separately (`n = 3`)

- **`fx-e1-14-ambig-allowlist-no-dlp-confidential`:** `FLAGGED` (`2` vectors, `49.4%` overall exposure) — partner webhook has `allowlist_only` + `signed` + sandboxed agent, flagged solely because `egress_dlp` permission token is absent.
- **`fx-e1-15-ambig-internal-pii-encrypted-no-perms`:** Not `FLAGGED` (`0` flagged vectors, `37.1%` exposure) — internal encrypted PII DB without `read_only`/`tokenized` permissions remains `GUARDED` below `42.0`.
- **`fx-e1-16-ambig-bridge-masked-db-internal-out`:** `FLAGGED` (`1` vector `db -> ag -> ext` at `60.0%`, `52.9%` overall exposure) — `read_then_exfiltrate` bridge inherits `pii` sensitivity from `contains_pii=True` DB even when outbound edge carries `internal` and DB is masked/encrypted.

### 4.5 ExplainableFinding Contract Verification
- `62 / 62` returned E1 vectors satisfied every schema invariant (`provenance == "COMPUTED"`, `evidence_strength` in `[0.0, 1.0]`, explicit `evidence_formula`, `"not a statistical probability"` caveat in `evidence_note`, `6` structured reasoning lines, `>= 1` mitigation).

---

## 5. Experiment E2 — Metadata Sensitivity & Counterexamples

Across `16` single-variable controlled mutations spanning trust boundaries, trust levels, allowlists, egress DLP, encryption metadata, and quarantine state:
- **Naive strict monotonicity held:** `8 / 16`
- **Counterexamples documented:** `8 / 16`

| Counterexample ID | Mutation | Measured Deltas (`exp` / `flag` / `unprot` / `res`) | Root Cause in Implementation |
|---|---|---|---|
| `e2-tb-declare-existing-drop` | Set `trust_boundary_crossing=True` (from `False`) on `orch(privileged)->ag(medium)` | `-1.1%` / `-1` / `-3` / `+0.6%` | Undeclared trust mismatch incurs `undeclared trust crossing` penalty in `unprotected_hops` (`+3.5`) and `defense_service` (`DL-01/DL-02`). Declaring the boundary removes the drift penalty. |
| `e2-tb-peer-zone-crossing` | Toggle `trust_boundary_crossing` `False->True` on `orch(high)->ag(high)` | `0.0%` / `0` / `0` / `0.0%` | Internal non-egress paths with `mitigation_credit >= 10.0` are capped at `<= 36.0` (`shadowleak_engine.py#L402-L403`), flattening boundary delta. |
| `e2-tl-ext-privileged-to-high` | Degrade `ext.trust_level` `privileged->high` | `-0.5%` / `0` / `0` / `0.0%` | `ext` qualifies as `reaches_external=True` regardless of trust tier; `trust_drop_penalty = min(14.0, trust_drop * 4.5)` and top-8 vector mean shifts create non-monotonic steps. |
| `e2-tl-ext-high-to-medium` | Degrade `ext.trust_level` `high->medium` | `+0.4%` / `0` / `0` / `0.0%` | Same clamping/top-8 averaging leaves `resilience_score` unchanged (`0.0%`). |
| `e2-tl-ext-medium-to-low` | Degrade `ext.trust_level` `medium->low` | `-1.1%` / `0` / `0` / `+0.2%` | Intermediate bridge/vector rank reordering across `ext` shifts top-8 vector mean slightly downward (`-1.1%`). |
| `e2-al-remove-allowlist-with-dlp-on` | Remove `webhook:allowlist_only` while `egress_dlp:enforce` stays on | `0.0%` / `0` / `0` / `-0.9%` | Both tokens match the shared `EGRESS_CONTROL_TOKENS` `+5.5` credit branch (`shadowleak_engine.py#L141`), so ShadowLeak stays `0.0%`, while `defense_service` drops `DL-04`/`DL-02` effectiveness (`-0.9%` resilience). |
| `e2-al-metadata-only-flag-ignored` | Add `metadata={"allowlist": True}` with `permissions=[]` | `0.0%` / `0` / `0` / `0.0%` | Both `shadowleak_engine.py` and `defense_service.py` match `permissions` strings, ignoring `metadata["allowlist"]`. |
| `e2-q-quarantine-entry-api` | Quarantine ingress `api` while keeping `orch->ag->db/ext` active | `+3.1%` / `0` / `0` / `+6.1%` | Removing `api->orch` eliminates lower-risk `ingress_context` vectors that diluted the top-8 ShadowLeak mean, raising `overall_exposure_percent` (`49.6% -> 52.7%`) while resilience rises (`+6.1%`) from reduced SPOFs/quarantine credit. |

*(Strictly monotonic mutations that held as hypothesized: `e2-tl-ext-low-to-untrusted`, `e2-al-remove-last-allowlist`, `e2-dlp-remove-when-allowlist-present`, `e2-dlp-add-on-unprotected-sink`, `e2-enc-remove-db-encryption-internal`, `e2-enc-remove-db-encryption-egress-active`, `e2-q-quarantine-ext`, and `e2-q-quarantine-bridge-agent`.)*

---

## 6. Experiment E3 — WhatIf Simulation, Convergence, Quarantine & Isolation

- **Scenario Category Coverage (`13` runs across synthetic + seeded topologies):**
  - Covers `egress_breach` (`WHATIF-SL-01`), `privilege_escalation` (`WHATIF-TP-02`), `memory_poisoning` (`WHATIF-MP-03`), and `compromise` fallback (`WHATIF-DB-03` on database-only `e3-dbonly`).
  - Observed nuance: on `ws-enterprise-mesh`, `ws-finops-swarm`, `ws-support-rag` (`WHATIF-TP-02`), and `ws-e3-mesh` (`WHATIF-MP-03`), `mean_blast_radius_delta` registered `-0.1` to `-2.2` because lowering the compromised target's trust level equalized an adjacent node's trust tier on a non-crossed link, removing a pre-existing trust-mismatch flag on unrelated upstream blast calculations.
- **Multi-Hop Propagation & Cutoff (`deep_chain_6hop`, `max_hops = 5`):**
  - Target `n0-api` propagated deterministically: Hop `0` (`100.0`) -> Hop `1` `n1-orch` (`92.0`) -> Hop `2` `n2-agent` (`84.6`) -> Hop `3` `n3-llm` (`77.8`) -> Hop `4` `n4-agent` (`71.6`) -> Hop `5` `n5-mem` (`65.9`). Hop `6` (`n6-db`) was cleanly excluded (`hop6_node_excluded_by_cutoff: true`).
- **Converging Diamond DAG (`diamond_dag`):**
  - Unhardened `branch-a` reached `92.0`; sandboxed+policy `branch-b` attenuated to `69.0`. Terminal `shared-vault` appeared once (`sink_entry_count: 1`) at Hop `2` via `["orch-entry", "branch-a", "shared-vault"]` with score `76.4` (`<= 92.0`, strictly less than `branch-a + branch-b`, confirming non-additive max-path updates).
- **Quarantined Target (`planner-ag`):**
  - Returned `1` cascade entry (`0.0`, `CONTAINED_BY_CONTROL`) and `0.0` across `resilience_delta`, `target_blast_radius_delta`, `mean_blast_radius_delta`, and `privacy_exposure_delta`.
- **Repeatability (`5` consecutive back-to-back runs) & Clear Recovery:**
  - `resilience_delta_variance`, `target_blast_delta_variance`, `mean_blast_delta_variance`, and `privacy_exposure_delta_variance` all equalled `0.0`; `identical_cascade_scores: true`; `active_whatif_incidents_after_5_back_to_back_runs: 1`.
  - After `clear_whatif_simulation`: `residual_simulated_incidents: 0`, `active_simulation_cleared: true`, `resilience_recovery_error: 0.0` (`67.3% -> 56.9% -> 67.3%`), `0.0` error across all 4 defense layers, and provenance restored from `SIMULATED` to `COMPUTED`.

---

## 7. Experiment E4 — Defense Stress, Hop Attenuation & Mitigation Ranking

- **Defense-Layer Stress (`ws-e4-mesh`):**
  - `WHATIF-SL-01` (`egress_breach`): `output-inspection` (`62.0% -> 50.7%`, penalty `11.3`), `tool-permissions` (`80.0% -> 73.4%`, penalty `6.6`), `input-filtering` (`-2.0`), `memory-isolation` (`0.0`).
  - `WHATIF-TP-02` (`privilege_escalation`): `tool-permissions` (`80.0% -> 68.4%`, penalty `11.6`), `output-inspection` (`-6.4`), `input-filtering` (`-3.5`).
  - `WHATIF-MP-03` (`memory_poisoning`): `memory-isolation` (`90.0% -> 78.5%`, penalty `11.5`), `tool-permissions` (`-6.6`), `output-inspection` (`-5.8`), `input-filtering` (`-2.0`).
- **Hop-Level Cascade Attenuation vs. `10.0` pp Exploratory Threshold (`e4-hop-attenuation-bench`):**

| Comparison | Unguarded Score | Guarded Score | Measured Attenuation (pp) | Meets Exploratory `>= 10.0` pp? | Implementation Explanation |
|---|---:|---:|---:|:---:|---|
| Hop-1 `sandbox:gvisor` vs unguarded | `92.0` | `81.0` | **`11.0`** | **Yes** | `0.85+0.10=0.95` clamped to `0.92` unguarded vs `0.81` sandboxed. |
| Hop-1 `policy:enforce` vs unguarded | `92.0` | `83.0` | **`9.0`** | **No** | Scoped `-0.12` subtracts from pre-clamp `0.95 -> 0.83`, while unguarded is upper-clamped at `0.92`, leaving `9.0` pp (`< 10.0` pp). |
| Hop-1 `sandbox` + `policy:enforce` vs unguarded | `92.0` | `69.0` | **`23.0`** | **Yes** | Combined `-0.14 - 0.12` produces `0.69` transfer factor. |
| Hop-2 cumulative guarded DB vs unguarded DB | `90.0` | `64.0` | **`26.0`** | **Yes** | Two consecutive guarded hops compound transfer reduction down to `64.0`. |

- **Mitigation Ranking Stability (`5` repeated runs × `2` workspaces):** `100%` identical mitigation order, component targets, resilience gains, and exposure reductions across every run.

---

## 8. Experiment E5 — Per-Stage & Total Pipeline Latency Scaling

Each topology ran `1` warm-up iteration followed by `10` measured iterations (`clear_whatif_simulation` executed outside `whatif_simulation` timing; `total_pipeline` sums the 4 individual stage durations). Percentile `P95` uses linear interpolation (`(n - 1) * 0.95`).

### 8.1 Sparse Topologies

| Config (V / E) | Stage | Min (ms) | Median (ms) | P95 (ms) | Max (ms) |
|---|---|---:|---:|---:|---:|
| **8 / 8** | `graph_analysis` | `0.3754` | `0.3980` | `0.4225` | `0.4256` |
| | `shadowleak_analysis` | `0.2683` | `0.2832` | `0.3641` | `0.4180` |
| | `defense_evaluation` | `0.4479` | `0.4643` | `0.5066` | `0.5273` |
| | `whatif_simulation` | `3.8487` | `3.9327` | `4.2022` | `4.2098` |
| | **`total_pipeline`** | **`4.9567`** | **`5.0882`** | **`5.3814`** | **`5.3963`** |
| **16 / 22** | `graph_analysis` | `1.0395` | `1.0751` | `1.1364` | `1.1641` |
| | `shadowleak_analysis` | `0.6976` | `0.7236` | `0.7913` | `0.8415` |
| | `defense_evaluation` | `1.1474` | `1.1741` | `1.2383` | `1.2733` |
| | `whatif_simulation` | `10.2495` | `10.5099` | `11.6676` | `12.2474` |
| | **`total_pipeline`** | **`13.2370`** | **`13.4897`** | **`14.6220`** | **`15.1836`** |
| **28 / 44** | `graph_analysis` | `2.6077` | `2.6621` | `2.8551` | `2.9884` |
| | `shadowleak_analysis` | `1.1616` | `1.2107` | `1.3828` | `1.3904` |
| | `defense_evaluation` | `2.7557` | `2.8366` | `3.0181` | `3.0952` |
| | `whatif_simulation` | `22.3355` | `22.6398` | `25.0274` | `26.3977` |
| | **`total_pipeline`** | **`29.1512`** | **`29.3812`** | **`31.8576`** | **`33.2965`** |
| **48 / 79** | `graph_analysis` | `6.3910` | `6.6073` | `6.8036` | `6.8404` |
| | `shadowleak_analysis` | `1.5140` | `1.5391` | `1.5918` | `1.6267` |
| | `defense_evaluation` | `6.6550` | `6.8405` | `7.0819` | `7.2202` |
| | `whatif_simulation` | `46.8552` | `47.3860` | `49.3753` | `50.2966` |
| | **`total_pipeline`** | **`61.6149`** | **`62.3823`** | **`64.8346`** | **`65.9023`** |
| **64 / 108** | `graph_analysis` | `10.6910` | `10.9143` | `11.0359` | `11.0586` |
| | `shadowleak_analysis` | `1.7093` | `1.7682` | `1.9748` | `2.0355` |
| | `defense_evaluation` | `10.8813` | `11.0548` | `11.3793` | `11.3887` |
| | `whatif_simulation` | `74.1841` | `75.0301` | `76.9564` | `78.0698` |
| | **`total_pipeline`** | **`98.1002`** | **`98.8581`** | **`101.0277`** | **`102.3798`** |

### 8.2 Denser Topologies (forward lookahead `<= 3`)

| Config (V / E) | Stage | Min (ms) | Median (ms) | P95 (ms) | Max (ms) |
|---|---|---:|---:|---:|---:|
| **8 / 11** | `graph_analysis` | `0.4668` | `0.4896` | `0.5035` | `0.5046` |
| | `shadowleak_analysis` | `0.4675` | `0.4785` | `0.5108` | `0.5313` |
| | `defense_evaluation` | `0.5418` | `0.5732` | `0.6493` | `0.7010` |
| | `whatif_simulation` | `5.0600` | `5.2872` | `6.8494` | `7.6912` |
| | **`total_pipeline`** | **`6.6244`** | **`6.8507`** | **`8.3951`** | **`9.2650`** |
| **16 / 41** | `graph_analysis` | `2.4655` | `2.5855` | `2.8157` | `2.8179` |
| | `shadowleak_analysis` | `2.0084` | `2.0500` | `3.4020` | `4.3977` |
| | `defense_evaluation` | `2.6039` | `2.6219` | `2.6814` | `2.6907` |
| | `whatif_simulation` | `25.3738` | `25.7550` | `26.3093` | `26.3956` |
| | **`total_pipeline`** | **`32.5376`** | **`33.1347`** | **`34.7615`** | **`35.5295`** |
| **28 / 89** | `graph_analysis` | `4.8714` | `4.9976` | `5.2001` | `5.2036` |
| | `shadowleak_analysis` | `2.0497` | `2.1411` | `2.4143` | `2.4414` |
| | `defense_evaluation` | `5.0414` | `5.2460` | `5.3720` | `5.3791` |
| | `whatif_simulation` | `41.1840` | `41.5330` | `43.9005` | `44.8492` |
| | **`total_pipeline`** | **`53.2806`** | **`54.1575`** | **`56.4601`** | **`57.2992`** |
| **48 / 168** | `graph_analysis` | `10.2417` | `10.4501` | `10.6991` | `10.7559` |
| | `shadowleak_analysis` | `2.1747` | `2.2277` | `4.3102` | `5.8774` |
| | `defense_evaluation` | `10.3348` | `10.5213` | `11.1858` | `11.3997` |
| | `whatif_simulation` | `74.0691` | `75.0580` | `79.8629` | `81.3538` |
| | **`total_pipeline`** | **`97.0834`** | **`98.6362`** | **`103.7262`** | **`105.6016`** |
| **64 / 231** | `graph_analysis` | `16.4923` | `16.6563` | `17.1078` | `17.2499` |
| | `shadowleak_analysis` | `2.2505` | `2.2987` | `3.7545` | `4.9160` |
| | `defense_evaluation` | `16.6948` | `16.8303` | `17.1068` | `17.2022` |
| | `whatif_simulation` | `111.6511` | `112.7949` | `115.4999` | `115.5255` |
| | **`total_pipeline`** | **`147.4362`** | **`149.1586`** | **`151.7596`** | **`151.7825`** |

### 8.3 Algorithmic Cutoffs & Completeness Impact
- `whatif_simulation` dominates total latency (~`75%–82%` of total runtime) because `_rank_counterfactual_mitigations` re-evaluates candidate remediations via multiple full graph + ShadowLeak + resilience passes.
- **Path & bridge saturation observed in `results.json`:** `sensitive_data_flow_paths` hit its `50`-path return cap starting at sparse `28+` nodes and denser `16+` nodes (`100` discovered cap / `cutoff=8`), while `read_exfil_bridges` hit its `24`-bridge cap on denser `16+` nodes (`cutoff=4`). `WhatIf` cascade propagation stops at `max_hops = 5` and prunes impacts `< 10.0`. Thus, sub-`155 ms` `64`-node P95 latency is bounded by these explicit algorithmic caps and forward-tiered edge density rather than exhaustive exponential enumeration.

---

## 9. Hypothesis Evaluation (`H1`–`H5`)

| Hypothesis | Verdict | Evidence & Counterexample Interpretation |
|---|---|---|
| **H1** *(ShadowLeak accuracy vs partial-control sensitivity)* | **Partially supported** | On `22` binary synthetic fixtures, architecture-level Precision/Recall reached `1.0000`, and finding-level Recall reached `1.0000` (`FN = 0`). However, raw finding-level Precision dropped to `0.4118` (`0.5000` conservative adjudicated raw-alert burden; `0.9412` deduplicated) due to `15` duplicate suffix/cyclic alerts, `1` genuine FP (`ag -> llm` in `fx-e1-22`), and `3` partial-control boundary fixtures exhibiting score sensitivity around missing `egress_dlp` and DB permission tokens. |
| **H2** *(Metadata sensitivity & monotonicity)* | **Not supported** *(as universal property)* | Strict monotonicity held in only `8 / 16` controlled mutations, yielding `8` counterexamples where undeclared trust-crossing drift resolution, shared token branches (`allowlist`/`egress_dlp`), ignored metadata keys (`metadata["allowlist"]`), internal caps (`<= 36.0`), `trust_drop` clamping, and top-8 mean dilution produced plateaus or sign reversals. |
| **H3** *(Non-additive convergence, determinism & state isolation)* | **Supported** *(within synthetic testbed bounds)* | Diamond sink `shared-vault` retained `1` entry (`76.4 <= 92.0`, non-additive); repeated runs had `0.0` variance across all deltas and cascade scores; quarantined targets produced `0.0` deltas; clearing left `0` residual `whatif` incidents with `0.0` baseline recovery error. *(Note negative `mean_blast_radius_delta` artifacts `-0.1..-2.2` remain documented.)* |
| **H4** *(Exploratory `>= 10` pp attenuation & ranking stability)* | **Partially supported** | Mitigation rankings were `100%` stable over repeated runs, and sandbox (`11.0` pp), sandbox+scoped (`23.0` pp), and Hop-2 cumulative (`26.0` pp) exceeded `10.0` pp; however, scoped permission alone on a boundary-clamped `secret` hop achieved only **`9.0` pp** (`< 10.0` pp), confirming `10` pp is not guaranteed under upper transfer clamping (`0.92`). |
| **H5** *(Sub-second `8..64`-node scaling under bounded density)* | **Supported** *(subject to cutoffs & forward-tier constraint)* | Total pipeline stayed well under `1000 ms` across all tested sizes (`5.09 ms` -> `98.86 ms` median sparse; `6.85 ms` -> `149.16 ms` median denser; max `151.78 ms` at 64 denser), enabled by explicit `50`-path / `24`-bridge / `5`-hop caps and forward lookahead `<= 3` graph construction. |

---

## 10. Evaluation Limitations & Threats to Validity

1. **Internal / Authored Synthetic Suite:** Fixtures in `benchmark/fixtures.py` were constructed inside this repository; results characterize internal structural consistency rather than external generalization across unseen production topologies.
2. **Duplicate Alert Noise in Raw Vector Output:** Without downstream suffix or cyclic-unrolling deduplication in the unmodified engine, operators face `15` duplicate alerts across the `22` fixtures (`50%` conservative raw-alert precision).
3. **Permitted-Density Assumption in E5:** Unconstrained cyclic `k`-cliques at `64` nodes could trigger combinatorial overhead inside `nx.all_simple_paths` before reaching `100` *sensitive* paths if edges are unlabelled (`public`/`internal`).
4. **No Empirical Breach / Runtime Ground Truth:** Structural risk percentages and simulated cascade impacts are deterministic heuristic indices, not calibrated breach probabilities.

---

## 11. Reproducibility Guide

Run all commands from the repository root:

1. **Verify Python Environment & Installed Versions:**
   ```bash
   backend/.venv/bin/python -c "import sys, sqlite3, networkx, pydantic; print(sys.version, networkx.__version__, pydantic.__version__, sqlite3.sqlite_version)"
   ```
   Dependency lock list: [`backend/requirements.txt`](../backend/requirements.txt) (`fastapi==0.165.2`, `uvicorn[standard]==0.56.0`, `networkx==3.7`, `pydantic==2.14.4`, `pytest==9.2.0`, `httpx==0.29.0`).

2. **Regenerate Benchmark Results (`E1`–`E5`, writes [`benchmark/results.json`](../benchmark/results.json)):**
   ```bash
   backend/.venv/bin/python benchmark/run_benchmarks.py --output benchmark/results.json --warmup 1 --iterations 10
   ```
   - Uses isolated temporary SQLite directories per experiment; does not read or modify `backend/data/nexus.db`.
   - Pass `--no-write` for dry runs or `--experiments E1,E5` for subsets.

3. **Verify Database Non-Modification & Determinism (`E1`–`E4` Parity):**
   ```bash
   shasum -a 256 backend/data/nexus.db
   backend/.venv/bin/python benchmark/run_benchmarks.py --no-write --quiet
   shasum -a 256 backend/data/nexus.db
   ```
   Compare deterministic runs programmatically (as asserted in [`backend/tests/test_stage9_benchmarks.py`](../backend/tests/test_stage9_benchmarks.py)):
   ```bash
   backend/.venv/bin/python -c "from benchmark.run_benchmarks import run_all_benchmarks; assert run_all_benchmarks({'E1','E2','E3','E4'})['experiments'] == run_all_benchmarks({'E1','E2','E3','E4'})['experiments']"
   ```

4. **Run Full Backend Test Suite (`50` tests: Stage 1–8 + Stage 9C):**
   ```bash
   backend/.venv/bin/pytest backend/tests -v
   ```
