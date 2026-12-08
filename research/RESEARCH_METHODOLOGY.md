# NEXUS-AI Research Methodology

> **Methodological Scope Notice:** NEXUS-AI implements deterministic **architecture-level structural exposure analysis (`COMPUTED`)**, **counterfactual failure/attack simulation (`SIMULATED`)**, and **recorded telemetry aggregation (`OBSERVED`)**. It does **not** perform runtime LLM payload inspection, live traffic blocking, or runtime proof of actual data exfiltration or attack exploitation.

---

## 1. Research Problem, Objectives & Scope

### 1.1 Problem Statement and Motivation
Modern enterprise AI deployments compose orchestrators, autonomous agents, foundation models (`llm`), vector stores (`vector_database`), session memories (`memory`), relational databases (`database`), ingress gateways (`api`), and external connectors (`external_tool`) across heterogeneous trust zones. Unlike traditional single-endpoint services, tool-integrated agents can read restricted data stores and invoke external tools within the same dependency topology—introducing indirect prompt-injection risks, privilege-escalation paths, and single points of failure (SPOFs). Existing tools often evaluate either isolated prompt/payload sanitization at runtime *or* generic static network graphs without connecting architecture-level sensitive-data exposure to counterfactual cascade resilience and explainable remediations.

### 1.2 Research Objectives
1. Formulate a machine-validated, workspace-isolated directed graph model of multi-agent AI architectures capturing component roles, trust tiers, edge data classifications, declared permissions, and operational metadata.
2. Design and formalize **ShadowLeak** (`shadowleak_engine.py`), a deterministic structural privacy exposure engine integrating directed multi-hop path tracing, read-then-exfiltrate bridge detection, localized control scoring, redundant prefix suppression, and explainable finding attribution.
3. Design and formalize **WhatIf** (`whatif_engine.py`), a deterministic counterfactual failure and compromise simulator modeling non-additive multi-hop cascade attenuation, multi-layer defense stress, granular blast-radius shifts, and counterfactual mitigation ranking.
4. Establish a reproducible empirical benchmark and experimental protocol (**Stage 9C/9D**) to evaluate classification accuracy boundaries, monotonicity, determinism, and computational scaling on reproducible synthetic and reference topologies.

### 1.3 Central Research Question
**Central RQ:** *How can structural privacy exposure analysis and deterministic counterfactual failure simulation be combined on a typed multi-agent architecture graph to produce reproducible, provenance-separated, explainable security and resilience intelligence?*

### 1.4 Scope, Assumptions & Application Domain
- **Intended Application Domain:** Pre-deployment architectural security review, SecOps resilience planning, blast-radius exploration, and explainable posture reporting for multi-agent copilot, FinOps automation, and RAG pipelines.
- **Core System Assumptions:**
  1. Declared `ArchitectureSchema` components (`nodes`), dependencies (`edges`), `trust_level` tiers, `data_classification` labels, `permissions`, and `metadata` accurately represent intended architectural intent.
  2. Node quarantine severs all incoming and outgoing edges on the effective topology (`apply_quarantine_isolation`).
  3. Structural exposure and counterfactual scores are decision-support indices grounded in graph properties—not empirical exploit probabilities or runtime telemetry unless explicitly labeled `OBSERVED`.

---

## 2. Formal System Model

An effective workspace architecture (post-quarantine isolation) is modeled in `graph_engine.py` as a directed labeled graph:

$$G = (V, E)$$

- **Components ($V$):** Each vertex $v \in V$ (`ArchitectureNode`) carries:
  - $\text{type}(v) \in \{\texttt{orchestrator}, \texttt{agent}, \texttt{llm}, \texttt{api}, \texttt{database}, \texttt{vector\_database}, \texttt{external\_tool}, \texttt{memory}\}$
  - Trust rank $\tau(v) \in \{0:\texttt{untrusted}, 1:\texttt{low}, 2:\texttt{medium}, 3:\texttt{high}, 4:\texttt{privileged}\}$ (`TRUST_LEVEL_RANK`)
  - Declared capability tokens $\text{perms}(v)$ (`permissions: list[str]`) and structural flags $\text{meta}(v)$ (`metadata`, e.g., `contains_pii`, `encryption_at_rest`, `encrypted`, `sandbox`, `external_ingestion`, `egress`, `zone`).
- **Directed Dependencies and Data Flows ($E$):** Each edge $e = (u, v) \in E$ (`ArchitectureEdge`) specifies:
  - Relationship label $\text{rel}(e)$
  - Data classification sensitivity rank $c(e) \in \{0:\texttt{public}, 1:\texttt{internal}, 2:\texttt{confidential}, 3:\texttt{pii}, 4:\texttt{secret}\}$ (`CLASSIFICATION_RANK`)
  - Explicit trust-crossing declaration $b(e) \in \{\texttt{true}, \texttt{false}\}$ (`trust_boundary_crossing`).
  - Parallel directed edges $(u, v)$ are aggregated in `build_architecture_graph` by retaining $\max c(e)$ and logical disjunction $\bigvee b(e)$.
- **Trust Boundaries:** An edge $(u, v)$ crosses a trust boundary whenever $b(e) = \texttt{true}$ or inferred trust mismatch $\tau(u) \neq \tau(v)$ holds (`identify_trust_boundary_crossings`). Crossings where $\tau(u) \neq \tau(v)$ and $b(e) = \texttt{false}$ are flagged as undeclared policy drift (`inferred_trust_delta`).
- **Sensitive Data Sources ($S_{\text{data}} \subseteq V$):** Components with $\text{type}(v) \in \{\texttt{database}, \texttt{vector\_database}, \texttt{memory}\}$ or $\text{meta}(v)[\texttt{contains\_pii}] = \texttt{true}$, plus edges with $c(e) \ge 2$ (`SENSITIVE_CLASSIFICATIONS`).
- **External Sinks ($S_{\text{ext}} \subseteq V$):** Components with $\text{type}(v) = \texttt{external\_tool}$, $\tau(v) \le 1$ (`untrusted` or `low`), or $\text{meta}(v)[\texttt{egress}] = \texttt{true}$ (plus cross-node `api` terminal returns).
- **Security Controls and Permissions:** Role-specific tokens matched deterministically per hop (`STORAGE_CONTROL_TOKENS`, `AGENT_CONTROL_TOKENS`, `EGRESS_CONTROL_TOKENS`, `CASCADE_MITIGATION_TOKENS`) alongside node quarantine set $Q \subseteq V$ (`node_quarantines`).
- **Failure & Attack Scenarios:** Parameterized counterfactual operators $T_{\text{sc}}(G)$ transforming node trust tiers and injecting scenario-specific edges (`egress_breach`, `privilege_escalation`, `memory_poisoning`, `compromise`) subject to quarantine containment $v \notin Q$.

---

## 3. ShadowLeak Research Methodology (`shadowleak_engine.py`)

ShadowLeak evaluates structural privacy exposure over $(G, V, E)$ strictly as `COMPUTED` architecture intelligence (never asserting runtime data exfiltration):

1. **Directed Sensitive-Data Flow Tracing:** `identify_sensitive_data_flow_paths` enumerates simple directed paths from entry nodes ($\text{in\_deg}(v) = 0$) to leaf/sensitive/low-trust sinks via `nx.all_simple_paths` up to $\text{cutoff} = \min(\max(|V|, 2), 8)$ (discovery cap `100`, top `50` retained), requiring at least one edge with $c(e) \ge 2$. Inbound paths originating at `api` without reaching external sinks are categorized as `ingress_context`.
2. **Read-Then-Exfiltrate Bridge Detection:** Because architectures commonly model database reads as directed edges `agent -> database` (e.g., `reads_masked_customer_record`), purely directed origin-to-egress paths miss dual-access exposure. `identify_read_exfil_bridges` identifies `agent`/`orchestrator`/`llm` bridges connected to a sensitive store $s \in S_{\text{data}}$ that also hold simple directed paths ($\text{cutoff} = 4$, bridge cap `24`) to an external egress sink $t \in S_{\text{ext}}$, forming logical bridges `[s, bridge, ..., t]` (`bridge_type = "read_then_exfiltrate"`).
3. **Redundant Prefix Suppression:** `_suppress_redundant_prefixes` suppresses prefix flows terminating at intermediate `agent`/`orchestrator` relays (`!reaches_external`) when a strictly longer path shares that exact prefix with $\ge$ classification rank, recording `suppressed_redundant_count`.
4. **Localized Control & Gap Evaluation:** `_evaluate_localized_controls` credits origin storage scoping (`STORAGE_CONTROL_TOKENS`), at-rest encryption, intermediary sandboxing/policy guardrails, and egress allowlist/signing/DLP tokens (`EGRESS_CONTROL_TOKENS`) locally rather than awarding cross-path credit from unrelated ingress controls, collecting missing guardrails in `unprotected_hops`.
5. **Risk Scoring, Severity & Provenance:** Path risk blends classification base weight, egress penalty (`+22.0`), bridge penalty (`+8.0`), trust-drop penalty (`min(14.0, max(0, τ(u_0) - τ(u_k)) * 4.5)`), hop penalty, and `unprotected_hops` penalty minus bounded localized controls (`<= 28.0`), bounded to `[2.0, 95.0]` (and capped at `<= 36.0` for well-controlled non-egress internal paths). Overall scan exposure combines peak vector risk (`0.5`) and mean top-8 vector risk (`0.5`).
6. **Evidence Strength & `ExplainableFinding`:** `evidence_strength` $\in [0, 1]$ (`_compute_evidence_strength`) sums explicit classification (`0.35`/`0.25`/`0.15`), trust boundary signal (`0.25`/`0.10`), explicit store/egress metadata (`0.20`/`0.05`), and permission coverage (`0.20`/`0.10`), explicitly annotated as specification evidence strength rather than statistical exploit probability alongside a 6-part reasoning trace (`finding_id`, data at risk, origin, traversed path, trust exit, severity rationale, and recommended mitigations).
7. **Cutoff Implications:** The `cutoff <= 8` (`cutoff=4` for bridges) and `50`/`24` caps ensure bounded runtime on dense/cyclic topologies at the cost of potentially omitting ultra-long (`> 8`-hop) paths in very large meshes.

---

## 4. WhatIf Counterfactual Research Methodology (`whatif_engine.py`)

WhatIf conducts deterministic counterfactual simulation (`provenance = "SIMULATED"`), cleanly separated from `OBSERVED` incidents and `COMPUTED` baselines:

1. **Scenario Selection & Isolation:** `get_available_scenarios` synthesizes applicable scenarios (`WHATIF-SL-01` egress breach, `WHATIF-TP-02` privilege escalation, `WHATIF-MP-03` memory poisoning when memory/vector stores exist, or `WHATIF-DB-03` compromise fallback). Before executing, `run_whatif_simulation` deactivates prior active simulations and removes prior `source_type = 'whatif'` incidents so repeated runs evaluate against a uncorrupted baseline.
2. **Architecture Cloning & Counterfactual Edges:** `_build_counterfactual_architecture` copies `effective_arch`, lowers the target node's trust level (`untrusted` or `low`), and injects unquarantined adversarial bypass/exfiltration/poisoning edges only when $u_0 \notin Q$.
3. **Hop-Attenuated Non-Additive Cascade Propagation:** `_compute_cascade_propagation` runs breadth-first traversal (`max_hops = 5`) initializing $I(u_0) = 100.0$ ($0.0$ if $u_0 \in Q$). Across each edge $(a \to b)$, edge transfer factor is clamped to $[0.15, 0.92]$ from classification weight (`0.60..0.85`), boundary jump (`+0.10`), destination sandbox (`-0.14`), and scoped permission tokens (`-0.12`). Converging paths update $I(b) \leftarrow \max(I(b), I(a) \cdot \text{transfer})$ (for scores $\ge 10.0$), eliminating duplicate additive inflation on diamond DAGs.
4. **Multi-Layer Defense Stress & Resilience Deltas:** `_compute_defense_layer_stresses` computes role- and cascade-weighted stress penalties across all 4 defense layers (`0.0` if quarantined) persisted for `defense_service.evaluate_defense_layers`. Resilience deltas (`compute_resilience_from_state`) merge counterfactual SPOFs with baseline SPOFs (`merged_spofs`) so attacker bypass edges cannot lower SPOF penalty, while `WhatIfDelta` records target-node blast delta, mean architectural blast delta, cascading node count (`>= 25.0`), privacy delta, and overall/containment/recovery resilience deltas.
5. **Counterfactual Mitigation Ranking & Determinism:** `_rank_counterfactual_mitigations` constructs concrete candidate graph transformations (quarantine target, harden egress DLP/allowlist, isolate top downstream hub), re-executes `analyze_architecture` + `evaluate_shadowleak` + `compute_resilience_from_state`, and ranks remediations by $\Delta\text{resilience} + 0.5 \cdot \Delta\text{exposure\_reduction}$. Every output is purely deterministic with zero stochastic sampling.

---

## 5. Bounded External Literature Review

External sources were queried and verified directly against official publishers and DOIs:

| Citation | Year | Venue / Issuer | DOI / Verified URL | Specific Idea Relevant to NEXUS-AI |
|---|---|---|---|---|
| **OWASP GenAI Security Project**, *OWASP Top 10 for Large Language Model Applications* & *Agentic AI – Threats and Mitigations* | 2025 | OWASP Foundation | https://genai.owasp.org/ and https://genai.owasp.org/llm-top-10/ | Taxonomizes prompt injection, sensitive information disclosure, excessive agency, and tool misuse in LLM/agentic systems. |
| **Greshake, K., Abdelnabi, S., Mishra, S., Endres, C., Holz, T., & Fritz, M.**, *Not what you've signed up for: Compromising Real-World LLM-Integrated Applications with Indirect Prompt Injection* | 2023 | *ACM Workshop on Artificial Intelligence and Security (AISec@CCS)* | `10.1145/3605764.3623985` (`arXiv:2302.12173`) | Formalizes indirect prompt injection from external retrieved data leading to unintended tool invocation and data exfiltration. |
| **Zhan, Q., Liang, Z., Ying, Z., & Kang, D.**, *InjecAgent: Benchmarking Indirect Prompt Injections in Tool-Integrated Large Language Model Agents* | 2024 | *Findings of ACL 2024* | `10.18653/v1/2024.findings-acl.624` (`arXiv:2403.02691`) | Demonstrates vulnerability of tool-integrated LLM agents to data theft and unauthorized external actions when tool outputs cross boundaries. |
| **Ruan, Y. et al.**, *Identifying the Risks of LM Agents with an LM-Emulated Sandbox (ToolEmu)* | 2024 | *ICLR 2024* | https://openreview.net/forum?id=V2Xn2y589g | Evaluates LM agent tool-use risks via sandboxed simulation prior to deployment, motivating safe pre-deployment risk estimation. |
| **Sheyner, O., Haines, J. W., Jha, S., Lippmann, R., & Wing, J. M.**, *Automated Generation and Analysis of Attack Graphs* | 2002 | *IEEE Symposium on Security and Privacy (S&P)* | `10.1109/SECPRI.2002.1004377` | Foundational directed multi-stage attack-graph modeling and defense selection for reaching critical assets. |
| **Sabelfeld, A. & Myers, A. C.**, *Language-Based Information-Flow Security* | 2003 | *IEEE Journal on Selected Areas in Communications*, 21(1), 5–19 | `10.1109/JSAC.2002.806121` | Models end-to-end confidentiality flow policies from sensitive high-trust sources toward low-trust sinks across computations. |
| **Basiri, A. et al.**, *Chaos Engineering* | 2016 | *IEEE Software*, 33(3), 35–41 | `10.1109/MS.2016.60` | Controlled failure-injection mindset for measuring systemic blast radius and resilience prior to production incidents. |
| **Viganò, L. & Magazzeni, D.**, *Explainable Security (XSec)* | 2020 | *IEEE EuroS&PW*, pp. 293–300 | `10.1109/EuroSPW51379.2020.00045` | Motivates structured stakeholder-centric explanations ("Six Ws") of threat models, reasoning, and countermeasures. |
| **NIST**, *SP 800-207: Zero Trust Architecture* & *SP 800-30 Rev. 1: Guide for Conducting Risk Assessments* | 2020 / 2012 | NIST | `10.6028/NIST.SP.800-207` & `10.6028/NIST.SP.800-30r1` | Trust-boundary segmentation, least-privilege micro-perimeters, and 5×5 likelihood × impact risk matrices. |

### Positioning Separation
1. **Established Existing Approaches:** Attack-graph reachability (Sheyner et al.), source-to-sink confidentiality tracking (Sabelfeld & Myers), indirect prompt injection / tool misuse taxonomies (Greshake et al., Zhan et al., OWASP GenAI), chaos/simulation risk analysis (Basiri et al., ToolEmu), Zero Trust / 5×5 matrices (NIST), and Six-W Explainable Security (Viganò & Magazzeni).
2. **Implemented in NEXUS-AI:** Deterministic NetworkX translation of typed multi-agent architectures combining ShadowLeak (with `read_then_exfiltrate` bridges and localized token scoring), non-additive WhatIf cascade simulation with counterfactual mitigation ranking, resilience/risk/defense aggregation, SQLite provenance isolation, and 6-part `ExplainableFinding` reporting.
3. **Potential Technical Contributions (Conservative Framing):** Integrating static multi-agent exposure paths (including read-to-egress dual-access bridges), deterministic counterfactual cascade resilience simulation, and provenance-separated explainable reporting inside one interactive workspace engine.
4. **Claims Requiring External Validation:** Comparative superiority over alternative agent security analyzers, empirical predictive validity against real production agent compromise datasets, and human-operator utility studies for the `ExplainableFinding` UI.

---

## 6. Research Questions & Testable Hypotheses

| ID | Research Question | Testable Hypothesis (Unproven — To Be Evaluated in Stage 9C/9D) | Planned Experiment |
|---|---|---|---|
| **RQ1** | Can localized control evaluation + read-then-exfiltrate bridge tracing distinguish hazardous external exposure from hardened internal storage paths? | **H1:** Expanding synthetic evaluation beyond clear extremes to `>= 20` fixtures (including boundary partial-control topologies) preserves high recall (`>= 0.90`) on direct and bridge hazards while surfacing measurable false-positive sensitivity on borderline partial-control cases. | **E1** |
| **RQ2** | How predictably do structural exposure and resilience respond to trust-boundary and permission mutations? | **H2:** *Testable monotonicity hypothesis (not assumed universal):* Single-variable increases in trust crossings or removals of egress allowlists/DLP are hypothesized to produce monotonic non-decreasing exposure and non-increasing baseline resilience, while quarantine reduces external exposure; because score caps, clamps, and multi-term weights can suppress or offset single changes, Stage 9C/9D must record all counterexamples and explain them directly from the actual scoring implementation. | **E2** |
| **RQ3** | Does non-additive max-path WhatIf propagation prevent converging-path inflation and isolate baseline state across runs? | **H3:** Converging diamond DAGs maintain sink impact bounds identical to the strongest individual branch (`<= 92.0`), repeated runs produce `0.0` variance, clearing restores baseline metrics identically, and target quarantine drives cascade deltas to `0.0`. | **E3** |
| **RQ4** | How do sandbox and permission controls affect counterfactual cascade attenuation and mitigation ranking stability? | **H4:** Declared sandboxes and scoped tokens are evaluated against an **exploratory evaluation threshold** of `>= 10` percentage points hop-level cascade attenuation per guarded hop (not a guaranteed outcome or established standard) alongside deterministic mitigation-ranking stability across repeated runs; Stage 9C/9D will report exact measured attenuation values, including any cases falling below that threshold. | **E4** |
| **RQ5** | How does execution runtime scale with node count and cross-link density? | **H5:** Total per-workspace pipeline execution stays sub-second from `8` to `64` nodes under sparse/realistic cross-link densities, with latency scaling monotonically with simple-path enumeration breadth. | **E5** |
