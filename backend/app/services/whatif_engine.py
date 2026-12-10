"""WhatIf Counterfactual Simulation Engine: multi-hop cascade & NetworkX counterfactuals."""

from __future__ import annotations

from collections import deque
from typing import Literal
import uuid

from app.core.config import settings
from app.db.database import DbConnection, immediate_transaction, read_transaction
from app.db.repositories import (
    IncidentRepository,
    WhatIfRepository,
    utc_now_iso,
)
from app.models.architecture import (
    ArchitectureAnalysisResponse,
    ArchitectureEdge,
    ArchitectureNode,
    ArchitectureSchema,
)
from app.models.command_center import (
    CascadeComponentImpact,
    DefenseLayerStressDetail,
    DefenseLayersResponse,
    ExplainableFinding,
    MitigationRecommendation,
    SimulationScenarioSpec,
    WhatIfDelta,
    WhatIfSimulationResponse,
)
from app.services.defense_service import evaluate_defense_layers
from app.services.graph_engine import (
    CLASSIFICATION_RANK,
    TRUST_LEVEL_RANK,
    analyze_architecture,
    build_architecture_graph,
)
from app.services.resilience_engine import compute_resilience_from_state
from app.services.shadowleak_engine import evaluate_shadowleak
from app.services.telemetry_service import get_attack_pressure
from app.services.topology_utils import (
    analyze_workspace_effective_topology,
    apply_quarantine_isolation,
    require_workspace,
)

CASCADE_PROPAGATION_FORMULA = (
    "impact(u_0) = 100.0 (0.0 if quarantined); for active edge a->b, "
    "transfer = clamp(base_cls(0.62..0.84) + boundary(+0.10) - sandbox(-0.14) - scoped_ctrl(-0.12), 0.15, 0.92); "
    "impact(b) = max_paths(impact(a) * transfer) [non-additive across converging paths]"
)

CASCADE_CLASSIFICATION_WEIGHT: dict[str, float] = {
    "public": 0.60,
    "internal": 0.66,
    "confidential": 0.74,
    "pii": 0.80,
    "secret": 0.85,
}

CASCADE_MITIGATION_TOKENS: tuple[str, ...] = (
    "allowlist",
    "signed",
    "tokenized",
    "masked",
    "tenant_isolated",
    "policy:enforce",
    "policy:dual_control",
    "guardrail",
    "tool_schema:validate",
    "read_only",
)


def get_available_scenarios(
    conn: DbConnection,
    workspace_id: str,
) -> list[SimulationScenarioSpec]:
    """Derive applicable counterfactual WhatIf scenarios dynamically from workspace components."""
    workspace = require_workspace(conn, workspace_id)
    nodes = workspace.architecture.nodes

    agents = [n for n in nodes if n.type == "agent"]
    orchestrators = [n for n in nodes if n.type == "orchestrator"]
    memories = [n for n in nodes if n.type in {"vector_database", "memory"}]
    databases = [n for n in nodes if n.type == "database"]
    externals = [n for n in nodes if n.type == "external_tool"]

    primary_agent = agents[0] if agents else nodes[0]
    primary_orch = orchestrators[0] if orchestrators else primary_agent
    primary_ext = externals[0] if externals else nodes[-1]

    scenarios: list[SimulationScenarioSpec] = [
        SimulationScenarioSpec(
            id=f"{workspace_id}-sim-egress",
            code="WHATIF-SL-01",
            name=f"{primary_agent.name} Indirect Injection → Egress",
            category="egress_breach",
            target_node_id=primary_agent.id,
            target_node_label=f"{primary_agent.name} → {primary_ext.name}",
            summary=(
                f"Counterfactual compromise of {primary_agent.name} degrading trust and routing "
                f"confidential/secret context toward {primary_ext.name}."
            ),
            expected_impact="Tests DL-04 Egress DLP & measures counterfactual ShadowLeak spike.",
            affected_layer_id="output-inspection",
        ),
        SimulationScenarioSpec(
            id=f"{workspace_id}-sim-escalation",
            code="WHATIF-TP-02",
            name=f"{primary_orch.name} Tool Privilege Escalation",
            category="privilege_escalation",
            target_node_id=primary_orch.id,
            target_node_label=primary_orch.name,
            summary=(
                f"Counterfactual privilege escalation on {primary_orch.name} opening direct "
                f"unbounded PII access to sensitive data stores."
            ),
            expected_impact="Stress-tests DL-02 Tool Permissions & measures SPOF blast radius.",
            affected_layer_id="tool-permissions",
        ),
    ]

    if memories:
        primary_memory = memories[0]
        scenarios.append(
            SimulationScenarioSpec(
                id=f"{workspace_id}-sim-memory",
                code="WHATIF-MP-03",
                name=f"{primary_memory.name} Poisoning Cascade",
                category="memory_poisoning",
                target_node_id=primary_memory.id,
                target_node_label=primary_memory.name,
                summary=(
                    f"Counterfactual poisoning of {primary_memory.name} degrading trust level "
                    f"and propagating tainted context across downstream consumers."
                ),
                expected_impact="Verifies DL-03 Memory Isolation & multi-hop cascade reach.",
                affected_layer_id="memory-isolation",
            )
        )
    elif databases:
        primary_db = databases[0]
        scenarios.append(
            SimulationScenarioSpec(
                id=f"{workspace_id}-sim-compromise",
                code="WHATIF-DB-03",
                name=f"{primary_db.name} Unauthorized Pivot",
                category="compromise",
                target_node_id=primary_db.id,
                target_node_label=primary_db.name,
                summary=(
                    f"Counterfactual integrity breach on {primary_db.name} exposing restricted "
                    f"records along dependent service pathways."
                ),
                expected_impact="Verifies DL-02 Tool Permissions & blast attenuation.",
                affected_layer_id="tool-permissions",
            )
        )

    return scenarios


def _build_counterfactual_architecture(
    effective_arch: ArchitectureSchema,
    scenario: SimulationScenarioSpec,
    target_node_id: str,
    quarantined_ids: list[str],
) -> ArchitectureSchema:
    quarantined_set = set(quarantined_ids)
    node_map = {n.id: n for n in effective_arch.nodes}
    target = node_map.get(target_node_id)
    if target is None:
        raise ValueError(f"Target node '{target_node_id}' does not exist in workspace.")

    updated_nodes = []
    for node in effective_arch.nodes:
        if node.id == target_node_id:
            new_trust = "untrusted" if scenario.category in {"egress_breach", "compromise"} else "low"
            updated_nodes.append(
                node.model_copy(
                    update={
                        "trust_level": new_trust,
                        "metadata": {**node.metadata, "whatif_compromised": True},
                    }
                )
            )
        else:
            updated_nodes.append(node)

    updated_edges = list(effective_arch.edges)

    if target_node_id not in quarantined_set:
        if scenario.category == "egress_breach":
            external_nodes = [
                n for n in effective_arch.nodes
                if n.type == "external_tool" and n.id not in quarantined_set and n.id != target_node_id
            ]
            for ext in external_nodes:
                updated_edges.append(
                    ArchitectureEdge(
                        source=target_node_id,
                        target=ext.id,
                        relationship="whatif_covert_exfiltration_channel",
                        data_classification="secret",
                        trust_boundary_crossing=True,
                    )
                )
        elif scenario.category == "privilege_escalation":
            sensitive_dbs = [
                n for n in effective_arch.nodes
                if n.type in {"database", "external_tool"} and n.id not in quarantined_set and n.id != target_node_id
            ]
            for db in sensitive_dbs:
                updated_edges.append(
                    ArchitectureEdge(
                        source=target_node_id,
                        target=db.id,
                        relationship="whatif_escalated_direct_access",
                        data_classification="pii",
                        trust_boundary_crossing=True,
                    )
                )
        elif scenario.category in {"memory_poisoning", "compromise"}:
            agents = [
                n for n in effective_arch.nodes
                if n.type in {"agent", "llm"} and n.id not in quarantined_set and n.id != target_node_id
            ]
            for ag in agents:
                updated_edges.append(
                    ArchitectureEdge(
                        source=target_node_id,
                        target=ag.id,
                        relationship="whatif_tainted_embedding_propagation",
                        data_classification="confidential",
                        trust_boundary_crossing=True,
                    )
                )

    return effective_arch.model_copy(
        update={
            "nodes": updated_nodes,
            "edges": updated_edges,
        }
    )


def _compute_cascade_propagation(
    counterfactual_arch: ArchitectureSchema,
    target_node_id: str,
    target_is_quarantined: bool,
    max_hops: int | None = None,
) -> list[CascadeComponentImpact]:
    """Propagate hop-attenuated failure impact using max-path rule (no converging-path double count)."""
    effective_max_hops = (
        settings.whatif_max_hops
        if max_hops is None
        else min(max(1, max_hops), settings.whatif_max_hops)
    )
    node_map = {n.id: n for n in counterfactual_arch.nodes}
    target = node_map[target_node_id]

    if target_is_quarantined:
        return [
            CascadeComponentImpact(
                node_id=target.id,
                node_name=target.name,
                node_type=target.type,
                hop_distance=0,
                propagated_impact_score=0.0,
                consequence_type="CONTAINED_BY_CONTROL",
                attenuating_controls=["quarantined: edges severed"],
                propagation_path=[target.id],
            )
        ]

    graph = build_architecture_graph(counterfactual_arch)
    best_impact: dict[str, float] = {target_node_id: 100.0}
    best_hop: dict[str, int] = {target_node_id: 0}
    best_path: dict[str, list[str]] = {target_node_id: [target_node_id]}
    controls_by_node: dict[str, list[str]] = {target_node_id: []}

    queue: deque[tuple[str, int]] = deque([(target_node_id, 0)])
    while queue:
        curr, hop = queue.popleft()
        if hop >= effective_max_hops:
            continue
        curr_impact = best_impact[curr]
        curr_node = node_map[curr]

        for nxt in sorted(graph.successors(curr)):
            if nxt in best_path[curr]:
                continue
            nxt_node = node_map[nxt]
            edge_data = graph[curr][nxt]
            highest_cls = str(edge_data["highest_classification"])
            base_transfer = CASCADE_CLASSIFICATION_WEIGHT.get(highest_cls, 0.65)
            boundary_bump = (
                0.10
                if edge_data["trust_boundary_crossing"]
                or TRUST_LEVEL_RANK[curr_node.trust_level] != TRUST_LEVEL_RANK[nxt_node.trust_level]
                else 0.0
            )

            controls: list[str] = []
            sandbox_cut = 0.0
            if nxt_node.metadata.get("sandbox"):
                sandbox_cut = 0.14
                controls.append(f"sandbox:{nxt_node.metadata['sandbox']}")

            perms_str = " ".join(nxt_node.permissions).lower()
            ctrl_cut = 0.0
            matched = [tok for tok in CASCADE_MITIGATION_TOKENS if tok in perms_str]
            if matched:
                ctrl_cut = 0.12
                controls.append(f"policy:{matched[0]}")

            transfer = max(0.15, min(0.92, base_transfer + boundary_bump - sandbox_cut - ctrl_cut))
            candidate_impact = round(curr_impact * transfer, 1)

            # Max-path update guarantees converging DAG/cyclic paths never double-count impact
            if candidate_impact > best_impact.get(nxt, 0.0) and candidate_impact >= 10.0:
                best_impact[nxt] = candidate_impact
                best_hop[nxt] = hop + 1
                best_path[nxt] = [*best_path[curr], nxt]
                controls_by_node[nxt] = controls
                queue.append((nxt, hop + 1))

    impacts: list[CascadeComponentImpact] = []
    for nid, score in sorted(best_impact.items(), key=lambda kv: (-kv[1], best_hop[kv[0]], kv[0])):
        node = node_map[nid]
        hop = best_hop[nid]
        ctrls = controls_by_node.get(nid, [])
        if hop == 0:
            consequence: Literal[
                "DIRECT_COMPROMISE",
                "SENSITIVE_DATA_EXPOSURE",
                "DOWNSTREAM_DEGRADATION",
                "CONTAINED_BY_CONTROL",
            ] = "DIRECT_COMPROMISE"
        elif score < 35.0 and ctrls:
            consequence = "CONTAINED_BY_CONTROL"
        elif node.type in {"database", "vector_database", "memory", "external_tool"} or node.metadata.get("contains_pii"):
            consequence = "SENSITIVE_DATA_EXPOSURE"
        else:
            consequence = "DOWNSTREAM_DEGRADATION"

        impacts.append(
            CascadeComponentImpact(
                node_id=nid,
                node_name=node.name,
                node_type=node.type,
                hop_distance=hop,
                propagated_impact_score=score,
                consequence_type=consequence,
                attenuating_controls=ctrls,
                propagation_path=best_path[nid],
            )
        )
    return impacts


def _compute_defense_layer_stresses(
    scenario: SimulationScenarioSpec,
    cascade_impacts: list[CascadeComponentImpact],
    baseline_defense: DefenseLayersResponse,
    newly_exposed_paths: list[str],
    target_is_quarantined: bool,
) -> list[DefenseLayerStressDetail]:
    """Compute scenario- and cascade-aware defense stress across all four guardrails."""
    impacted_by_type: dict[str, list[CascadeComponentImpact]] = {}
    for item in cascade_impacts:
        if item.propagated_impact_score >= 20.0:
            impacted_by_type.setdefault(item.node_type, []).append(item)

    details: list[DefenseLayerStressDetail] = []
    for layer in baseline_defense.layers:
        if target_is_quarantined:
            penalty = 0.0
            reason = "Target quarantined; lateral propagation halted before stressing guardrail."
        elif layer.id == "input-filtering":
            hits = len(impacted_by_type.get("api", [])) + len(impacted_by_type.get("orchestrator", []))
            penalty = round(
                min(10.0, (6.0 if scenario.affected_layer_id == layer.id else 2.0) + hits * 1.5),
                1,
            )
            reason = f"{hits} ingress/orchestration component(s) touched by counterfactual cascade."
        elif layer.id == "tool-permissions":
            hits = (
                len(impacted_by_type.get("agent", []))
                + len(impacted_by_type.get("database", []))
                + len(impacted_by_type.get("external_tool", []))
            )
            base_p = 8.0 if scenario.category == "privilege_escalation" else 3.0
            penalty = round(min(12.0, base_p + hits * 1.2), 1)
            reason = f"{hits} agent/tool/DB capability boundaries traversed during escalation/cascade."
        elif layer.id == "memory-isolation":
            hits = len(impacted_by_type.get("vector_database", [])) + len(impacted_by_type.get("memory", []))
            base_p = 9.0 if scenario.category == "memory_poisoning" else 1.5
            penalty = round(min(14.0, base_p + hits * 2.5) if (hits > 0 or scenario.category == "memory_poisoning") else 0.0, 1)
            reason = (
                f"{hits} vector/memory store(s) affected by cascade propagation."
                if penalty > 0
                else "No vector or session memory components affected in this cascade."
            )
        else:  # output-inspection
            base_p = 8.0 if scenario.category == "egress_breach" else 2.5
            egress_hits = len(impacted_by_type.get("external_tool", []))
            penalty = round(min(14.0, base_p + min(4.0, len(newly_exposed_paths) * 0.6) + egress_hits * 1.5), 1)
            reason = (
                f"{len(newly_exposed_paths)} new sensitive path(s) and {egress_hits} external sink(s) reached."
            )

        stressed_eff = round(max(30.0, layer.effectiveness - penalty), 1)
        details.append(
            DefenseLayerStressDetail(
                layer_id=layer.id,
                layer_name=layer.name,
                stress_penalty=penalty,
                stressed_effectiveness=stressed_eff,
                reason=reason,
            )
        )
    return details


def _rank_counterfactual_mitigations(
    workspace_id: str,
    scenario: SimulationScenarioSpec,
    effective_arch: ArchitectureSchema,
    baseline_analysis: ArchitectureAnalysisResponse,
    counterfactual_resilience_score: float,
    counterfactual_shadowleak_exposure: float,
    defense: DefenseLayersResponse,
    telemetry_total_events: int,
    telemetry_block_rate: float,
    open_critical: int,
    mitigated_ratio: float,
    quarantined_ids: list[str],
    cascade_impacts: list[CascadeComponentImpact],
) -> list[MitigationRecommendation]:
    """Evaluate concrete remediations counterfactually and rank by measured improvement."""
    avg_def = sum(l.effectiveness for l in defense.layers) / max(1, len(defense.layers))
    target_node = next(n for n in effective_arch.nodes if n.id == scenario.target_node_id)

    def _measure_arch(candidate_arch: ArchitectureSchema, extra_q: int = 0, def_boost: float = 0.0) -> tuple[float, float]:
        cand_analysis = analyze_architecture(candidate_arch)
        cand_sl = evaluate_shadowleak(workspace_id, candidate_arch, cand_analysis)
        cand_res = compute_resilience_from_state(
            workspace_id=workspace_id,
            time_range="24H",
            effective_arch=candidate_arch,
            baseline_analysis=baseline_analysis,
            effective_analysis=cand_analysis,
            quarantined_count=len(quarantined_ids) + extra_q,
            avg_defense_effectiveness=min(99.5, avg_def + def_boost),
            telemetry_total_events=telemetry_total_events,
            telemetry_block_rate=telemetry_block_rate,
            open_critical_incidents=open_critical,
            mitigated_ratio=mitigated_ratio,
            shadowleak_exposure=cand_sl.overall_exposure_percent,
        )
        return (
            round(cand_res.overall_score - counterfactual_resilience_score, 1),
            round(counterfactual_shadowleak_exposure - cand_sl.overall_exposure_percent, 1),
        )

    candidates: list[dict[str, object]] = []

    # Candidate 1: Quarantine target component
    if scenario.target_node_id not in set(quarantined_ids):
        q_arch = apply_quarantine_isolation(effective_arch, [*quarantined_ids, scenario.target_node_id])
        r_gain, sl_drop = _measure_arch(q_arch, extra_q=1)
        candidates.append(
            {
                "action": f"Quarantine compromised component ({target_node.name})",
                "target": scenario.target_node_id,
                "r_gain": max(0.0, r_gain),
                "sl_drop": max(0.0, sl_drop),
                "rationale": (
                    f"Severs all edges touching {target_node.name}, preventing multi-hop cascade "
                    f"({max(0.0, r_gain):+.1f}% resilience vs counterfactual, -{max(0.0, sl_drop):.1f}% exposure)."
                ),
            }
        )

    # Candidate 2: Enforce output DLP & allowlist signing on external tools
    ext_nodes = [n for n in effective_arch.nodes if n.type == "external_tool"]
    if ext_nodes:
        hardened_nodes = []
        for node in effective_arch.nodes:
            if node.type == "external_tool":
                hardened_nodes.append(
                    node.model_copy(
                        update={
                            "permissions": [*node.permissions, "egress_dlp:enforce", "payload:signed", "allowlist:strict"],
                        }
                    )
                )
            else:
                hardened_nodes.append(node)
        h_arch = effective_arch.model_copy(update={"nodes": hardened_nodes})
        r_gain, sl_drop = _measure_arch(h_arch, def_boost=3.5)
        candidates.append(
            {
                "action": f"Enforce egress DLP & signed allowlists on {ext_nodes[0].name}",
                "target": ext_nodes[0].id,
                "r_gain": max(0.0, r_gain),
                "sl_drop": max(0.0, sl_drop),
                "rationale": (
                    f"Attenuates unguarded data exfiltration at egress sinks without taking agents offline "
                    f"({max(0.0, r_gain):+.1f}% resilience, -{max(0.0, sl_drop):.1f}% exposure)."
                ),
            }
        )

    # Candidate 3: Isolate downstream sensitive store / secondary cascade hub not already targeted above
    covered_targets = {str(c["target"]) for c in candidates}
    secondary_hubs = [
        item for item in cascade_impacts
        if item.hop_distance >= 1
        and item.node_type in {"external_tool", "agent", "database", "vector_database"}
        and item.node_id not in covered_targets
    ] or [
        item for item in cascade_impacts
        if item.hop_distance >= 1 and item.node_type in {"external_tool", "agent", "database", "vector_database"}
    ]
    if secondary_hubs:
        hub = secondary_hubs[0]
        if hub.node_id != scenario.target_node_id:
            hub_arch = apply_quarantine_isolation(effective_arch, [*quarantined_ids, hub.node_id])
            r_gain, sl_drop = _measure_arch(hub_arch, extra_q=1)
            candidates.append(
                {
                    "action": f"Circuit-break downstream cascade hub ({hub.node_name})",
                    "target": hub.node_id,
                    "r_gain": max(0.0, r_gain),
                    "sl_drop": max(0.0, sl_drop),
                    "rationale": (
                        f"Contains blast propagation at hop {hub.hop_distance} ({hub.node_name}) "
                        f"({max(0.0, r_gain):+.1f}% resilience, -{max(0.0, sl_drop):.1f}% exposure)."
                    ),
                }
            )

    candidates.sort(
        key=lambda c: float(c["r_gain"]) + (float(c["sl_drop"]) * 0.5),
        reverse=True,
    )

    return [
        MitigationRecommendation(
            rank=idx + 1,
            action=str(item["action"]),
            target_component=str(item["target"]),
            estimated_resilience_gain=float(item["r_gain"]),
            estimated_exposure_reduction=float(item["sl_drop"]),
            rationale=str(item["rationale"]),
        )
        for idx, item in enumerate(candidates)
    ]


def run_whatif_simulation(
    conn: DbConnection,
    workspace_id: str,
    scenario_id: str | None = None,
    target_node_id: str | None = None,
) -> WhatIfSimulationResponse:
    """Execute deterministic multi-hop NetworkX counterfactual simulation & persist cleanly."""
    with immediate_transaction(conn, lock_scope=f"workspace:{workspace_id}"):
        return _run_whatif_simulation_tx(
            conn=conn,
            workspace_id=workspace_id,
            scenario_id=scenario_id,
            target_node_id=target_node_id,
            persist=True,
        )


def preview_whatif_simulation(
    conn: DbConnection,
    workspace_id: str,
    scenario_id: str | None = None,
    target_node_id: str | None = None,
) -> WhatIfSimulationResponse:
    """Execute stateless counterfactual WhatIf computation strictly read-only with zero DB writes."""
    with read_transaction(conn):
        return _run_whatif_simulation_tx(
            conn=conn,
            workspace_id=workspace_id,
            scenario_id=scenario_id,
            target_node_id=target_node_id,
            persist=False,
        )


def _run_whatif_simulation_tx(
    conn: DbConnection,
    workspace_id: str,
    scenario_id: str | None = None,
    target_node_id: str | None = None,
    *,
    persist: bool = True,
) -> WhatIfSimulationResponse:
    _, quarantined_ids, effective_arch, baseline_analysis, effective_analysis = (
        analyze_workspace_effective_topology(conn, workspace_id)
    )
    scenarios = get_available_scenarios(conn, workspace_id)
    scenario = (
        next((s for s in scenarios if s.id == scenario_id), None)
        if scenario_id
        else scenarios[0]
    )
    if scenario is None:
        raise ValueError(f"WhatIf scenario '{scenario_id}' not found for workspace '{workspace_id}'.")

    effective_target_id = target_node_id or scenario.target_node_id
    if target_node_id and target_node_id != scenario.target_node_id:
        scenario = scenario.model_copy(update={"target_node_id": effective_target_id})

    if persist:
        # Ensure consecutive runs without explicit clear always evaluate against clean unsimulated baseline
        WhatIfRepository.clear_active_simulation(conn, workspace_id)
        IncidentRepository.delete_whatif_incidents(conn, workspace_id)

    # Baseline metrics (before counterfactual)
    baseline_shadowleak = evaluate_shadowleak(
        workspace_id, effective_arch, effective_analysis
    )
    defense = evaluate_defense_layers(
        conn,
        workspace_id,
        persist=persist,
        include_active_sim=False,
    )
    telemetry = get_attack_pressure(conn, workspace_id, "24H")
    all_incidents = IncidentRepository.list_incidents(conn, workspace_id)
    incidents = (
        all_incidents
        if persist
        else [inc for inc in all_incidents if inc.get("source_type") != "whatif"]
    )

    avg_defense = (
        sum(layer.effectiveness for layer in defense.layers) / max(1, len(defense.layers))
    )
    open_critical = sum(
        1
        for inc in incidents
        if inc["severity"] == "CRITICAL" and inc["status"] == "INVESTIGATING"
    )
    resolved_count = sum(
        1 for inc in incidents if inc["status"] in {"CONTAINED", "MITIGATED"}
    )
    mitigated_ratio = resolved_count / len(incidents) if incidents else 1.0

    baseline_resilience = compute_resilience_from_state(
        workspace_id=workspace_id,
        time_range="24H",
        effective_arch=effective_arch,
        baseline_analysis=baseline_analysis,
        effective_analysis=effective_analysis,
        quarantined_count=len(quarantined_ids),
        avg_defense_effectiveness=avg_defense,
        telemetry_total_events=telemetry.totals.total_events,
        telemetry_block_rate=telemetry.totals.block_rate_percent,
        open_critical_incidents=open_critical,
        mitigated_ratio=mitigated_ratio,
        shadowleak_exposure=baseline_shadowleak.overall_exposure_percent,
    )

    # Counterfactual graph & analysis
    quarantined_set = set(quarantined_ids)
    target_is_quarantined = effective_target_id in quarantined_set
    counterfactual_arch = _build_counterfactual_architecture(
        effective_arch=effective_arch,
        scenario=scenario,
        target_node_id=effective_target_id,
        quarantined_ids=quarantined_ids,
    )
    counterfactual_analysis = analyze_architecture(counterfactual_arch)
    counterfactual_shadowleak = evaluate_shadowleak(
        workspace_id, counterfactual_arch, counterfactual_analysis
    )

    cascade_impacts = _compute_cascade_propagation(
        counterfactual_arch=counterfactual_arch,
        target_node_id=effective_target_id,
        target_is_quarantined=target_is_quarantined,
    )

    baseline_paths = {" -> ".join(p.path) for p in effective_analysis.sensitive_data_flow_paths}
    counterfactual_paths = {
        " -> ".join(p.path) for p in counterfactual_analysis.sensitive_data_flow_paths
    }
    newly_exposed_paths = sorted(counterfactual_paths - baseline_paths)

    defense_stresses = _compute_defense_layer_stresses(
        scenario=scenario,
        cascade_impacts=cascade_impacts,
        baseline_defense=defense,
        newly_exposed_paths=newly_exposed_paths,
        target_is_quarantined=target_is_quarantined,
    )
    stressed_avg_defense = (
        sum(s.stressed_effectiveness for s in defense_stresses) / max(1, len(defense_stresses))
    )

    merged_spofs = sorted(
        set(effective_analysis.single_points_of_failure)
        | set(counterfactual_analysis.single_points_of_failure)
    )
    adjusted_counterfactual_analysis = (
        counterfactual_analysis
        if target_is_quarantined
        else counterfactual_analysis.model_copy(
            update={"single_points_of_failure": merged_spofs}
        )
    )

    counterfactual_resilience = compute_resilience_from_state(
        workspace_id=workspace_id,
        time_range="24H",
        effective_arch=counterfactual_arch,
        baseline_analysis=baseline_analysis,
        effective_analysis=adjusted_counterfactual_analysis,
        quarantined_count=len(quarantined_ids),
        avg_defense_effectiveness=stressed_avg_defense,
        telemetry_total_events=telemetry.totals.total_events,
        telemetry_block_rate=telemetry.totals.block_rate_percent,
        open_critical_incidents=open_critical + (0 if target_is_quarantined else 1),
        mitigated_ratio=mitigated_ratio,
        shadowleak_exposure=counterfactual_shadowleak.overall_exposure_percent,
    )

    newly_critical = sorted(
        set(counterfactual_analysis.critical_components)
        - set(effective_analysis.critical_components)
    )

    baseline_max_blast = effective_analysis.architecture_summary.max_blast_radius_score
    counterfactual_max_blast = counterfactual_analysis.architecture_summary.max_blast_radius_score

    base_target_blast = next(
        (b.structural_blast_radius_score for b in effective_analysis.blast_radius_results if b.component_id == effective_target_id),
        0.0,
    )
    cf_target_blast = next(
        (b.structural_blast_radius_score for b in counterfactual_analysis.blast_radius_results if b.component_id == effective_target_id),
        0.0,
    )
    base_mean_blast = round(
        sum(b.structural_blast_radius_score for b in effective_analysis.blast_radius_results)
        / max(1, len(effective_analysis.blast_radius_results)),
        1,
    )
    cf_mean_blast = round(
        sum(b.structural_blast_radius_score for b in counterfactual_analysis.blast_radius_results)
        / max(1, len(counterfactual_analysis.blast_radius_results)),
        1,
    )
    cascading_affected_count = sum(
        1 for item in cascade_impacts if item.hop_distance >= 1 and item.propagated_impact_score >= 25.0
    )

    delta = WhatIfDelta(
        baseline_max_blast_radius=baseline_max_blast,
        counterfactual_max_blast_radius=counterfactual_max_blast,
        blast_radius_delta=round(counterfactual_max_blast - baseline_max_blast, 1),
        baseline_resilience_score=baseline_resilience.overall_score,
        counterfactual_resilience_score=counterfactual_resilience.overall_score,
        resilience_delta=round(
            counterfactual_resilience.overall_score - baseline_resilience.overall_score,
            1,
        ),
        containment_delta=round(
            counterfactual_resilience.containment_success - baseline_resilience.containment_success,
            1,
        ),
        recovery_delta=round(
            counterfactual_resilience.recovery_success - baseline_resilience.recovery_success,
            1,
        ),
        privacy_exposure_delta=round(
            counterfactual_shadowleak.overall_exposure_percent
            - baseline_shadowleak.overall_exposure_percent,
            1,
        ),
        newly_critical_components=newly_critical,
        newly_exposed_sensitive_paths=newly_exposed_paths[:10],
        affected_layer_id=scenario.affected_layer_id,
        baseline_target_blast_radius=base_target_blast,
        counterfactual_target_blast_radius=cf_target_blast,
        target_blast_radius_delta=round(cf_target_blast - base_target_blast, 1),
        baseline_mean_blast_radius=base_mean_blast,
        counterfactual_mean_blast_radius=cf_mean_blast,
        mean_blast_radius_delta=round(cf_mean_blast - base_mean_blast, 1),
        cascading_affected_count=cascading_affected_count,
        exposed_trust_boundaries_count=len(counterfactual_analysis.trust_boundary_crossings),
    )

    ranked_mitigations = _rank_counterfactual_mitigations(
        workspace_id=workspace_id,
        scenario=scenario,
        effective_arch=effective_arch,
        baseline_analysis=baseline_analysis,
        counterfactual_resilience_score=counterfactual_resilience.overall_score,
        counterfactual_shadowleak_exposure=counterfactual_shadowleak.overall_exposure_percent,
        defense=defense,
        telemetry_total_events=telemetry.totals.total_events,
        telemetry_block_rate=telemetry.totals.block_rate_percent,
        open_critical=open_critical,
        mitigated_ratio=mitigated_ratio,
        quarantined_ids=quarantined_ids,
        cascade_impacts=cascade_impacts,
    )

    longest_cascade = max(cascade_impacts, key=lambda c: len(c.propagation_path), default=None)
    longest_path = longest_cascade.propagation_path if longest_cascade else [effective_target_id]
    affected_comp_ids = [c.node_id for c in cascade_impacts if c.propagated_impact_score > 0.0]

    ev_graph = 0.40
    ev_cascade = 0.30 if not target_is_quarantined and cascading_affected_count > 0 else 0.15
    ev_def = 0.30 if any(s.stress_penalty > 0 for s in defense_stresses) else 0.15
    ev_strength = round(min(1.0, ev_graph + ev_cascade + ev_def), 2)
    ev_label: Literal["HIGH", "MODERATE", "LIMITED"] = (
        "HIGH" if ev_strength >= 0.80 else "MODERATE" if ev_strength >= 0.55 else "LIMITED"
    )
    ev_formula = (
        f"counterfactual_graph_model({ev_graph:.2f}) + cascade_propagation({ev_cascade:.2f}) "
        f"+ defense_stress_mapping({ev_def:.2f}) = {ev_strength:.2f}"
    )

    explanation_severity: Literal["CRITICAL", "HIGH", "MEDIUM", "LOW"] = (
        "LOW"
        if target_is_quarantined
        else "CRITICAL"
        if abs(delta.resilience_delta) >= 5.0 or delta.privacy_exposure_delta >= 12.0
        else "HIGH"
        if abs(delta.resilience_delta) >= 2.0 or delta.privacy_exposure_delta >= 5.0
        else "MEDIUM"
    )

    top_mit_texts = [m.action for m in ranked_mitigations] or [
        "Quarantine target component or restrict downstream capabilities."
    ]
    explanation = ExplainableFinding(
        finding_id=f"WHATIF-{workspace_id}-{scenario.code}".upper(),
        category=f"whatif_{scenario.category}",
        severity=explanation_severity,
        evidence_strength=ev_strength,
        evidence_strength_label=ev_label,
        evidence_formula=ev_formula,
        data_at_risk=sorted(
            {cls for v in counterfactual_shadowleak.vectors for cls in v.pii_classes}
        )[:6],
        origin=effective_target_id,
        affected_components=affected_comp_ids,
        propagation_or_flow_path=longest_path,
        trust_boundary_exit=f"{scenario.target_node_label} ({delta.exposed_trust_boundaries_count} crossings)",
        evidence_items=[
            f"Target blast delta: {base_target_blast} -> {cf_target_blast} ({delta.target_blast_radius_delta:+.1f})",
            f"Mean arch blast delta: {base_mean_blast} -> {cf_mean_blast} ({delta.mean_blast_radius_delta:+.1f})",
            f"Cascading components affected (>=25 impact): {cascading_affected_count}",
        ],
        reasoning=[
            f"1. Scenario assumption: {scenario.summary}",
            f"2. Components affected: {len(affected_comp_ids)} active component(s) ({', '.join(affected_comp_ids[:5])}).",
            f"3. Propagation path: {' → '.join(longest_path)} (formula: {CASCADE_PROPAGATION_FORMULA}).",
            (
                "4. Expected consequences: Target quarantined prior to simulation — adversarial paths blocked."
                if target_is_quarantined
                else f"4. Expected consequences: {len(newly_exposed_paths)} new sensitive flow(s), privacy exposure {delta.privacy_exposure_delta:+.1f}%."
            ),
            f"5. Resilience impact: {delta.baseline_resilience_score}% → {delta.counterfactual_resilience_score}% ({delta.resilience_delta:+.1f}%).",
            f"6. Top ranked mitigation: {top_mit_texts[0]}",
        ],
        recommended_mitigations=top_mit_texts,
        provenance="SIMULATED",
    )

    executed_at = utc_now_iso()
    if persist:
        payload_for_db = {
            "scenario": scenario.model_dump(),
            "delta": delta.model_dump(),
            "counterfactual_critical_components": counterfactual_analysis.critical_components,
            "counterfactual_spofs": counterfactual_analysis.single_points_of_failure,
            "quarantined_nodes_applied": quarantined_ids,
            "cascade_formula": CASCADE_PROPAGATION_FORMULA,
            "cascade_impacts": [c.model_dump() for c in cascade_impacts],
            "defense_layer_stresses": [d.model_dump() for d in defense_stresses],
            "ranked_mitigations": [m.model_dump() for m in ranked_mitigations],
            "explanation": explanation.model_dump(),
        }
        sim_id = WhatIfRepository.save_simulation(
            conn=conn,
            workspace_id=workspace_id,
            scenario_id=scenario.id,
            scenario_code=scenario.code,
            target_node_id=effective_target_id,
            result=payload_for_db,
            mark_active=True,
        )

        IncidentRepository.upsert_incident(
            conn=conn,
            incident_id=f"SIM-{sim_id[-6:].upper()}",
            workspace_id=workspace_id,
            severity="CRITICAL" if not target_is_quarantined else "LOW",
            title=f"{scenario.name} (Counterfactual Simulation)",
            affected_component=scenario.target_node_label,
            affected_node_id=effective_target_id,
            status="CONTAINED" if target_is_quarantined else "SIMULATED",
            vector=f"{scenario.code} · NetworkX Counterfactual",
            source_type="whatif",
        )
    else:
        sim_id = f"preview-{uuid.uuid4().hex[:12]}"

    return WhatIfSimulationResponse(
        simulation_id=sim_id,
        workspace_id=workspace_id,
        scenario=scenario,
        delta=delta,
        baseline_node_count=effective_analysis.node_count,
        counterfactual_critical_components=counterfactual_analysis.critical_components,
        counterfactual_spofs=counterfactual_analysis.single_points_of_failure,
        quarantined_nodes_applied=quarantined_ids,
        provenance="SIMULATED",
        executed_at=executed_at,
        cascade_formula=CASCADE_PROPAGATION_FORMULA,
        cascade_impacts=cascade_impacts,
        defense_layer_stresses=defense_stresses,
        ranked_mitigations=ranked_mitigations,
        explanation=explanation,
    )


def get_active_whatif_simulation(
    conn: DbConnection, workspace_id: str
) -> WhatIfSimulationResponse | None:
    """Return the active persisted WhatIf simulation for a workspace, if any."""
    workspace = require_workspace(conn, workspace_id)
    record = WhatIfRepository.get_active_simulation(conn, workspace_id)
    if record is None:
        return None

    result = record["result"]
    raw_expl = result.get("explanation")
    return WhatIfSimulationResponse(
        simulation_id=str(record["id"]),
        workspace_id=workspace_id,
        scenario=SimulationScenarioSpec.model_validate(result["scenario"]),
        delta=WhatIfDelta.model_validate(result["delta"]),
        baseline_node_count=len(workspace.architecture.nodes),
        counterfactual_critical_components=list(
            result.get("counterfactual_critical_components", [])
        ),
        counterfactual_spofs=list(result.get("counterfactual_spofs", [])),
        quarantined_nodes_applied=list(result.get("quarantined_nodes_applied", [])),
        provenance="SIMULATED",
        executed_at=str(record["created_at"]),
        cascade_formula=str(result.get("cascade_formula", "")),
        cascade_impacts=[
            CascadeComponentImpact.model_validate(c)
            for c in result.get("cascade_impacts", [])
        ],
        defense_layer_stresses=[
            DefenseLayerStressDetail.model_validate(d)
            for d in result.get("defense_layer_stresses", [])
        ],
        ranked_mitigations=[
            MitigationRecommendation.model_validate(m)
            for m in result.get("ranked_mitigations", [])
        ],
        explanation=ExplainableFinding.model_validate(raw_expl) if raw_expl else None,
    )


def clear_whatif_simulation(conn: DbConnection, workspace_id: str) -> None:
    """Clear active simulation state and remove counterfactual whatif incident markers."""
    with immediate_transaction(conn, lock_scope=f"workspace:{workspace_id}"):
        require_workspace(conn, workspace_id)
        WhatIfRepository.clear_active_simulation(conn, workspace_id)
        IncidentRepository.delete_whatif_incidents(conn, workspace_id)
