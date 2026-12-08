"""Resilience Engine: computes structural and control survivability from NetworkX & SQLite."""

from __future__ import annotations

from typing import Literal

from app.db.database import DbConnection
from app.db.repositories import IncidentRepository, WhatIfRepository, utc_now_iso
from app.models.architecture import ArchitectureAnalysisResponse, ArchitectureSchema
from app.models.command_center import ResilienceResponse, TimeRangeType
from app.services.defense_service import evaluate_defense_layers
from app.services.incident_service import list_workspace_incidents
from app.services.shadowleak_engine import evaluate_shadowleak
from app.services.telemetry_service import get_attack_pressure
from app.services.topology_utils import analyze_workspace_effective_topology


def _clamp_score(value: float) -> float:
    return round(max(10.0, min(99.5, value)), 1)


def compute_resilience_from_state(
    workspace_id: str,
    time_range: TimeRangeType,
    effective_arch: ArchitectureSchema,
    baseline_analysis: ArchitectureAnalysisResponse,
    effective_analysis: ArchitectureAnalysisResponse,
    quarantined_count: int,
    avg_defense_effectiveness: float,
    telemetry_total_events: int,
    telemetry_block_rate: float,
    open_critical_incidents: int,
    mitigated_ratio: float,
    shadowleak_exposure: float,
) -> ResilienceResponse:
    """Pure deterministic resilience calculation usable by both Resilience and WhatIf engines."""
    node_count = max(1, effective_analysis.node_count)

    baseline_avg_blast = (
        sum(b.structural_blast_radius_score for b in baseline_analysis.blast_radius_results)
        / max(1, len(baseline_analysis.blast_radius_results))
    )
    effective_avg_blast = (
        sum(b.structural_blast_radius_score for b in effective_analysis.blast_radius_results)
        / max(1, len(effective_analysis.blast_radius_results))
    )

    if baseline_avg_blast > 0 and quarantined_count > 0:
        structural_reduction = (
            (baseline_avg_blast - effective_avg_blast) / baseline_avg_blast
        ) * 100.0
    else:
        structural_reduction = 0.0

    # Defense layers reduce unmitigated blast surface proportionally to average control coverage
    control_reduction = (avg_defense_effectiveness * 0.55) + min(25.0, structural_reduction * 0.6)
    blast_radius_reduction = round(max(0.0, min(95.0, control_reduction)), 1)

    spof_ratio = len(effective_analysis.single_points_of_failure) / node_count
    critical_ratio = len(effective_analysis.critical_components) / node_count

    # Containment success blends defense enforcement + telemetry block rate (if recorded) + quarantine
    if telemetry_total_events > 0:
        containment_raw = (
            (telemetry_block_rate * 0.55)
            + (avg_defense_effectiveness * 0.40)
            + min(5.0, quarantined_count * 2.5)
        )
    else:
        containment_raw = (
            (avg_defense_effectiveness * 0.88)
            + 8.0
            + min(6.0, quarantined_count * 3.0)
            - (shadowleak_exposure * 0.12)
        )
    containment_success = _clamp_score(containment_raw)

    # Recovery success reflects architectural redundancy (1 - spof_ratio), incident resolution, and isolation
    recovery_raw = (
        78.0
        + ((1.0 - spof_ratio) * 18.0)
        + (mitigated_ratio * 8.0)
        + min(6.0, quarantined_count * 2.0)
        - (critical_ratio * 12.0)
        - min(12.0, open_critical_incidents * 2.5)
    )
    recovery_success = _clamp_score(recovery_raw)

    # Overall resilience score combines structural robustness, containment, recovery, and ShadowLeak exposure
    structural_health = 95.0 - (effective_analysis.architecture_summary.max_blast_radius_score * 0.25) - (spof_ratio * 20.0)
    overall_raw = (
        (structural_health * 0.28)
        + (containment_success * 0.38)
        + (recovery_success * 0.34)
        - (shadowleak_exposure * 0.12)
    )
    overall_score = _clamp_score(overall_raw)

    posture_label: Literal["RESILIENT", "ELEVATED GUARD", "CONTAINMENT ACTIVE"]
    if overall_score >= 82.0:
        posture_label = "RESILIENT"
    elif overall_score >= 66.0:
        posture_label = "ELEVATED GUARD"
    else:
        posture_label = "CONTAINMENT ACTIVE"

    # Suppress unused variable lint while preserving explicit signature for future node-level weighting
    _ = len(effective_arch.nodes)

    return ResilienceResponse(
        workspace_id=workspace_id,
        time_range=time_range,
        overall_score=overall_score,
        containment_success=containment_success,
        recovery_success=recovery_success,
        posture_label=posture_label,
        blast_radius_reduction=blast_radius_reduction,
        quarantined_node_count=quarantined_count,
        active_spof_count=len(effective_analysis.single_points_of_failure),
        provenance="COMPUTED",
        computed_at=utc_now_iso(),
    )


def compute_resilience(
    conn: DbConnection,
    workspace_id: str,
    time_range: TimeRangeType = "24H",
    *,
    persist_layers: bool = True,
    use_projected_incidents: bool = False,
) -> ResilienceResponse:
    """Compute workspace resilience metrics from SQLite state and NetworkX graph analysis."""
    _, quarantined_ids, effective_arch, baseline_analysis, effective_analysis = (
        analyze_workspace_effective_topology(conn, workspace_id)
    )
    defense = evaluate_defense_layers(conn, workspace_id, persist=persist_layers)
    telemetry = get_attack_pressure(conn, workspace_id, time_range)
    shadowleak = evaluate_shadowleak(workspace_id, effective_arch, effective_analysis)
    if use_projected_incidents:
        projected = list_workspace_incidents(conn, workspace_id, sync_first=False).incidents
        incidents = [inc.model_dump() for inc in projected]
    else:
        incidents = IncidentRepository.list_incidents(conn, workspace_id)

    avg_defense = (
        sum(layer.effectiveness for layer in defense.layers) / max(1, len(defense.layers))
    )
    open_critical = sum(
        1
        for inc in incidents
        if inc["severity"] == "CRITICAL" and inc["status"] in {"INVESTIGATING", "SIMULATED"}
    )
    resolved_count = sum(
        1 for inc in incidents if inc["status"] in {"CONTAINED", "MITIGATED"}
    )
    mitigated_ratio = resolved_count / len(incidents) if incidents else 1.0

    baseline_resilience = compute_resilience_from_state(
        workspace_id=workspace_id,
        time_range=time_range,
        effective_arch=effective_arch,
        baseline_analysis=baseline_analysis,
        effective_analysis=effective_analysis,
        quarantined_count=len(quarantined_ids),
        avg_defense_effectiveness=avg_defense,
        telemetry_total_events=telemetry.totals.total_events,
        telemetry_block_rate=telemetry.totals.block_rate_percent,
        open_critical_incidents=open_critical,
        mitigated_ratio=mitigated_ratio,
        shadowleak_exposure=shadowleak.overall_exposure_percent,
    )

    active_sim = WhatIfRepository.get_active_simulation(conn, workspace_id)
    if active_sim is None:
        return baseline_resilience

    delta = active_sim["result"].get("delta", {})
    sim_overall = _clamp_score(
        baseline_resilience.overall_score + float(delta.get("resilience_delta", 0.0))
    )
    sim_contain = _clamp_score(
        baseline_resilience.containment_success + float(delta.get("containment_delta", 0.0))
    )
    sim_recover = _clamp_score(
        baseline_resilience.recovery_success + float(delta.get("recovery_delta", 0.0))
    )
    posture: Literal["RESILIENT", "ELEVATED GUARD", "CONTAINMENT ACTIVE"]
    if sim_overall >= 82.0:
        posture = "RESILIENT"
    elif sim_overall >= 66.0:
        posture = "ELEVATED GUARD"
    else:
        posture = "CONTAINMENT ACTIVE"

    return baseline_resilience.model_copy(
        update={
            "overall_score": sim_overall,
            "containment_success": sim_contain,
            "recovery_success": sim_recover,
            "posture_label": posture,
            "provenance": "SIMULATED",
        }
    )
