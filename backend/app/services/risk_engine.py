"""Risk Intelligence Engine: Graph- and incident-derived 5x5 risk matrix."""

from __future__ import annotations

from app.db.database import DbConnection
from app.db.repositories import IncidentRepository, utc_now_iso
from app.models.command_center import (
    RiskCellResponse,
    RiskMatrixEntry,
    RiskMatrixResponse,
    SeverityType,
)
from app.services.incident_service import list_workspace_incidents
from app.services.topology_utils import analyze_workspace_effective_topology


def _score_to_severity(score: int) -> SeverityType:
    if score >= 15:
        return "CRITICAL"
    if score >= 10:
        return "HIGH"
    if score >= 6:
        return "MEDIUM"
    return "LOW"


def _clamp_1_to_5(value: int) -> int:
    return max(1, min(5, value))


def compute_risk_matrix(
    conn: DbConnection,
    workspace_id: str,
    *,
    use_projected_incidents: bool = False,
) -> RiskMatrixResponse:
    """Compute a 5x5 Impact x Likelihood matrix from NetworkX analysis and persisted incidents."""
    _, quarantined_ids, effective_arch, _, effective_analysis = (
        analyze_workspace_effective_topology(conn, workspace_id)
    )
    quarantined_set = set(quarantined_ids)
    node_map = {n.id: n for n in effective_arch.nodes}
    comp_map = {c.id: c for c in effective_analysis.component_analysis}

    cells_map: dict[tuple[int, int], list[RiskMatrixEntry]] = {
        (impact, likelihood): []
        for impact in range(1, 6)
        for likelihood in range(1, 6)
    }

    # 1. Map structural blast-radius / SPOF risks per active component
    for blast in effective_analysis.blast_radius_results:
        comp = comp_map[blast.component_id]
        node = node_map[blast.component_id]
        if blast.component_id in quarantined_set:
            continue
        if blast.structural_blast_radius_score < 20.0 and not comp.is_single_point_of_failure:
            continue

        impact = _clamp_1_to_5(
            1
            + int(blast.structural_blast_radius_score // 22)
            + (1 if len(blast.reachable_sensitive_destinations) >= 2 else 0)
        )
        likelihood = _clamp_1_to_5(
            1
            + (1 if node.trust_level in {"untrusted", "low", "medium"} else 0)
            + (1 if comp.is_single_point_of_failure else 0)
            + (1 if blast.crosses_trust_boundary else 0)
        )

        score = impact * likelihood
        cells_map[(impact, likelihood)].append(
            RiskMatrixEntry(
                id=f"STRUCT-{blast.component_id}",
                title=(
                    f"{blast.component_name} SPOF & Blast Reach ({blast.architecture_reach_percent}%)"
                    if comp.is_single_point_of_failure
                    else f"{blast.component_name} Blast Radius ({blast.structural_blast_radius_score})"
                ),
                component=blast.component_name,
                component_id=blast.component_id,
                severity=_score_to_severity(score),
                status="SPOF Active" if comp.is_single_point_of_failure else "Structural Watch",
            )
        )

    # 2. Map sensitive external egress / undeclared trust boundary crossings
    for idx, crossing in enumerate(effective_analysis.trust_boundary_crossings):
        is_undeclared = crossing.inferred_trust_delta and not crossing.declared_crossing
        is_sensitive_egress = crossing.data_classification in {
            "secret",
            "pii",
            "confidential",
        } and crossing.target_trust_level in {"untrusted", "low"}

        if not (is_undeclared or is_sensitive_egress):
            continue

        impact = 5 if crossing.data_classification in {"secret", "pii"} else 4
        likelihood = 4 if is_sensitive_egress else 3
        score = impact * likelihood
        cells_map[(impact, likelihood)].append(
            RiskMatrixEntry(
                id=f"XING-{idx + 1}",
                title=(
                    f"Sensitive {crossing.data_classification.upper()} Egress → {crossing.target_name}"
                    if is_sensitive_egress
                    else f"Undeclared Trust Delta ({crossing.source} → {crossing.target})"
                ),
                component=crossing.target_name,
                component_id=crossing.target,
                severity=_score_to_severity(score),
                status="Egress Crossing" if is_sensitive_egress else "Policy Drift",
            )
        )

    # 3. Map active non-resolved incidents from SQLite (or read-only projection)
    inc_rows = (
        [
            inc.model_dump()
            for inc in list_workspace_incidents(conn, workspace_id, sync_first=False).incidents
        ]
        if use_projected_incidents
        else IncidentRepository.list_incidents(conn, workspace_id)
    )
    for inc in inc_rows:
        if inc["status"] == "MITIGATED":
            continue
        severity = str(inc["severity"])
        impact = 5 if severity == "CRITICAL" else 4 if severity == "HIGH" else 3 if severity == "MEDIUM" else 2
        likelihood = 4 if inc["status"] in {"INVESTIGATING", "SIMULATED"} else 2
        cells_map[(impact, likelihood)].append(
            RiskMatrixEntry(
                id=str(inc["id"]),
                title=str(inc["title"]),
                component=str(inc["affected_component"]),
                component_id=str(inc["affected_node_id"]),
                severity=severity,  # type: ignore[arg-type]
                status=str(inc["status"]),
            )
        )

    ordered_cells: list[RiskCellResponse] = []
    total_risks = 0
    for impact in range(5, 0, -1):
        for likelihood in range(1, 6):
            entries = cells_map[(impact, likelihood)]
            total_risks += len(entries)
            ordered_cells.append(
                RiskCellResponse(
                    likelihood=likelihood,
                    impact=impact,
                    count=len(entries),
                    score=impact * likelihood,
                    entries=entries,
                )
            )

    return RiskMatrixResponse(
        workspace_id=workspace_id,
        cells=ordered_cells,
        total_risks=total_risks,
        provenance="COMPUTED",
        computed_at=utc_now_iso(),
    )
