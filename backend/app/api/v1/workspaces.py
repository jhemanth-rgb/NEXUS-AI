"""Workspace, architecture topology, quarantine, and aggregated overview endpoints."""

from __future__ import annotations

from fastapi import APIRouter, Depends, Query

from app.db.database import DbConnection, immediate_transaction, read_transaction

from app.api.v1.deps import (
    enforce_analysis_rate_limit,
    enforce_mutation_rate_limit,
    get_current_user,
    get_db,
    map_domain_error,
    require_workspace_read,
    require_workspace_write,
)
from app.core.config import DEMO_WORKSPACE_IDS
from app.core.logging_utils import emit_security_audit_event
from app.db.repositories import (
    AnalysisRunRepository,
    QuarantineRepository,
    WorkspaceRepository,
)
from app.models.architecture import ArchitectureAnalysisResponse, CriticalityIndicator
from app.models.auth import AuthenticatedUser
from app.models.command_center import (
    QuarantineRequest,
    QuarantineResponse,
    TimeRangeType,
    WorkspaceArchitectureResponse,
    WorkspaceOverviewResponse,
    WorkspacesListResponse,
    WorkspaceSummaryItem,
)
from app.services.defense_service import evaluate_defense_layers
from app.services.incident_service import list_workspace_incidents, sync_structural_incidents
from app.services.resilience_engine import compute_resilience
from app.services.risk_engine import compute_risk_matrix
from app.services.shadowleak_engine import get_shadowleak_status
from app.services.telemetry_service import get_attack_pressure
from app.services.topology_utils import (
    analyze_workspace_effective_topology,
    require_workspace,
)
from app.services.whatif_engine import get_active_whatif_simulation

router = APIRouter(prefix="/workspaces", tags=["Workspaces & Topology"])

CRITICALITY_ORDER: dict[CriticalityIndicator, int] = {
    "low": 0,
    "medium": 1,
    "high": 2,
    "critical": 3,
}


@router.get(
    "",
    response_model=WorkspacesListResponse,
    summary="List persisted workspaces",
    description="Returns all SQLite-persisted workspaces with node, edge, and quarantine counts.",
)
def list_workspaces(
    current_user: AuthenticatedUser = Depends(get_current_user),
    conn: DbConnection = Depends(get_db),
) -> WorkspacesListResponse:
    records = WorkspaceRepository.list_workspaces(conn)
    if current_user.role == "DEMO":
        records = [ws for ws in records if ws.id in DEMO_WORKSPACE_IDS]
    elif current_user.role != "ADMIN":
        records = [ws for ws in records if ws.id in current_user.workspace_roles]
    items: list[WorkspaceSummaryItem] = []

    for ws in records:
        quarantined = QuarantineRepository.list_quarantined_nodes(conn, ws.id)
        latest = AnalysisRunRepository.get_latest_analysis(conn, ws.id)
        max_crit: CriticalityIndicator | None = None
        if latest is not None:
            crits = [c.criticality_indicator for c in latest[1].component_analysis]
            if crits:
                max_crit = max(crits, key=lambda c: CRITICALITY_ORDER[c])

        items.append(
            WorkspaceSummaryItem(
                id=ws.id,
                name=ws.name,
                environment=ws.environment,
                node_count=len(ws.architecture.nodes),
                edge_count=len(ws.architecture.edges),
                quarantined_count=len(quarantined),
                criticality_max=max_crit,
            )
        )

    return WorkspacesListResponse(workspaces=items)


@router.get(
    "/{workspace_id}/architecture",
    response_model=WorkspaceArchitectureResponse,
    summary="Get workspace architecture topology",
    description="Returns the workspace architecture, quarantined node IDs, and effective NetworkX analysis.",
)
def get_workspace_architecture(
    workspace_id: str,
    _: AuthenticatedUser = Depends(require_workspace_read),
    conn: DbConnection = Depends(get_db),
) -> WorkspaceArchitectureResponse:
    try:
        workspace, quarantined_ids, _, _, effective_analysis = (
            analyze_workspace_effective_topology(conn, workspace_id)
        )
    except ValueError as exc:
        raise map_domain_error(exc) from exc

    latest = AnalysisRunRepository.get_latest_analysis(conn, workspace_id)
    return WorkspaceArchitectureResponse(
        workspace_id=workspace.id,
        name=workspace.name,
        environment=workspace.environment,
        architecture=workspace.architecture,
        quarantined_node_ids=quarantined_ids,
        effective_analysis=effective_analysis,
        latest_saved_analysis_id=latest[0] if latest else None,
        latest_saved_at=latest[2] if latest else None,
    )


@router.post(
    "/{workspace_id}/analyze",
    response_model=ArchitectureAnalysisResponse,
    summary="Run and persist workspace architecture analysis",
    description="Executes NetworkX analysis on the workspace's effective topology and saves the snapshot.",
)
def analyze_workspace(
    workspace_id: str,
    actor: AuthenticatedUser = Depends(require_workspace_write),
    __: None = Depends(enforce_analysis_rate_limit),
    conn: DbConnection = Depends(get_db),
) -> ArchitectureAnalysisResponse:
    try:
        with immediate_transaction(conn, lock_scope=f"workspace:{workspace_id}"):
            _, _, _, _, effective_analysis = analyze_workspace_effective_topology(
                conn, workspace_id
            )
            AnalysisRunRepository.save_analysis_run(conn, workspace_id, effective_analysis)
            sync_structural_incidents(conn, workspace_id)
        emit_security_audit_event(
            event_type="workspace.analyze",
            outcome="success",
            actor_id=actor.id,
            actor_role=actor.role,
            workspace_id=workspace_id,
        )
    except ValueError as exc:
        raise map_domain_error(exc) from exc

    return effective_analysis


@router.post(
    "/{workspace_id}/nodes/{node_id}/quarantine",
    response_model=QuarantineResponse,
    summary="Isolate or release a topology node",
    description="Persists node quarantine status in SQLite and recalculates structural posture.",
)
def set_node_quarantine(
    workspace_id: str,
    node_id: str,
    payload: QuarantineRequest,
    actor: AuthenticatedUser = Depends(require_workspace_write),
    __: None = Depends(enforce_mutation_rate_limit),
    conn: DbConnection = Depends(get_db),
) -> QuarantineResponse:
    try:
        with immediate_transaction(conn, lock_scope=f"workspace:{workspace_id}"):
            workspace = require_workspace(conn, workspace_id)
            if not any(node.id == node_id for node in workspace.architecture.nodes):
                raise ValueError(
                    f"Node '{node_id}' does not exist in workspace '{workspace_id}'."
                )

            quarantined_ids = QuarantineRepository.set_quarantine(
                conn=conn,
                workspace_id=workspace_id,
                node_id=node_id,
                isolated=payload.isolated,
                reason=payload.reason,
            )
            sync_structural_incidents(conn, workspace_id)
            _, _, _, _, effective_analysis = analyze_workspace_effective_topology(
                conn, workspace_id
            )
            resilience = compute_resilience(conn, workspace_id)
        emit_security_audit_event(
            event_type="workspace.node_quarantine",
            outcome="success",
            actor_id=actor.id,
            actor_role=actor.role,
            workspace_id=workspace_id,
            target_id=node_id,
            details={"isolated": payload.isolated},
        )
    except ValueError as exc:
        raise map_domain_error(exc) from exc

    return QuarantineResponse(
        workspace_id=workspace_id,
        node_id=node_id,
        isolated=payload.isolated,
        quarantined_node_ids=quarantined_ids,
        effective_analysis=effective_analysis,
        resilience=resilience,
    )


@router.get(
    "/{workspace_id}/overview",
    response_model=WorkspaceOverviewResponse,
    summary="Get complete backend-computed workspace overview",
    description="Aggregates topology, resilience, defense layers, attack pressure, incidents, risk matrix, ShadowLeak, and active WhatIf simulation.",
)
def get_workspace_overview(
    workspace_id: str,
    range: TimeRangeType = Query(default="24H"),
    _: AuthenticatedUser = Depends(require_workspace_read),
    conn: DbConnection = Depends(get_db),
) -> WorkspaceOverviewResponse:
    try:
        with read_transaction(conn):
            workspace, quarantined_ids, _, _, effective_analysis = (
                analyze_workspace_effective_topology(conn, workspace_id)
            )
            incidents = list_workspace_incidents(conn, workspace_id, sync_first=False)
            resilience = compute_resilience(
                conn,
                workspace_id,
                time_range=range,
                persist_layers=False,
                use_projected_incidents=True,
            )
            defense_layers = evaluate_defense_layers(conn, workspace_id, persist=False)
            attack_pressure = get_attack_pressure(conn, workspace_id, time_range=range)
            risk_matrix = compute_risk_matrix(
                conn, workspace_id, use_projected_incidents=True
            )
            shadowleak = get_shadowleak_status(conn, workspace_id, persist_if_missing=False)
            active_simulation = get_active_whatif_simulation(conn, workspace_id)
    except ValueError as exc:
        raise map_domain_error(exc) from exc

    return WorkspaceOverviewResponse(
        workspace_id=workspace.id,
        name=workspace.name,
        environment=workspace.environment,
        time_range=range,
        quarantined_node_ids=quarantined_ids,
        effective_analysis=effective_analysis,
        resilience=resilience,
        defense_layers=defense_layers,
        attack_pressure=attack_pressure,
        incidents=incidents,
        risk_matrix=risk_matrix,
        shadowleak=shadowleak,
        active_simulation=active_simulation,
    )
