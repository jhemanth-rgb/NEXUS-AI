"""Resilience, defense layers, and risk matrix endpoints."""

from __future__ import annotations

from fastapi import APIRouter, Depends, Query

from app.db.database import DbConnection

from app.api.v1.deps import (
    enforce_mutation_rate_limit,
    get_db,
    map_domain_error,
    require_workspace_read,
    require_workspace_write,
)
from app.core.logging_utils import emit_security_audit_event
from app.models.auth import AuthenticatedUser
from app.models.command_center import (
    DefenseLayerItem,
    DefenseLayersResponse,
    DefenseLayerUpdateRequest,
    ResilienceResponse,
    RiskMatrixResponse,
    TimeRangeType,
)
from app.services.defense_service import (
    evaluate_defense_layers,
    update_defense_layer_policy,
)
from app.services.resilience_engine import compute_resilience
from app.services.risk_engine import compute_risk_matrix

router = APIRouter(prefix="/workspaces/{workspace_id}", tags=["Security Posture"])


@router.get(
    "/resilience",
    response_model=ResilienceResponse,
    summary="Compute workspace resilience score",
)
def get_workspace_resilience(
    workspace_id: str,
    range: TimeRangeType = Query(default="24H"),
    _: AuthenticatedUser = Depends(require_workspace_read),
    conn: DbConnection = Depends(get_db),
) -> ResilienceResponse:
    try:
        return compute_resilience(
            conn,
            workspace_id,
            time_range=range,
            persist_layers=False,
            use_projected_incidents=True,
        )
    except ValueError as exc:
        raise map_domain_error(exc) from exc


@router.get(
    "/defense-layers",
    response_model=DefenseLayersResponse,
    summary="Evaluate workspace defense layers",
)
def get_workspace_defense_layers(
    workspace_id: str,
    _: AuthenticatedUser = Depends(require_workspace_read),
    conn: DbConnection = Depends(get_db),
) -> DefenseLayersResponse:
    try:
        return evaluate_defense_layers(conn, workspace_id, persist=False)
    except ValueError as exc:
        raise map_domain_error(exc) from exc


@router.patch(
    "/defense-layers/{layer_id}",
    response_model=DefenseLayerItem,
    summary="Update defense layer policy note",
)
def patch_workspace_defense_layer(
    workspace_id: str,
    layer_id: str,
    payload: DefenseLayerUpdateRequest,
    actor: AuthenticatedUser = Depends(require_workspace_write),
    __: None = Depends(enforce_mutation_rate_limit),
    conn: DbConnection = Depends(get_db),
) -> DefenseLayerItem:
    try:
        updated = update_defense_layer_policy(
            conn=conn,
            workspace_id=workspace_id,
            layer_id=layer_id,
            policy_note=payload.policy_note,
        )
        emit_security_audit_event(
            event_type="workspace.defense_policy_updated",
            outcome="success",
            actor_id=actor.id,
            actor_role=actor.role,
            workspace_id=workspace_id,
            target_id=layer_id,
        )
        return updated
    except ValueError as exc:
        raise map_domain_error(exc) from exc


@router.get(
    "/risk-matrix",
    response_model=RiskMatrixResponse,
    summary="Compute 5x5 risk heatmap matrix",
)
def get_workspace_risk_matrix(
    workspace_id: str,
    _: AuthenticatedUser = Depends(require_workspace_read),
    conn: DbConnection = Depends(get_db),
) -> RiskMatrixResponse:
    try:
        return compute_risk_matrix(conn, workspace_id, use_projected_incidents=True)
    except ValueError as exc:
        raise map_domain_error(exc) from exc
