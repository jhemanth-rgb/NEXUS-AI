"""WhatIf counterfactual simulation endpoints."""

from __future__ import annotations

from fastapi import APIRouter, Depends

from app.db.database import DbConnection

from app.api.v1.deps import (
    enforce_analysis_rate_limit,
    enforce_mutation_rate_limit,
    get_db,
    map_domain_error,
    require_workspace_read,
    require_workspace_write,
)
from app.core.logging_utils import emit_security_audit_event
from app.models.auth import AuthenticatedUser
from app.models.command_center import (
    WhatIfActiveResponse,
    WhatIfClearResponse,
    WhatIfRunRequest,
    WhatIfScenariosResponse,
    WhatIfSimulationResponse,
)
from app.services.whatif_engine import (
    clear_whatif_simulation,
    get_active_whatif_simulation,
    get_available_scenarios,
    preview_whatif_simulation,
    run_whatif_simulation,
)

router = APIRouter(prefix="/workspaces/{workspace_id}/whatif", tags=["WhatIf Simulation"])


@router.get(
    "/scenarios",
    response_model=WhatIfScenariosResponse,
    summary="List workspace counterfactual scenarios",
)
def list_whatif_scenarios(
    workspace_id: str,
    _: AuthenticatedUser = Depends(require_workspace_read),
    conn: DbConnection = Depends(get_db),
) -> WhatIfScenariosResponse:
    try:
        scenarios = get_available_scenarios(conn, workspace_id)
    except ValueError as exc:
        raise map_domain_error(exc) from exc

    return WhatIfScenariosResponse(workspace_id=workspace_id, scenarios=scenarios)


@router.get(
    "/active",
    response_model=WhatIfActiveResponse,
    summary="Get active WhatIf simulation state",
)
def get_active_whatif(
    workspace_id: str,
    _: AuthenticatedUser = Depends(require_workspace_read),
    conn: DbConnection = Depends(get_db),
) -> WhatIfActiveResponse:
    try:
        simulation = get_active_whatif_simulation(conn, workspace_id)
    except ValueError as exc:
        raise map_domain_error(exc) from exc

    return WhatIfActiveResponse(
        workspace_id=workspace_id,
        active=simulation is not None,
        simulation=simulation,
    )


@router.post(
    "/preview",
    response_model=WhatIfSimulationResponse,
    summary="Execute a stateless, non-persisting WhatIf counterfactual preview",
)
def preview_whatif(
    workspace_id: str,
    payload: WhatIfRunRequest,
    _: AuthenticatedUser = Depends(require_workspace_read),
    __: None = Depends(enforce_analysis_rate_limit),
    conn: DbConnection = Depends(get_db),
) -> WhatIfSimulationResponse:
    try:
        return preview_whatif_simulation(
            conn=conn,
            workspace_id=workspace_id,
            scenario_id=payload.scenario_id,
            target_node_id=payload.target_node_id,
        )
    except ValueError as exc:
        raise map_domain_error(exc) from exc


@router.post(
    "/run",
    response_model=WhatIfSimulationResponse,
    summary="Execute a WhatIf counterfactual simulation",
)
def execute_whatif(
    workspace_id: str,
    payload: WhatIfRunRequest,
    actor: AuthenticatedUser = Depends(require_workspace_write),
    __: None = Depends(enforce_analysis_rate_limit),
    conn: DbConnection = Depends(get_db),
) -> WhatIfSimulationResponse:
    try:
        sim = run_whatif_simulation(
            conn=conn,
            workspace_id=workspace_id,
            scenario_id=payload.scenario_id,
            target_node_id=payload.target_node_id,
        )
        emit_security_audit_event(
            event_type="workspace.whatif_run",
            outcome="success",
            actor_id=actor.id,
            actor_role=actor.role,
            workspace_id=workspace_id,
            target_id=sim.simulation_id,
            details={"scenario_id": sim.scenario.id},
        )
        return sim
    except ValueError as exc:
        raise map_domain_error(exc) from exc


@router.delete(
    "/active",
    response_model=WhatIfClearResponse,
    summary="Clear active WhatIf simulation state",
)
def reset_whatif(
    workspace_id: str,
    actor: AuthenticatedUser = Depends(require_workspace_write),
    __: None = Depends(enforce_mutation_rate_limit),
    conn: DbConnection = Depends(get_db),
) -> WhatIfClearResponse:
    try:
        clear_whatif_simulation(conn, workspace_id)
        emit_security_audit_event(
            event_type="workspace.whatif_cleared",
            outcome="success",
            actor_id=actor.id,
            actor_role=actor.role,
            workspace_id=workspace_id,
        )
    except ValueError as exc:
        raise map_domain_error(exc) from exc

    return WhatIfClearResponse(
        workspace_id=workspace_id,
        cleared=True,
        message="Active WhatIf simulation cleared; baseline COMPUTED posture restored.",
    )
