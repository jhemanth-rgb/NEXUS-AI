"""Incident synchronization, listing, and status management endpoints."""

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
    IncidentItemResponse,
    IncidentsResponse,
    IncidentStatusUpdateRequest,
    SeverityType,
)
from app.services.incident_service import (
    list_workspace_incidents,
    update_incident_status,
)

router = APIRouter(prefix="/workspaces/{workspace_id}/incidents", tags=["Incidents"])


@router.get(
    "",
    response_model=IncidentsResponse,
    summary="List workspace incidents",
)
def get_incidents(
    workspace_id: str,
    severity: SeverityType | None = Query(default=None),
    q: str | None = Query(default=None, max_length=128),
    _: AuthenticatedUser = Depends(require_workspace_read),
    conn: DbConnection = Depends(get_db),
) -> IncidentsResponse:
    try:
        return list_workspace_incidents(
            conn=conn,
            workspace_id=workspace_id,
            severity=severity,
            query=q,
            sync_first=False,
        )
    except ValueError as exc:
        raise map_domain_error(exc) from exc


@router.patch(
    "/{incident_id}",
    response_model=IncidentItemResponse,
    summary="Update incident status",
)
def patch_incident_status(
    workspace_id: str,
    incident_id: str,
    payload: IncidentStatusUpdateRequest,
    actor: AuthenticatedUser = Depends(require_workspace_write),
    __: None = Depends(enforce_mutation_rate_limit),
    conn: DbConnection = Depends(get_db),
) -> IncidentItemResponse:
    try:
        updated = update_incident_status(
            conn=conn,
            workspace_id=workspace_id,
            incident_id=incident_id,
            new_status=payload.status,
        )
        emit_security_audit_event(
            event_type="workspace.incident_updated",
            outcome="success",
            actor_id=actor.id,
            actor_role=actor.role,
            workspace_id=workspace_id,
            target_id=incident_id,
            details={"status": payload.status},
        )
        return updated
    except ValueError as exc:
        raise map_domain_error(exc) from exc
