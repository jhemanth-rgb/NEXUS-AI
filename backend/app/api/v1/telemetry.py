"""Attack pressure aggregation and telemetry ingestion endpoints."""

from __future__ import annotations

from fastapi import APIRouter, Depends, Query, status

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
    AttackPressureResponse,
    TelemetryEventCreatedResponse,
    TelemetryEventRequest,
    TimeRangeType,
)
from app.services.telemetry_service import get_attack_pressure, record_telemetry_event

router = APIRouter(prefix="/workspaces/{workspace_id}", tags=["Telemetry & Attack Pressure"])


@router.get(
    "/attack-pressure",
    response_model=AttackPressureResponse,
    summary="Get time-bucketed attack pressure telemetry",
)
def get_workspace_attack_pressure(
    workspace_id: str,
    range: TimeRangeType = Query(default="24H"),
    _: AuthenticatedUser = Depends(require_workspace_read),
    conn: DbConnection = Depends(get_db),
) -> AttackPressureResponse:
    try:
        return get_attack_pressure(conn, workspace_id, time_range=range)
    except ValueError as exc:
        raise map_domain_error(exc) from exc


@router.post(
    "/telemetry/events",
    response_model=TelemetryEventCreatedResponse,
    status_code=status.HTTP_201_CREATED,
    summary="Ingest a telemetry event into SQLite",
)
def create_telemetry_event(
    workspace_id: str,
    payload: TelemetryEventRequest,
    actor: AuthenticatedUser = Depends(require_workspace_write),
    __: None = Depends(enforce_mutation_rate_limit),
    conn: DbConnection = Depends(get_db),
) -> TelemetryEventCreatedResponse:
    try:
        event_id = record_telemetry_event(
            conn=conn,
            workspace_id=workspace_id,
            category=payload.category,
            blocked=payload.blocked,
            containment_ms=payload.containment_ms,
            source_node_id=payload.source_node_id,
            target_node_id=payload.target_node_id,
            timestamp=payload.timestamp,
        )
        emit_security_audit_event(
            event_type="workspace.telemetry_ingested",
            outcome="success",
            actor_id=actor.id,
            actor_role=actor.role,
            workspace_id=workspace_id,
            target_id=str(event_id),
            details={"category": payload.category, "blocked": payload.blocked},
        )
    except ValueError as exc:
        raise map_domain_error(exc) from exc

    return TelemetryEventCreatedResponse(
        event_id=event_id,
        workspace_id=workspace_id,
        category=payload.category,
        blocked=payload.blocked,
    )
