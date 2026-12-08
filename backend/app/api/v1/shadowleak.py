"""ShadowLeak privacy exposure scanning and retrieval endpoints."""

from __future__ import annotations

from fastapi import APIRouter, Depends

from app.db.database import DbConnection

from app.api.v1.deps import (
    enforce_analysis_rate_limit,
    get_db,
    map_domain_error,
    require_workspace_read,
    require_workspace_write,
)
from app.core.logging_utils import emit_security_audit_event
from app.models.auth import AuthenticatedUser
from app.models.command_center import ShadowLeakScanResponse
from app.services.shadowleak_engine import get_shadowleak_status, run_shadowleak_scan

router = APIRouter(prefix="/workspaces/{workspace_id}/shadowleak", tags=["ShadowLeak"])


@router.get(
    "",
    response_model=ShadowLeakScanResponse,
    summary="Get latest ShadowLeak privacy exposure evaluation",
)
def get_shadowleak(
    workspace_id: str,
    _: AuthenticatedUser = Depends(require_workspace_read),
    conn: DbConnection = Depends(get_db),
) -> ShadowLeakScanResponse:
    try:
        return get_shadowleak_status(conn, workspace_id, persist_if_missing=False)
    except ValueError as exc:
        raise map_domain_error(exc) from exc


@router.post(
    "/scan",
    response_model=ShadowLeakScanResponse,
    summary="Execute and persist a fresh ShadowLeak scan",
)
def trigger_shadowleak_scan(
    workspace_id: str,
    actor: AuthenticatedUser = Depends(require_workspace_write),
    __: None = Depends(enforce_analysis_rate_limit),
    conn: DbConnection = Depends(get_db),
) -> ShadowLeakScanResponse:
    try:
        scan = run_shadowleak_scan(conn, workspace_id)
        emit_security_audit_event(
            event_type="workspace.shadowleak_scan",
            outcome="success",
            actor_id=actor.id,
            actor_role=actor.role,
            workspace_id=workspace_id,
            target_id=scan.scan_id,
        )
        return scan
    except ValueError as exc:
        raise map_domain_error(exc) from exc
