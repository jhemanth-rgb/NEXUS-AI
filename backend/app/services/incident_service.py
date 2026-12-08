"""Incident Service: derives, projects, and persists structural, ShadowLeak, and WhatIf incidents."""

from __future__ import annotations

from typing import Literal

from app.db.database import DbConnection, immediate_transaction
from app.db.repositories import IncidentRepository, utc_now_iso
from app.models.command_center import (
    IncidentItemResponse,
    IncidentsResponse,
    SeverityType,
)
from app.services.shadowleak_engine import evaluate_shadowleak
from app.services.topology_utils import analyze_workspace_effective_topology


def _build_structural_incident_specs(
    conn: DbConnection,
    workspace_id: str,
) -> tuple[list[dict[str, object]], set[str], list[dict[str, object]]]:
    """Compute structural + ShadowLeak incident specs without writing to SQLite."""
    _, quarantined_ids, effective_arch, baseline_analysis, effective_analysis = (
        analyze_workspace_effective_topology(conn, workspace_id)
    )
    quarantined_set = set(quarantined_ids)
    node_map = {n.id: n for n in effective_arch.nodes}
    existing_rows = IncidentRepository.list_incidents(conn, workspace_id)
    existing_by_id = {str(row["id"]): row for row in existing_rows}

    specs: list[dict[str, object]] = []
    seen_ids: set[str] = set()

    def _add_spec(
        inc_id: str,
        severity: SeverityType,
        title: str,
        affected_component: str,
        affected_node_id: str,
        vector: str,
        source_type: Literal["structural", "shadowleak"],
        auto_contain: bool = False,
    ) -> None:
        if inc_id in seen_ids:
            return
        seen_ids.add(inc_id)
        existing = existing_by_id.get(inc_id)
        existing_status = str(existing["status"]) if existing else None
        if existing_status == "MITIGATED":
            status = "MITIGATED"
        elif auto_contain:
            status = "CONTAINED"
        elif existing_status is not None:
            status = existing_status
        else:
            status = "INVESTIGATING"
        specs.append(
            {
                "id": inc_id,
                "workspace_id": workspace_id,
                "severity": severity,
                "title": title,
                "affected_component": affected_component,
                "affected_node_id": affected_node_id,
                "status": status,
                "vector": vector,
                "source_type": source_type,
                "created_at": str(existing["created_at"]) if existing else None,
                "resolved_at": str(existing["resolved_at"]) if existing and existing["resolved_at"] else None,
            }
        )

    # 1. ShadowLeak flagged sensitive flows reaching external/low-trust targets
    shadowleak = evaluate_shadowleak(workspace_id, effective_arch, effective_analysis)
    for vec in shadowleak.vectors:
        if vec.status != "FLAGGED":
            continue
        target_id = vec.path[-1]
        _add_spec(
            inc_id=f"INC-{workspace_id}-SL-{target_id}".upper(),
            severity="CRITICAL" if vec.reaches_external else "HIGH",
            title=f"Sensitive Flow Exposure: {vec.channel}",
            affected_component=node_map[target_id].name if target_id in node_map else target_id,
            affected_node_id=target_id,
            vector=f"ShadowLeak · {vec.highest_classification.upper()}",
            source_type="shadowleak",
            auto_contain=target_id in quarantined_set,
        )

    # 2. Structural SPOFs on critical nodes
    comp_map = {c.id: c for c in baseline_analysis.component_analysis}
    for spof_id in baseline_analysis.single_points_of_failure:
        comp = comp_map.get(spof_id)
        if comp is None:
            continue
        severity: SeverityType = (
            "HIGH" if comp.criticality_indicator == "critical" else "MEDIUM"
        )
        _add_spec(
            inc_id=f"INC-{workspace_id}-SPOF-{spof_id}".upper(),
            severity=severity,
            title=f"Single Point of Failure: {comp.name} ({comp.downstream_component_count} downstream)",
            affected_component=comp.name,
            affected_node_id=comp.id,
            vector="NetworkX Cut-Vertex · SPOF",
            source_type="structural",
            auto_contain=spof_id in quarantined_set,
        )

    # 3. Undeclared trust boundary deltas
    for crossing in effective_analysis.trust_boundary_crossings:
        if not (crossing.inferred_trust_delta and not crossing.declared_crossing):
            continue
        _add_spec(
            inc_id=f"INC-{workspace_id}-DELTA-{crossing.source}-{crossing.target}".upper(),
            severity="MEDIUM",
            title=f"Undeclared Trust Crossing ({crossing.source_name} → {crossing.target_name})",
            affected_component=crossing.target_name,
            affected_node_id=crossing.target,
            vector=f"Trust Delta · {crossing.source_trust_level}→{crossing.target_trust_level}",
            source_type="structural",
            auto_contain=False,
        )

    return specs, quarantined_set, existing_rows


def _apply_quarantine_overlay(
    row: dict[str, object],
    quarantined_set: set[str],
) -> str:
    status = str(row["status"])
    node_id = str(row["affected_node_id"])
    source_type = str(row["source_type"])
    resolved_at = row.get("resolved_at")
    if node_id in quarantined_set and status == "INVESTIGATING":
        return "CONTAINED"
    if (
        node_id not in quarantined_set
        and status == "CONTAINED"
        and not resolved_at
        and source_type in {"structural", "shadowleak"}
    ):
        return "INVESTIGATING"
    return status


def _project_workspace_incidents(
    conn: DbConnection,
    workspace_id: str,
) -> list[IncidentItemResponse]:
    """Compute read-only incident view combining persisted overrides with derived structural items."""
    specs, quarantined_set, existing_rows = _build_structural_incident_specs(conn, workspace_id)
    now_ts = utc_now_iso()

    merged: dict[str, dict[str, object]] = {
        str(row["id"]): dict(row) for row in existing_rows
    }
    for spec in specs:
        inc_id = str(spec["id"])
        if inc_id in merged:
            row = merged[inc_id]
            row["severity"] = spec["severity"]
            row["title"] = spec["title"]
            row["affected_component"] = spec["affected_component"]
            row["affected_node_id"] = spec["affected_node_id"]
            row["status"] = spec["status"]
            row["vector"] = spec["vector"]
        else:
            spec_copy = dict(spec)
            spec_copy["created_at"] = now_ts
            merged[inc_id] = spec_copy

    projected_rows: list[dict[str, object]] = []
    for row in merged.values():
        row_copy = dict(row)
        row_copy["status"] = _apply_quarantine_overlay(row_copy, quarantined_set)
        projected_rows.append(row_copy)

    projected_rows.sort(key=lambda r: str(r.get("created_at") or ""), reverse=True)
    return _to_response_items(projected_rows)


def sync_structural_incidents(
    conn: DbConnection,
    workspace_id: str,
) -> list[IncidentItemResponse]:
    """Derive structural and ShadowLeak incidents from the workspace graph and persist them."""
    with immediate_transaction(conn, lock_scope=f"workspace:{workspace_id}"):
        specs, quarantined_set, _ = _build_structural_incident_specs(conn, workspace_id)

        for spec in specs:
            IncidentRepository.upsert_incident(
                conn=conn,
                incident_id=str(spec["id"]),
                workspace_id=workspace_id,
                severity=str(spec["severity"]),
                title=str(spec["title"]),
                affected_component=str(spec["affected_component"]),
                affected_node_id=str(spec["affected_node_id"]),
                status=str(spec["status"]),
                vector=str(spec["vector"]),
                source_type=str(spec["source_type"]),
                created_at=str(spec["created_at"]) if spec["created_at"] else None,
            )

        # Mark active structural/shadowleak incidents as CONTAINED while their node is quarantined,
        # and restore auto-contained (resolved_at IS NULL) incidents to INVESTIGATING once released.
        for inc in IncidentRepository.list_incidents(conn, workspace_id):
            if inc["affected_node_id"] in quarantined_set and inc["status"] == "INVESTIGATING":
                IncidentRepository.upsert_incident(
                    conn=conn,
                    incident_id=str(inc["id"]),
                    workspace_id=workspace_id,
                    severity=str(inc["severity"]),
                    title=str(inc["title"]),
                    affected_component=str(inc["affected_component"]),
                    affected_node_id=str(inc["affected_node_id"]),
                    status="CONTAINED",
                    vector=str(inc["vector"]),
                    source_type=str(inc["source_type"]),
                    created_at=str(inc["created_at"]),
                )
            elif (
                inc["affected_node_id"] not in quarantined_set
                and inc["status"] == "CONTAINED"
                and inc["resolved_at"] is None
                and inc["source_type"] in {"structural", "shadowleak"}
            ):
                IncidentRepository.update_incident_status(
                    conn=conn,
                    workspace_id=workspace_id,
                    incident_id=str(inc["id"]),
                    status="INVESTIGATING",
                    resolved_at=None,
                )

        rows = IncidentRepository.list_incidents(conn, workspace_id)

    return _to_response_items(rows)


def _to_response_items(rows: list[dict[str, object]]) -> list[IncidentItemResponse]:
    return [
        IncidentItemResponse(
            id=str(row["id"]),
            workspace_id=str(row["workspace_id"]),
            severity=str(row["severity"]),  # type: ignore[arg-type]
            title=str(row["title"]),
            affected_component=str(row["affected_component"]),
            affected_node_id=str(row["affected_node_id"]),
            status=str(row["status"]),  # type: ignore[arg-type]
            vector=str(row["vector"]),
            source_type=str(row["source_type"]),  # type: ignore[arg-type]
            created_at=str(row["created_at"]),
            resolved_at=str(row["resolved_at"]) if row.get("resolved_at") else None,
        )
        for row in rows
    ]


def list_workspace_incidents(
    conn: DbConnection,
    workspace_id: str,
    severity: SeverityType | None = None,
    query: str | None = None,
    sync_first: bool = False,
) -> IncidentsResponse:
    """List workspace incidents without mutating SQLite unless sync_first=True is passed."""
    items = (
        sync_structural_incidents(conn, workspace_id)
        if sync_first
        else _project_workspace_incidents(conn, workspace_id)
    )

    if severity:
        items = [item for item in items if item.severity == severity]
    if query and query.strip():
        needle = query.strip().lower()
        items = [
            item
            for item in items
            if needle in item.title.lower()
            or needle in item.affected_component.lower()
            or needle in item.vector.lower()
            or needle in item.id.lower()
        ]

    return IncidentsResponse(
        workspace_id=workspace_id,
        incidents=items,
        provenance="COMPUTED",
    )


def update_incident_status(
    conn: DbConnection,
    workspace_id: str,
    incident_id: str,
    new_status: Literal["CONTAINED", "MITIGATED", "INVESTIGATING"],
) -> IncidentItemResponse:
    """Update an incident's status cleanly via repository, materializing structural incidents if needed."""
    with immediate_transaction(conn, lock_scope=f"workspace:{workspace_id}"):
        rows = IncidentRepository.list_incidents(conn, workspace_id)
        target = next((row for row in rows if str(row["id"]) == incident_id), None)
        if target is None:
            # Ensure derived structural incidents exist before checking unknown IDs.
            sync_structural_incidents(conn, workspace_id)
            rows = IncidentRepository.list_incidents(conn, workspace_id)
            target = next((row for row in rows if str(row["id"]) == incident_id), None)
        if target is None:
            raise ValueError(f"Incident '{incident_id}' not found in workspace '{workspace_id}'.")
        if str(target["source_type"]) == "whatif":
            raise ValueError(
                "Simulated WhatIf incidents cannot be manually transitioned; clear or quarantine the target node instead."
            )

        resolved_at = utc_now_iso() if new_status in {"CONTAINED", "MITIGATED"} else None
        IncidentRepository.update_incident_status(
            conn=conn,
            workspace_id=workspace_id,
            incident_id=incident_id,
            status=new_status,
            resolved_at=resolved_at,
        )
        updated_rows = IncidentRepository.list_incidents(conn, workspace_id)
        updated = next(row for row in updated_rows if str(row["id"]) == incident_id)
    return _to_response_items([updated])[0]
