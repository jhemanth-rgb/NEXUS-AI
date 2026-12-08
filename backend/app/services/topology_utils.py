"""Shared topology transformation and workspace loading helpers for Phase 2 services."""

from __future__ import annotations

from collections.abc import Iterable

from app.db.database import DbConnection
from app.db.repositories import QuarantineRepository, WorkspaceRecord, WorkspaceRepository
from app.models.architecture import ArchitectureAnalysisResponse, ArchitectureSchema
from app.services.graph_engine import analyze_architecture


def require_workspace(conn: DbConnection, workspace_id: str) -> WorkspaceRecord:
    """Fetch a workspace record or raise ValueError if it does not exist."""
    record = WorkspaceRepository.get_workspace(conn, workspace_id)
    if record is None:
        raise ValueError(f"Workspace '{workspace_id}' was not found.")
    return record


def apply_quarantine_isolation(
    architecture: ArchitectureSchema,
    quarantined_node_ids: Iterable[str],
) -> ArchitectureSchema:
    """Return an effective ArchitectureSchema with edges touching quarantined nodes severed."""
    quarantined = set(quarantined_node_ids)
    if not quarantined:
        return architecture

    updated_nodes = [
        node.model_copy(
            update={
                "metadata": {
                    **node.metadata,
                    "quarantined": node.id in quarantined,
                }
            }
        )
        for node in architecture.nodes
    ]
    effective_edges = [
        edge
        for edge in architecture.edges
        if edge.source not in quarantined and edge.target not in quarantined
    ]

    return architecture.model_copy(
        update={
            "nodes": updated_nodes,
            "edges": effective_edges,
        }
    )


def analyze_workspace_effective_topology(
    conn: DbConnection,
    workspace_id: str,
) -> tuple[
    WorkspaceRecord,
    list[str],
    ArchitectureSchema,
    ArchitectureAnalysisResponse,
    ArchitectureAnalysisResponse,
]:
    """Compute both baseline and quarantine-adjusted NetworkX analyses for a workspace."""
    workspace = require_workspace(conn, workspace_id)
    quarantined_ids = QuarantineRepository.list_quarantined_nodes(conn, workspace_id)
    baseline_analysis = analyze_architecture(workspace.architecture)

    if quarantined_ids:
        effective_arch = apply_quarantine_isolation(workspace.architecture, quarantined_ids)
        effective_analysis = analyze_architecture(effective_arch)
    else:
        effective_arch = workspace.architecture
        effective_analysis = baseline_analysis

    return (
        workspace,
        quarantined_ids,
        effective_arch,
        baseline_analysis,
        effective_analysis,
    )
