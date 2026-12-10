"""Idempotent workspace seeding from sample_systems/ architectures."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from pathlib import Path

from app.core.config import (
    DEMO_WORKSPACE_CATALOG,
    WORKSPACE_SEED_CATALOG,
    WorkspaceSeedSpec,
    settings,
)
from app.db.database import DbConnection, connection_scope, immediate_transaction, init_db
from app.db.repositories import (
    AnalysisRunRepository,
    ShadowLeakRepository,
    TelemetryRepository,
    WorkspaceRepository,
)
from app.models.architecture import ArchitectureSchema
from app.services.auth_service import bootstrap_admin_from_env
from app.services.incident_service import sync_structural_incidents
from app.services.sample_loader import load_sample_architecture
from app.services.shadowleak_engine import run_shadowleak_scan
from app.services.telemetry_service import record_telemetry_event
from app.services.topology_utils import analyze_workspace_effective_topology


def _seed_synthetic_demo_telemetry(
    conn: DbConnection,
    workspace_id: str,
    architecture: ArchitectureSchema,
) -> None:
    """Seed deterministic synthetic attack telemetry once for an isolated demo workspace."""
    if TelemetryRepository.list_events(conn, workspace_id):
        return

    by_type: dict[str, list[str]] = {}
    for node in architecture.nodes:
        by_type.setdefault(node.type, []).append(node.id)

    api_id = by_type.get("api", [architecture.nodes[0].id])[0]
    orch_id = by_type.get("orchestrator", [api_id])[0]
    agents = by_type.get("agent", [orch_id])
    agent_a = agents[0]
    agent_b = agents[1] if len(agents) > 1 else agents[0]
    mem_ids = by_type.get("vector_database") or by_type.get("memory") or [orch_id]
    mem_id = mem_ids[0]
    ext_id = by_type.get("external_tool", [agent_b])[0]

    now = datetime.now(UTC)
    synthetic_samples: tuple[tuple[str, bool, float, str, str, int], ...] = (
        ("prompt_injection", True, 11.4, api_id, orch_id, 1),
        ("prompt_injection", True, 9.8, api_id, agent_a, 3),
        ("tool_hijack", True, 14.2, orch_id, agent_b, 5),
        ("shadow_exfil", False, 19.6, agent_b, ext_id, 8),
        ("memory_poisoning", True, 12.1, agent_a, mem_id, 12),
        ("shadow_exfil", True, 13.7, agent_a, ext_id, 16),
        ("tool_hijack", True, 10.5, agent_b, ext_id, 19),
        ("prompt_injection", True, 11.9, api_id, orch_id, 22),
    )
    for category, blocked, latency_ms, src_id, dst_id, hours_ago in synthetic_samples:
        ts = (now - timedelta(hours=hours_ago)).isoformat()
        record_telemetry_event(
            conn=conn,
            workspace_id=workspace_id,
            category=category,
            blocked=blocked,
            containment_ms=latency_ms,
            source_node_id=src_id,
            target_node_id=dst_id,
            timestamp=ts,
        )


def _seed_catalog_workspaces(
    db_path: Path | None,
    catalog: tuple[WorkspaceSeedSpec, ...],
    *,
    database_url: str | None = None,
    lock_scope: str = "global:workspace_seed",
    include_demo_telemetry: bool = False,
) -> list[str]:
    seeded_ids: list[str] = []

    with connection_scope(db_path, database_url=database_url) as conn:
        with immediate_transaction(conn, lock_scope=lock_scope):
            for spec in catalog:
                existing = WorkspaceRepository.get_workspace(conn, spec.id)
                if existing is not None:
                    continue

                architecture = load_sample_architecture(spec.architecture_file)
                WorkspaceRepository.upsert_workspace(
                    conn=conn,
                    workspace_id=spec.id,
                    name=spec.name,
                    environment=spec.environment,
                    architecture=architecture,
                )
                seeded_ids.append(spec.id)

        if include_demo_telemetry:
            for spec in catalog:
                with immediate_transaction(conn, lock_scope=f"workspace:{spec.id}"):
                    ws_record = WorkspaceRepository.get_workspace(conn, spec.id)
                    if ws_record is None:
                        continue
                    _seed_synthetic_demo_telemetry(conn, spec.id, ws_record.architecture)
                    if AnalysisRunRepository.get_latest_analysis(conn, spec.id) is None:
                        _, _, _, _, effective_analysis = analyze_workspace_effective_topology(
                            conn, spec.id
                        )
                        AnalysisRunRepository.save_analysis_run(conn, spec.id, effective_analysis)
                    if ShadowLeakRepository.get_latest_scan(conn, spec.id) is None:
                        run_shadowleak_scan(conn, spec.id)
                        sync_structural_incidents(conn, spec.id)

    return seeded_ids


def seed_workspaces(
    db_path: Path | None = None,
    catalog: tuple[WorkspaceSeedSpec, ...] = WORKSPACE_SEED_CATALOG,
    *,
    database_url: str | None = None,
) -> list[str]:
    """Seed missing workspace architectures idempotently; returns newly seeded IDs."""
    return _seed_catalog_workspaces(
        db_path,
        catalog,
        database_url=database_url,
        lock_scope="global:workspace_seed",
        include_demo_telemetry=False,
    )


def seed_demo_workspaces(
    db_path: Path | None = None,
    catalog: tuple[WorkspaceSeedSpec, ...] = DEMO_WORKSPACE_CATALOG,
    *,
    database_url: str | None = None,
) -> list[str]:
    """Idempotently seed isolated synthetic demo workspaces and telemetry when demo mode is enabled."""
    return _seed_catalog_workspaces(
        db_path,
        catalog,
        database_url=database_url,
        lock_scope="global:workspace_seed",
        include_demo_telemetry=True,
    )


def initialize_and_seed_database(
    db_path: Path | None = None,
    *,
    database_url: str | None = None,
) -> Path | None:
    """Initialize database schema (SQLite or PostgreSQL) and seed workspaces & env admin."""
    resolved_path = init_db(db_path, database_url=database_url)
    seed_workspaces(resolved_path, database_url=database_url)
    if settings.demo_enabled:
        seed_demo_workspaces(resolved_path, database_url=database_url)
    with connection_scope(resolved_path, database_url=database_url) as conn:
        bootstrap_admin_from_env(conn)
    return resolved_path
