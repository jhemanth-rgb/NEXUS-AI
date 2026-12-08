"""Idempotent workspace seeding from sample_systems/ architectures."""

from __future__ import annotations

from pathlib import Path

from app.core.config import WORKSPACE_SEED_CATALOG, WorkspaceSeedSpec
from app.db.database import connection_scope, immediate_transaction, init_db
from app.db.repositories import WorkspaceRepository
from app.services.auth_service import bootstrap_admin_from_env
from app.services.sample_loader import load_sample_architecture


def seed_workspaces(
    db_path: Path | None = None,
    catalog: tuple[WorkspaceSeedSpec, ...] = WORKSPACE_SEED_CATALOG,
    *,
    database_url: str | None = None,
) -> list[str]:
    """Seed missing workspace architectures idempotently; returns newly seeded IDs."""
    seeded_ids: list[str] = []

    with connection_scope(db_path, database_url=database_url) as conn:
        with immediate_transaction(conn, lock_scope="global:workspace_seed"):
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

    return seeded_ids


def initialize_and_seed_database(
    db_path: Path | None = None,
    *,
    database_url: str | None = None,
) -> Path | None:
    """Initialize database schema (SQLite or PostgreSQL) and seed workspaces & env admin."""
    resolved_path = init_db(db_path, database_url=database_url)
    seed_workspaces(resolved_path, database_url=database_url)
    with connection_scope(resolved_path, database_url=database_url) as conn:
        bootstrap_admin_from_env(conn)
    return resolved_path
