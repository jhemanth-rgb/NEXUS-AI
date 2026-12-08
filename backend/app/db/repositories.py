"""Typed database repository classes for NEXUS AI persistence (SQLite & PostgreSQL)."""

from __future__ import annotations

import json
import uuid
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any

from app.db.database import DbConnection, immediate_transaction
from app.models.architecture import ArchitectureAnalysisResponse, ArchitectureSchema


def utc_now_iso() -> str:
    """Return an ISO-8601 UTC timestamp string."""
    return datetime.now(UTC).isoformat()


@dataclass(frozen=True)
class WorkspaceRecord:
    """Persisted workspace metadata and validated architecture."""

    id: str
    name: str
    environment: str
    architecture: ArchitectureSchema
    created_at: str
    updated_at: str


class WorkspaceRepository:
    """Persistence operations for workspaces and their architecture specifications."""

    @staticmethod
    def upsert_workspace(
        conn: DbConnection,
        workspace_id: str,
        name: str,
        environment: str,
        architecture: ArchitectureSchema,
    ) -> WorkspaceRecord:
        now = utc_now_iso()
        arch_json = architecture.model_dump_json()

        conn.execute(
            """
            INSERT INTO workspaces (id, name, environment, architecture_json, created_at, updated_at)
            VALUES (?, ?, ?, ?, ?, ?)
            ON CONFLICT(id) DO UPDATE SET
                name = excluded.name,
                environment = excluded.environment,
                architecture_json = excluded.architecture_json,
                updated_at = excluded.updated_at
            """,
            (workspace_id, name, environment, arch_json, now, now),
        )
        row = conn.execute(
            "SELECT created_at FROM workspaces WHERE id = ?",
            (workspace_id,),
        ).fetchone()
        created_at = str(row["created_at"]) if row is not None else now

        return WorkspaceRecord(
            id=workspace_id,
            name=name,
            environment=environment,
            architecture=architecture,
            created_at=created_at,
            updated_at=now,
        )

    @staticmethod
    def get_workspace(
        conn: DbConnection, workspace_id: str
    ) -> WorkspaceRecord | None:
        row = conn.execute(
            "SELECT id, name, environment, architecture_json, created_at, updated_at FROM workspaces WHERE id = ?",
            (workspace_id,),
        ).fetchone()
        if row is None:
            return None
        return WorkspaceRecord(
            id=str(row["id"]),
            name=str(row["name"]),
            environment=str(row["environment"]),
            architecture=ArchitectureSchema.model_validate_json(
                str(row["architecture_json"])
            ),
            created_at=str(row["created_at"]),
            updated_at=str(row["updated_at"]),
        )

    @staticmethod
    def lock_workspace(conn: DbConnection, workspace_id: str) -> bool:
        """Acquire a PostgreSQL row-level lock on the workspace row when in a write transaction."""
        if getattr(conn, "dialect", "sqlite") == "postgresql":
            row = conn.execute(
                "SELECT id FROM workspaces WHERE id = ? FOR UPDATE",
                (workspace_id,),
            ).fetchone()
            return row is not None
        row = conn.execute(
            "SELECT id FROM workspaces WHERE id = ?",
            (workspace_id,),
        ).fetchone()
        return row is not None

    @staticmethod
    def list_workspaces(conn: DbConnection) -> list[WorkspaceRecord]:
        rows = conn.execute(
            "SELECT id, name, environment, architecture_json, created_at, updated_at FROM workspaces ORDER BY created_at ASC, id ASC"
        ).fetchall()
        return [
            WorkspaceRecord(
                id=str(row["id"]),
                name=str(row["name"]),
                environment=str(row["environment"]),
                architecture=ArchitectureSchema.model_validate_json(
                    str(row["architecture_json"])
                ),
                created_at=str(row["created_at"]),
                updated_at=str(row["updated_at"]),
            )
            for row in rows
        ]

    @staticmethod
    def count_workspaces(conn: DbConnection) -> int:
        row = conn.execute("SELECT COUNT(*) AS cnt FROM workspaces").fetchone()
        return int(row["cnt"]) if row is not None else 0


class QuarantineRepository:
    """Persistence operations for isolated/quarantined architecture nodes."""

    @staticmethod
    def set_quarantine(
        conn: DbConnection,
        workspace_id: str,
        node_id: str,
        isolated: bool,
        reason: str = "",
    ) -> list[str]:
        if isolated:
            conn.execute(
                """
                INSERT INTO node_quarantines (workspace_id, node_id, reason, isolated_at)
                VALUES (?, ?, ?, ?)
                ON CONFLICT(workspace_id, node_id) DO UPDATE SET
                    reason = excluded.reason,
                    isolated_at = excluded.isolated_at
                """,
                (workspace_id, node_id, reason, utc_now_iso()),
            )
        else:
            conn.execute(
                "DELETE FROM node_quarantines WHERE workspace_id = ? AND node_id = ?",
                (workspace_id, node_id),
            )
        return QuarantineRepository.list_quarantined_nodes(conn, workspace_id)

    @staticmethod
    def list_quarantined_nodes(
        conn: DbConnection, workspace_id: str
    ) -> list[str]:
        rows = conn.execute(
            "SELECT node_id FROM node_quarantines WHERE workspace_id = ? ORDER BY node_id ASC",
            (workspace_id,),
        ).fetchall()
        return [str(row["node_id"]) for row in rows]


class AnalysisRunRepository:
    """Persistence operations for NetworkX architecture analysis snapshots."""

    @staticmethod
    def save_analysis_run(
        conn: DbConnection,
        workspace_id: str,
        analysis: ArchitectureAnalysisResponse,
    ) -> str:
        run_id = f"run-{uuid.uuid4().hex[:12]}"
        conn.execute(
            """
            INSERT INTO analysis_runs (id, workspace_id, architecture_id, analysis_json, created_at)
            VALUES (?, ?, ?, ?, ?)
            """,
            (
                run_id,
                workspace_id,
                analysis.architecture_summary.architecture_id,
                analysis.model_dump_json(),
                utc_now_iso(),
            ),
        )
        return run_id

    @staticmethod
    def get_latest_analysis(
        conn: DbConnection, workspace_id: str
    ) -> tuple[str, ArchitectureAnalysisResponse, str] | None:
        row = conn.execute(
            """
            SELECT id, analysis_json, created_at
            FROM analysis_runs
            WHERE workspace_id = ?
            ORDER BY created_at DESC
            LIMIT 1
            """,
            (workspace_id,),
        ).fetchone()
        if row is None:
            return None
        return (
            str(row["id"]),
            ArchitectureAnalysisResponse.model_validate_json(str(row["analysis_json"])),
            str(row["created_at"]),
        )


class DefenseLayerRepository:
    """Persistence operations for workspace defense layer policies and counters."""

    @staticmethod
    def upsert_defense_layer(
        conn: DbConnection,
        workspace_id: str,
        layer_id: str,
        name: str,
        code: str,
        status: str,
        policy_note: str,
        inspected_count: int,
        blocked_count: int,
        effectiveness: float,
        *,
        preserve_existing_policy_note: bool = False,
    ) -> None:
        note_update_clause = (
            "defense_layers.policy_note"
            if preserve_existing_policy_note
            else "excluded.policy_note"
        )
        conn.execute(
            f"""
            INSERT INTO defense_layers (
                id, workspace_id, name, code, status, policy_note,
                inspected_count, blocked_count, effectiveness, updated_at
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(id, workspace_id) DO UPDATE SET
                name = excluded.name,
                code = excluded.code,
                status = excluded.status,
                policy_note = {note_update_clause},
                inspected_count = excluded.inspected_count,
                blocked_count = excluded.blocked_count,
                effectiveness = excluded.effectiveness,
                updated_at = excluded.updated_at
            """,
            (
                layer_id,
                workspace_id,
                name,
                code,
                status,
                policy_note,
                inspected_count,
                blocked_count,
                effectiveness,
                utc_now_iso(),
            ),
        )

    @staticmethod
    def list_defense_layers(
        conn: DbConnection, workspace_id: str
    ) -> list[dict[str, Any]]:
        rows = conn.execute(
            """
            SELECT id, workspace_id, name, code, status, policy_note,
                   inspected_count, blocked_count, effectiveness, updated_at
            FROM defense_layers
            WHERE workspace_id = ?
            ORDER BY code ASC
            """,
            (workspace_id,),
        ).fetchall()
        return [dict(row) for row in rows]


class TelemetryRepository:
    """Persistence operations for categorized attack telemetry events."""

    @staticmethod
    def record_event(
        conn: DbConnection,
        workspace_id: str,
        category: str,
        blocked: bool,
        containment_ms: float = 0.0,
        source_node_id: str | None = None,
        target_node_id: str | None = None,
        defense_layer_id: str | None = None,
        timestamp: str | None = None,
    ) -> int:
        ts = timestamp or utc_now_iso()
        params = (
            workspace_id,
            ts,
            category,
            1 if blocked else 0,
            containment_ms,
            source_node_id,
            target_node_id,
            defense_layer_id,
        )
        if getattr(conn, "dialect", "sqlite") == "postgresql":
            row = conn.execute(
                """
                INSERT INTO telemetry_events (
                    workspace_id, timestamp, category, blocked,
                    containment_ms, source_node_id, target_node_id, defense_layer_id
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                RETURNING id
                """,
                params,
            ).fetchone()
            return int(row["id"]) if row is not None else 0

        cursor = conn.execute(
            """
            INSERT INTO telemetry_events (
                workspace_id, timestamp, category, blocked,
                containment_ms, source_node_id, target_node_id, defense_layer_id
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """,
            params,
        )
        return int(cursor.lastrowid or 0)

    @staticmethod
    def list_events(
        conn: DbConnection, workspace_id: str
    ) -> list[dict[str, Any]]:
        rows = conn.execute(
            """
            SELECT id, workspace_id, timestamp, category, blocked,
                   containment_ms, source_node_id, target_node_id, defense_layer_id
            FROM telemetry_events
            WHERE workspace_id = ?
            ORDER BY timestamp DESC, id DESC
            """,
            (workspace_id,),
        ).fetchall()
        return [dict(row) for row in rows]


class IncidentRepository:
    """Persistence operations for structural and security incidents."""

    @staticmethod
    def upsert_incident(
        conn: DbConnection,
        incident_id: str,
        workspace_id: str,
        severity: str,
        title: str,
        affected_component: str,
        affected_node_id: str,
        status: str,
        vector: str,
        source_type: str,
        created_at: str | None = None,
    ) -> None:
        ts = created_at or utc_now_iso()
        conn.execute(
            """
            INSERT INTO incidents (
                id, workspace_id, severity, title, affected_component,
                affected_node_id, status, vector, source_type, created_at
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(id) DO UPDATE SET
                severity = excluded.severity,
                title = excluded.title,
                affected_component = excluded.affected_component,
                affected_node_id = excluded.affected_node_id,
                status = excluded.status,
                vector = excluded.vector
            """,
            (
                incident_id,
                workspace_id,
                severity,
                title,
                affected_component,
                affected_node_id,
                status,
                vector,
                source_type,
                ts,
            ),
        )

    @staticmethod
    def list_incidents(
        conn: DbConnection, workspace_id: str
    ) -> list[dict[str, Any]]:
        rows = conn.execute(
            """
            SELECT id, workspace_id, severity, title, affected_component,
                   affected_node_id, status, vector, source_type, created_at, resolved_at
            FROM incidents
            WHERE workspace_id = ?
            ORDER BY created_at DESC
            """,
            (workspace_id,),
        ).fetchall()
        return [dict(row) for row in rows]

    @staticmethod
    def update_incident_status(
        conn: DbConnection,
        workspace_id: str,
        incident_id: str,
        status: str,
        resolved_at: str | None = None,
    ) -> None:
        conn.execute(
            "UPDATE incidents SET status = ?, resolved_at = ? WHERE id = ? AND workspace_id = ?",
            (status, resolved_at, incident_id, workspace_id),
        )

    @staticmethod
    def delete_whatif_incidents(conn: DbConnection, workspace_id: str) -> int:
        cursor = conn.execute(
            "DELETE FROM incidents WHERE workspace_id = ? AND source_type = 'whatif'",
            (workspace_id,),
        )
        return int(cursor.rowcount)


class ShadowLeakRepository:
    """Persistence operations for ShadowLeak privacy scan snapshots."""

    @staticmethod
    def save_scan(
        conn: DbConnection,
        workspace_id: str,
        overall_exposure_percent: float,
        vectors: list[dict[str, Any]],
    ) -> str:
        scan_id = f"slscan-{uuid.uuid4().hex[:12]}"
        conn.execute(
            """
            INSERT INTO shadowleak_scans (id, workspace_id, overall_exposure_percent, vectors_json, created_at)
            VALUES (?, ?, ?, ?, ?)
            """,
            (
                scan_id,
                workspace_id,
                overall_exposure_percent,
                json.dumps(vectors),
                utc_now_iso(),
            ),
        )
        return scan_id

    @staticmethod
    def get_latest_scan(
        conn: DbConnection, workspace_id: str
    ) -> dict[str, Any] | None:
        row = conn.execute(
            """
            SELECT id, workspace_id, overall_exposure_percent, vectors_json, created_at
            FROM shadowleak_scans
            WHERE workspace_id = ?
            ORDER BY created_at DESC
            LIMIT 1
            """,
            (workspace_id,),
        ).fetchone()
        if row is None:
            return None
        return {
            "id": str(row["id"]),
            "workspace_id": str(row["workspace_id"]),
            "overall_exposure_percent": float(row["overall_exposure_percent"]),
            "vectors": json.loads(str(row["vectors_json"])),
            "created_at": str(row["created_at"]),
        }


class WhatIfRepository:
    """Persistence operations for WhatIf counterfactual simulation runs."""

    @staticmethod
    def save_simulation(
        conn: DbConnection,
        workspace_id: str,
        scenario_id: str,
        scenario_code: str,
        target_node_id: str,
        result: dict[str, Any],
        mark_active: bool = True,
    ) -> str:
        sim_id = f"whatif-{uuid.uuid4().hex[:12]}"
        with immediate_transaction(conn, lock_scope=f"workspace:{workspace_id}"):
            if getattr(conn, "dialect", "sqlite") == "postgresql":
                WorkspaceRepository.lock_workspace(conn, workspace_id)
            if mark_active:
                conn.execute(
                    "UPDATE whatif_simulations SET is_active = 0 WHERE workspace_id = ?",
                    (workspace_id,),
                )
            conn.execute(
                """
                INSERT INTO whatif_simulations (
                    id, workspace_id, scenario_id, scenario_code,
                    target_node_id, result_json, is_active, created_at
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    sim_id,
                    workspace_id,
                    scenario_id,
                    scenario_code,
                    target_node_id,
                    json.dumps(result),
                    1 if mark_active else 0,
                    utc_now_iso(),
                ),
            )
        return sim_id

    @staticmethod
    def get_active_simulation(
        conn: DbConnection, workspace_id: str
    ) -> dict[str, Any] | None:
        row = conn.execute(
            """
            SELECT id, workspace_id, scenario_id, scenario_code, target_node_id, result_json, created_at
            FROM whatif_simulations
            WHERE workspace_id = ? AND is_active = 1
            ORDER BY created_at DESC
            LIMIT 1
            """,
            (workspace_id,),
        ).fetchone()
        if row is None:
            return None
        return {
            "id": str(row["id"]),
            "workspace_id": str(row["workspace_id"]),
            "scenario_id": str(row["scenario_id"]),
            "scenario_code": str(row["scenario_code"]),
            "target_node_id": str(row["target_node_id"]),
            "result": json.loads(str(row["result_json"])),
            "created_at": str(row["created_at"]),
        }

    @staticmethod
    def clear_active_simulation(conn: DbConnection, workspace_id: str) -> None:
        conn.execute(
            "UPDATE whatif_simulations SET is_active = 0 WHERE workspace_id = ?",
            (workspace_id,),
        )
