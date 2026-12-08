"""Tests for Stage 1 SQLite initialization, idempotent workspace seeding, and repositories."""

from __future__ import annotations

import sqlite3
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from app.db.database import connection_scope, init_db
from app.db.repositories import (
    AnalysisRunRepository,
    DefenseLayerRepository,
    IncidentRepository,
    QuarantineRepository,
    ShadowLeakRepository,
    TelemetryRepository,
    WhatIfRepository,
    WorkspaceRepository,
)
from app.db.seed import initialize_and_seed_database, seed_workspaces
from app.main import create_app
from app.services.graph_engine import analyze_architecture

EXPECTED_TABLES = {
    "workspaces",
    "node_quarantines",
    "analysis_runs",
    "defense_layers",
    "telemetry_events",
    "incidents",
    "shadowleak_scans",
    "whatif_simulations",
}


def test_init_db_creates_all_tables_and_enforces_foreign_keys(tmp_path: Path) -> None:
    db_file = tmp_path / "test_init.db"
    resolved = init_db(db_file)
    assert resolved == db_file
    assert db_file.exists()

    with connection_scope(db_file) as conn:
        rows = conn.execute(
            "SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%'"
        ).fetchall()
        table_names = {str(r["name"]) for r in rows}
        assert EXPECTED_TABLES.issubset(table_names)

        fk_status = conn.execute("PRAGMA foreign_keys").fetchone()[0]
        assert fk_status == 1

        with pytest.raises(sqlite3.IntegrityError):
            QuarantineRepository.set_quarantine(
                conn,
                workspace_id="non-existent-workspace",
                node_id="research-agent",
                isolated=True,
                reason="FK constraint check",
            )


def test_workspace_seeding_is_idempotent_and_seeds_all_three(tmp_path: Path) -> None:
    db_file = tmp_path / "test_seed.db"
    init_db(db_file)

    first_run = seed_workspaces(db_file)
    assert first_run == ["ws-enterprise-mesh", "ws-finops-swarm", "ws-support-rag"]

    with connection_scope(db_file) as conn:
        workspaces = WorkspaceRepository.list_workspaces(conn)
        assert len(workspaces) == 3
        by_id = {ws.id: ws for ws in workspaces}
        assert len(by_id["ws-enterprise-mesh"].architecture.nodes) == 8
        assert len(by_id["ws-finops-swarm"].architecture.nodes) == 8
        assert len(by_id["ws-support-rag"].architecture.nodes) == 8

        # Modify a workspace name to verify second seed does not overwrite existing rows
        WorkspaceRepository.upsert_workspace(
            conn=conn,
            workspace_id="ws-finops-swarm",
            name="FinOps Custom Name",
            environment=by_id["ws-finops-swarm"].environment,
            architecture=by_id["ws-finops-swarm"].architecture,
        )

    second_run = seed_workspaces(db_file)
    assert second_run == []

    with connection_scope(db_file) as conn:
        assert WorkspaceRepository.count_workspaces(conn) == 3
        finops = WorkspaceRepository.get_workspace(conn, "ws-finops-swarm")
        assert finops is not None
        assert finops.name == "FinOps Custom Name"


def test_repository_persistence_roundtrips(tmp_path: Path) -> None:
    db_file = tmp_path / "test_repos.db"
    initialize_and_seed_database(db_file)

    with connection_scope(db_file) as conn:
        ws = WorkspaceRepository.get_workspace(conn, "ws-enterprise-mesh")
        assert ws is not None

        # Quarantine persistence
        isolated = QuarantineRepository.set_quarantine(
            conn, ws.id, "research-agent", True, "Testing persistence"
        )
        assert isolated == ["research-agent"]
        assert QuarantineRepository.list_quarantined_nodes(conn, ws.id) == [
            "research-agent"
        ]
        released = QuarantineRepository.set_quarantine(
            conn, ws.id, "research-agent", False
        )
        assert released == []

        # Analysis run persistence
        analysis = analyze_architecture(ws.architecture)
        run_id = AnalysisRunRepository.save_analysis_run(conn, ws.id, analysis)
        latest = AnalysisRunRepository.get_latest_analysis(conn, ws.id)
        assert latest is not None
        assert latest[0] == run_id
        assert latest[1].node_count == 8

        # Defense layer persistence
        DefenseLayerRepository.upsert_defense_layer(
            conn=conn,
            workspace_id=ws.id,
            layer_id="input-filtering",
            name="Input Filtering",
            code="DL-01",
            status="HARDENED",
            policy_note="Prompt guard active",
            inspected_count=120,
            blocked_count=9,
            effectiveness=95.0,
        )
        layers = DefenseLayerRepository.list_defense_layers(conn, ws.id)
        assert len(layers) == 1
        assert layers[0]["blocked_count"] == 9

        # Telemetry & Incident persistence
        event_id = TelemetryRepository.record_event(
            conn, ws.id, "prompt_injection", blocked=True, containment_ms=145.0
        )
        assert event_id > 0
        assert len(TelemetryRepository.list_events(conn, ws.id)) == 1

        IncidentRepository.upsert_incident(
            conn=conn,
            incident_id="INC-DB-1",
            workspace_id=ws.id,
            severity="HIGH",
            title="Test structural incident",
            affected_component="Research Agent",
            affected_node_id="research-agent",
            status="CONTAINED",
            vector="DL-01",
            source_type="structural",
        )
        incidents = IncidentRepository.list_incidents(conn, ws.id)
        assert len(incidents) == 1
        assert incidents[0]["id"] == "INC-DB-1"

        # ShadowLeak & WhatIf persistence
        scan_id = ShadowLeakRepository.save_scan(
            conn, ws.id, 14.2, [{"channel": "egress", "leak_risk_percent": 14.2}]
        )
        latest_scan = ShadowLeakRepository.get_latest_scan(conn, ws.id)
        assert latest_scan is not None
        assert latest_scan["id"] == scan_id

        sim_id = WhatIfRepository.save_simulation(
            conn, ws.id, "sim-1", "WHATIF-01", "research-agent", {"delta": -5}
        )
        active_sim = WhatIfRepository.get_active_simulation(conn, ws.id)
        assert active_sim is not None
        assert active_sim["id"] == sim_id
        WhatIfRepository.clear_active_simulation(conn, ws.id)
        assert WhatIfRepository.get_active_simulation(conn, ws.id) is None


def test_fastapi_lifespan_initializes_database_and_preserves_phase1_routes(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    db_file = tmp_path / "lifespan.db"
    monkeypatch.setenv("NEXUS_DB_PATH", str(db_file))
    monkeypatch.setenv("NEXUS_AUTH_SECRET", "stage10-test-auth-signing-key-min-32-chars!!")
    monkeypatch.setenv("NEXUS_CORS_ORIGINS", "https://nexus.internal.example")
    monkeypatch.setenv("NEXUS_BOOTSTRAP_ADMIN_EMAIL", "admin@nexus.test")
    monkeypatch.setenv("NEXUS_BOOTSTRAP_ADMIN_PASSWORD", "AdminTestPass!2026")

    app = create_app()
    with TestClient(app) as lifespan_client:
        health_res = lifespan_client.get("/api/v1/health")
        assert health_res.status_code == 200
        assert health_res.json()["status"] == "ok"

        token = lifespan_client.post(
            "/api/v1/auth/login",
            json={"email": "admin@nexus.test", "password": "AdminTestPass!2026"},
        ).json()["access_token"]
        headers = {"Authorization": f"Bearer {token}"}

        sample_res = lifespan_client.get("/api/v1/architectures/sample", headers=headers)
        assert sample_res.status_code == 200
        analyze_res = lifespan_client.post(
            "/api/v1/architectures/analyze", json=sample_res.json(), headers=headers
        )
        assert analyze_res.status_code == 200
        assert analyze_res.json()["node_count"] == 8

    assert db_file.exists()
    with connection_scope(db_file) as conn:
        assert WorkspaceRepository.count_workspaces(conn) == 3
