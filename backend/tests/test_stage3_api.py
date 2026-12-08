"""Integration tests for all Stage 3 FastAPI routers and SQLite persistence."""

from __future__ import annotations

from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from app.main import create_app


@pytest.fixture()
def api_client(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Iterator[TestClient]:
    db_file = tmp_path / "stage3_api.db"
    monkeypatch.setenv("NEXUS_DB_PATH", str(db_file))
    monkeypatch.setenv("NEXUS_AUTH_SECRET", "stage10-test-auth-signing-key-min-32-chars!!")
    monkeypatch.setenv("NEXUS_CORS_ORIGINS", "https://nexus.internal.example")
    monkeypatch.setenv("NEXUS_BOOTSTRAP_ADMIN_EMAIL", "admin@nexus.test")
    monkeypatch.setenv("NEXUS_BOOTSTRAP_ADMIN_PASSWORD", "AdminTestPass!2026")
    application = create_app()
    with TestClient(application) as client:
        token = client.post(
            "/api/v1/auth/login",
            json={"email": "admin@nexus.test", "password": "AdminTestPass!2026"},
        ).json()["access_token"]
        client.headers.update({"Authorization": f"Bearer {token}"})
        yield client


def test_workspaces_list_and_architecture_retrieval(api_client: TestClient) -> None:
    list_res = api_client.get("/api/v1/workspaces")
    assert list_res.status_code == 200
    workspaces = list_res.json()["workspaces"]
    assert [ws["id"] for ws in workspaces] == [
        "ws-enterprise-mesh",
        "ws-finops-swarm",
        "ws-support-rag",
    ]

    arch_res = api_client.get("/api/v1/workspaces/ws-finops-swarm/architecture")
    assert arch_res.status_code == 200
    body = arch_res.json()
    assert body["workspace_id"] == "ws-finops-swarm"
    assert len(body["architecture"]["nodes"]) == 8
    assert body["latest_saved_analysis_id"] is None

    # Persist an analysis run
    analyze_res = api_client.post("/api/v1/workspaces/ws-finops-swarm/analyze")
    assert analyze_res.status_code == 200
    assert analyze_res.json()["node_count"] == 8

    after_arch = api_client.get("/api/v1/workspaces/ws-finops-swarm/architecture").json()
    assert after_arch["latest_saved_analysis_id"] is not None

    # Unknown workspace returns 404
    missing_res = api_client.get("/api/v1/workspaces/ws-unknown/architecture")
    assert missing_res.status_code == 404


def test_quarantine_persists_and_recalculates_posture_with_isolation(
    api_client: TestClient,
) -> None:
    baseline_res = api_client.get("/api/v1/workspaces/ws-enterprise-mesh/resilience").json()
    baseline_sl = api_client.get("/api/v1/workspaces/ws-enterprise-mesh/shadowleak").json()

    # Invalid node returns 404
    bad_node = api_client.post(
        "/api/v1/workspaces/ws-enterprise-mesh/nodes/ghost-node/quarantine",
        json={"isolated": True, "reason": "Test"},
    )
    assert bad_node.status_code == 404

    # Quarantine external-tools in ws-enterprise-mesh
    q_res = api_client.post(
        "/api/v1/workspaces/ws-enterprise-mesh/nodes/external-tools/quarantine",
        json={"isolated": True, "reason": "Egress containment"},
    )
    assert q_res.status_code == 200
    q_body = q_res.json()
    assert q_body["quarantined_node_ids"] == ["external-tools"]
    assert q_body["resilience"]["overall_score"] > baseline_res["overall_score"]

    # ShadowLeak scan reflects blocked external egress
    after_sl = api_client.post(
        "/api/v1/workspaces/ws-enterprise-mesh/shadowleak/scan"
    ).json()
    assert after_sl["flagged_count"] < baseline_sl["flagged_count"]

    # Workspace isolation: ws-support-rag remains untouched
    rag_arch = api_client.get("/api/v1/workspaces/ws-support-rag/architecture").json()
    assert rag_arch["quarantined_node_ids"] == []

    # Release quarantine
    release_res = api_client.post(
        "/api/v1/workspaces/ws-enterprise-mesh/nodes/external-tools/quarantine",
        json={"isolated": False, "reason": ""},
    )
    assert release_res.status_code == 200
    assert release_res.json()["quarantined_node_ids"] == []


def test_telemetry_ingestion_and_defense_layer_updates(api_client: TestClient) -> None:
    now = datetime.now(UTC)
    create_res = api_client.post(
        "/api/v1/workspaces/ws-support-rag/telemetry/events",
        json={
            "category": "prompt_injection",
            "blocked": True,
            "containment_ms": 165.0,
            "source_node_id": "support-api",
            "target_node_id": "rag-orchestrator",
            "timestamp": (now - timedelta(minutes=5)).isoformat(),
        },
    )
    assert create_res.status_code == 201
    assert create_res.json()["event_id"] >= 1

    # Invalid category rejected with 422
    bad_ev = api_client.post(
        "/api/v1/workspaces/ws-support-rag/telemetry/events",
        json={"category": "unknown_attack", "blocked": True},
    )
    assert bad_ev.status_code == 422

    pressure_1h = api_client.get(
        "/api/v1/workspaces/ws-support-rag/attack-pressure?range=1H"
    )
    assert pressure_1h.status_code == 200
    assert pressure_1h.json()["totals"]["total_events"] == 1
    assert pressure_1h.json()["totals"]["total_blocked"] == 1

    # Other workspace has 0 events
    other_pressure = api_client.get(
        "/api/v1/workspaces/ws-finops-swarm/attack-pressure?range=1H"
    ).json()
    assert other_pressure["totals"]["total_events"] == 0

    # Defense layers reflect ingested event and allow policy note update
    layers = api_client.get("/api/v1/workspaces/ws-support-rag/defense-layers").json()[
        "layers"
    ]
    input_layer = next(l for l in layers if l["id"] == "input-filtering")
    assert input_layer["inspected_count"] == 1
    assert input_layer["blocked_count"] == 1

    patch_res = api_client.patch(
        "/api/v1/workspaces/ws-support-rag/defense-layers/input-filtering",
        json={"policy_note": "Enforced strict length and injection guardrail."},
    )
    assert patch_res.status_code == 200
    assert (
        patch_res.json()["policy_note"]
        == "Enforced strict length and injection guardrail."
    )

    missing_layer = api_client.patch(
        "/api/v1/workspaces/ws-support-rag/defense-layers/nonexistent",
        json={"policy_note": "Test"},
    )
    assert missing_layer.status_code == 404


def test_incidents_and_risk_matrix_endpoints(api_client: TestClient) -> None:
    inc_res = api_client.get("/api/v1/workspaces/ws-enterprise-mesh/incidents")
    assert inc_res.status_code == 200
    incidents = inc_res.json()["incidents"]
    assert len(incidents) >= 3

    target_id = incidents[0]["id"]
    patch_res = api_client.patch(
        f"/api/v1/workspaces/ws-enterprise-mesh/incidents/{target_id}",
        json={"status": "MITIGATED"},
    )
    assert patch_res.status_code == 200
    assert patch_res.json()["status"] == "MITIGATED"

    filtered = api_client.get(
        "/api/v1/workspaces/ws-enterprise-mesh/incidents?q=Single%20Point"
    ).json()["incidents"]
    assert all("Single Point" in item["title"] for item in filtered)

    matrix_res = api_client.get("/api/v1/workspaces/ws-enterprise-mesh/risk-matrix")
    assert matrix_res.status_code == 200
    assert len(matrix_res.json()["cells"]) == 25
    assert matrix_res.json()["total_risks"] >= 1


def test_whatif_lifecycle_and_aggregated_overview(api_client: TestClient) -> None:
    scenarios_res = api_client.get(
        "/api/v1/workspaces/ws-enterprise-mesh/whatif/scenarios"
    )
    assert scenarios_res.status_code == 200
    scenarios = scenarios_res.json()["scenarios"]
    assert len(scenarios) == 3

    active_before = api_client.get(
        "/api/v1/workspaces/ws-enterprise-mesh/whatif/active"
    ).json()
    assert active_before["active"] is False
    assert active_before["simulation"] is None

    run_res = api_client.post(
        "/api/v1/workspaces/ws-enterprise-mesh/whatif/run",
        json={"scenario_id": scenarios[0]["id"]},
    )
    assert run_res.status_code == 200
    sim_body = run_res.json()
    assert sim_body["provenance"] == "SIMULATED"
    assert sim_body["delta"]["privacy_exposure_delta"] > 0.0

    active_after = api_client.get(
        "/api/v1/workspaces/ws-enterprise-mesh/whatif/active"
    ).json()
    assert active_after["active"] is True
    assert active_after["simulation"]["simulation_id"] == sim_body["simulation_id"]

    overview = api_client.get(
        "/api/v1/workspaces/ws-enterprise-mesh/overview?range=24H"
    )
    assert overview.status_code == 200
    ov_body = overview.json()
    assert ov_body["resilience"]["provenance"] == "SIMULATED"
    assert ov_body["active_simulation"] is not None
    assert len(ov_body["risk_matrix"]["cells"]) == 25

    clear_res = api_client.delete(
        "/api/v1/workspaces/ws-enterprise-mesh/whatif/active"
    )
    assert clear_res.status_code == 200
    assert clear_res.json()["cleared"] is True

    restored_res = api_client.get(
        "/api/v1/workspaces/ws-enterprise-mesh/resilience"
    ).json()
    assert restored_res["provenance"] == "COMPUTED"
