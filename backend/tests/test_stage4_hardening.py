"""Stage 4 integration verification, restart persistence, and security hardening tests."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from app.main import create_app

EXPECTED_27_ROUTES = {
    "/api/v1/health",
    "/api/v1/health/ready",
    "/api/v1/auth/demo",
    "/api/v1/auth/login",
    "/api/v1/auth/logout",
    "/api/v1/auth/me",
    "/api/v1/auth/change-password",
    "/api/v1/auth/users",
    "/api/v1/auth/users/{user_id}",
    "/api/v1/auth/users/{user_id}/reset-password",
    "/api/v1/auth/workspaces/{workspace_id}/members/{user_id}",
    "/api/v1/architectures/sample",
    "/api/v1/architectures/validate",
    "/api/v1/architectures/analyze",
    "/api/v1/workspaces",
    "/api/v1/workspaces/{workspace_id}/architecture",
    "/api/v1/workspaces/{workspace_id}/analyze",
    "/api/v1/workspaces/{workspace_id}/nodes/{node_id}/quarantine",
    "/api/v1/workspaces/{workspace_id}/overview",
    "/api/v1/workspaces/{workspace_id}/resilience",
    "/api/v1/workspaces/{workspace_id}/defense-layers",
    "/api/v1/workspaces/{workspace_id}/defense-layers/{layer_id}",
    "/api/v1/workspaces/{workspace_id}/risk-matrix",
    "/api/v1/workspaces/{workspace_id}/attack-pressure",
    "/api/v1/workspaces/{workspace_id}/telemetry/events",
    "/api/v1/workspaces/{workspace_id}/incidents",
    "/api/v1/workspaces/{workspace_id}/incidents/{incident_id}",
    "/api/v1/workspaces/{workspace_id}/shadowleak",
    "/api/v1/workspaces/{workspace_id}/shadowleak/scan",
    "/api/v1/workspaces/{workspace_id}/whatif/scenarios",
    "/api/v1/workspaces/{workspace_id}/whatif/active",
    "/api/v1/workspaces/{workspace_id}/whatif/preview",
    "/api/v1/workspaces/{workspace_id}/whatif/run",
    "/api/v1/research/benchmarks",
}


def _auth_client_env(monkeypatch: pytest.MonkeyPatch, db_path: Path) -> None:
    monkeypatch.setenv("NEXUS_DB_PATH", str(db_path))
    monkeypatch.setenv("NEXUS_AUTH_SECRET", "stage10-test-auth-signing-key-min-32-chars!!")
    monkeypatch.setenv("NEXUS_CORS_ORIGINS", "https://nexus.internal.example")
    monkeypatch.setenv("NEXUS_BOOTSTRAP_ADMIN_EMAIL", "admin@nexus.test")
    monkeypatch.setenv("NEXUS_BOOTSTRAP_ADMIN_PASSWORD", "AdminTestPass!2026")


def _login_admin(client: TestClient) -> None:
    res = client.post(
        "/api/v1/auth/login",
        json={"email": "admin@nexus.test", "password": "AdminTestPass!2026"},
    )
    assert res.status_code == 200
    client.headers.update({"Authorization": f"Bearer {res.json()['access_token']}"})


def test_all_22_api_routes_registered() -> None:
    app = create_app()
    paths = set(app.openapi()["paths"].keys())
    assert EXPECTED_27_ROUTES == paths


@pytest.mark.parametrize(
    "workspace_id",
    ["ws-enterprise-mesh", "ws-finops-swarm", "ws-support-rag"],
)
def test_each_workspace_operates_independently(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, workspace_id: str
) -> None:
    _auth_client_env(monkeypatch, tmp_path / f"{workspace_id}.db")
    with TestClient(create_app()) as client:
        _login_admin(client)
        for range_opt in ("1H", "24H", "7D", "30D"):
            ov = client.get(f"/api/v1/workspaces/{workspace_id}/overview?range={range_opt}")
            assert ov.status_code == 200
            body = ov.json()
            assert body["workspace_id"] == workspace_id
            assert body["time_range"] == range_opt
            assert body["resilience"]["provenance"] == "COMPUTED"
            assert len(body["defense_layers"]["layers"]) == 4
            assert len(body["risk_matrix"]["cells"]) == 25
            assert body["shadowleak"]["provenance"] == "COMPUTED"


def test_sqlite_persistence_across_application_restart(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    db_file = tmp_path / "restart_persistence.db"
    _auth_client_env(monkeypatch, db_file)
    now = datetime.now(UTC)

    # First application lifecycle
    with TestClient(create_app()) as client_1:
        _login_admin(client_1)
        assert client_1.post("/api/v1/workspaces/ws-finops-swarm/analyze").status_code == 200
        assert (
            client_1.post(
                "/api/v1/workspaces/ws-finops-swarm/nodes/erp-connector/quarantine",
                json={"isolated": True, "reason": "Restart check"},
            ).status_code
            == 200
        )
        assert (
            client_1.patch(
                "/api/v1/workspaces/ws-finops-swarm/defense-layers/tool-permissions",
                json={"policy_note": "Persisted across restart."},
            ).status_code
            == 200
        )
        assert (
            client_1.post(
                "/api/v1/workspaces/ws-finops-swarm/telemetry/events",
                json={
                    "category": "tool_hijack",
                    "blocked": True,
                    "containment_ms": 210.0,
                    "source_node_id": "payout-agent",
                    "target_node_id": "erp-connector",
                    "timestamp": (now - timedelta(minutes=10)).isoformat(),
                },
            ).status_code
            == 201
        )
        incidents = client_1.get("/api/v1/workspaces/ws-finops-swarm/incidents").json()[
            "incidents"
        ]
        target_inc = incidents[0]["id"]
        assert (
            client_1.patch(
                f"/api/v1/workspaces/ws-finops-swarm/incidents/{target_inc}",
                json={"status": "MITIGATED"},
            ).status_code
            == 200
        )
        scenarios = client_1.get(
            "/api/v1/workspaces/ws-finops-swarm/whatif/scenarios"
        ).json()["scenarios"]
        sim_res = client_1.post(
            "/api/v1/workspaces/ws-finops-swarm/whatif/run",
            json={"scenario_id": scenarios[0]["id"]},
        )
        assert sim_res.status_code == 200
        sim_id = sim_res.json()["simulation_id"]

    # Second application lifecycle simulating process restart
    with TestClient(create_app()) as client_2:
        _login_admin(client_2)
        arch = client_2.get("/api/v1/workspaces/ws-finops-swarm/architecture").json()
        assert arch["quarantined_node_ids"] == ["erp-connector"]
        assert arch["latest_saved_analysis_id"] is not None

        layers = client_2.get("/api/v1/workspaces/ws-finops-swarm/defense-layers").json()[
            "layers"
        ]
        tool_layer = next(l for l in layers if l["id"] == "tool-permissions")
        assert tool_layer["policy_note"] == "Persisted across restart."

        pressure = client_2.get(
            "/api/v1/workspaces/ws-finops-swarm/attack-pressure?range=1H"
        ).json()
        assert pressure["totals"]["total_events"] == 1

        incidents_after = client_2.get(
            "/api/v1/workspaces/ws-finops-swarm/incidents"
        ).json()["incidents"]
        persisted_inc = next(i for i in incidents_after if i["id"] == target_inc)
        assert persisted_inc["status"] == "MITIGATED"

        active_sim = client_2.get(
            "/api/v1/workspaces/ws-finops-swarm/whatif/active"
        ).json()
        assert active_sim["active"] is True
        assert active_sim["simulation"]["simulation_id"] == sim_id


def test_cross_workspace_isolation_and_input_validation_hardening(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _auth_client_env(monkeypatch, tmp_path / "hardening.db")
    with TestClient(create_app()) as client:
        _login_admin(client)
        # Cross-workspace incident patching blocked
        mesh_incidents = client.get(
            "/api/v1/workspaces/ws-enterprise-mesh/incidents"
        ).json()["incidents"]
        foreign_inc_id = mesh_incidents[0]["id"]
        cross_patch = client.patch(
            f"/api/v1/workspaces/ws-finops-swarm/incidents/{foreign_inc_id}",
            json={"status": "MITIGATED"},
        )
        assert cross_patch.status_code == 404

        # Cross-workspace WhatIf scenario ID & target node ID blocked
        finops_scenarios = client.get(
            "/api/v1/workspaces/ws-finops-swarm/whatif/scenarios"
        ).json()["scenarios"]
        cross_sim = client.post(
            "/api/v1/workspaces/ws-enterprise-mesh/whatif/run",
            json={"scenario_id": finops_scenarios[0]["id"]},
        )
        assert cross_sim.status_code == 404

        cross_target = client.post(
            "/api/v1/workspaces/ws-enterprise-mesh/whatif/run",
            json={"target_node_id": "payout-agent"},
        )
        assert cross_target.status_code == 404

        # Cross-workspace telemetry node reference blocked
        cross_tel = client.post(
            "/api/v1/workspaces/ws-enterprise-mesh/telemetry/events",
            json={
                "category": "prompt_injection",
                "blocked": True,
                "source_node_id": "payout-agent",
            },
        )
        assert cross_tel.status_code == 404

        # Malformed request payloads return 422
        assert (
            client.post(
                "/api/v1/workspaces/ws-enterprise-mesh/telemetry/events",
                json={
                    "category": "prompt_injection",
                    "blocked": True,
                    "timestamp": "not-an-iso-timestamp",
                },
            ).status_code
            == 422
        )
        assert (
            client.post(
                "/api/v1/workspaces/ws-enterprise-mesh/telemetry/events",
                json={
                    "category": "prompt_injection",
                    "blocked": True,
                    "containment_ms": -10,
                },
            ).status_code
            == 422
        )
        assert (
            client.patch(
                "/api/v1/workspaces/ws-enterprise-mesh/defense-layers/input-filtering",
                json={"policy_note": "   "},
            ).status_code
            == 422
        )
        assert (
            client.get(
                "/api/v1/workspaces/ws-enterprise-mesh/attack-pressure?range=99Y"
            ).status_code
            == 422
        )

        # SQL injection-like strings safely fail with 404 or safe empty filtered list
        sqli_ws = client.get("/api/v1/workspaces/' OR '1'='1/overview")
        assert sqli_ws.status_code == 404
        sqli_q = client.get(
            "/api/v1/workspaces/ws-enterprise-mesh/incidents?q='; DROP TABLE workspaces; --"
        )
        assert sqli_q.status_code == 200
        assert sqli_q.json()["incidents"] == []
        assert len(client.get("/api/v1/workspaces").json()["workspaces"]) == 3
