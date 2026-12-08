"""Stage 6 End-to-End Integration, Counterfactual, Failure, and Persistence Tests."""

from __future__ import annotations

import time
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from app.core.config import WORKSPACE_SEED_CATALOG
from app.db.database import connection_scope
from app.main import create_app
from app.services.telemetry_service import record_telemetry_event


def _init_auth_env(monkeypatch: pytest.MonkeyPatch, db_path: Path) -> None:
    monkeypatch.setenv("NEXUS_DB_PATH", str(db_path))
    monkeypatch.setenv("NEXUS_AUTH_SECRET", "stage10-test-auth-signing-key-min-32-chars!!")
    monkeypatch.setenv("NEXUS_CORS_ORIGINS", "https://nexus.internal.example")
    monkeypatch.setenv("NEXUS_BOOTSTRAP_ADMIN_EMAIL", "admin@nexus.test")
    monkeypatch.setenv("NEXUS_BOOTSTRAP_ADMIN_PASSWORD", "AdminTestPass!2026")


def _auth_client(client: TestClient) -> TestClient:
    res = client.post(
        "/api/v1/auth/login",
        json={"email": "admin@nexus.test", "password": "AdminTestPass!2026"},
    )
    assert res.status_code == 200
    client.headers.update({"Authorization": f"Bearer {res.json()['access_token']}"})
    return client


def test_e2e_all_workspaces_isolated_and_fast(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _init_auth_env(monkeypatch, tmp_path / "e2e_ws.db")
    with TestClient(create_app()) as client:
        _auth_client(client)
        workspaces_res = client.get("/api/v1/workspaces")
        assert workspaces_res.status_code == 200
        ws_list = workspaces_res.json()["workspaces"]
        assert {w["id"] for w in ws_list} == {s.id for s in WORKSPACE_SEED_CATALOG}

        seen_nodes: dict[str, set[str]] = {}
        for spec in WORKSPACE_SEED_CATALOG:
            t0 = time.perf_counter()
            ov = client.get(f"/api/v1/workspaces/{spec.id}/overview?range=24H")
            elapsed_ms = (time.perf_counter() - t0) * 1000.0
            assert ov.status_code == 200
            assert elapsed_ms < 1000.0
            body = ov.json()
            assert body["workspace_id"] == spec.id
            assert body["attack_pressure"]["totals"]["total_events"] == 0
            assert body["shadowleak"]["provenance"] == "COMPUTED"
            assert body["resilience"]["provenance"] == "COMPUTED"
            arch = client.get(f"/api/v1/workspaces/{spec.id}/architecture").json()
            seen_nodes[spec.id] = {n["id"] for n in arch["architecture"]["nodes"]}

        # Workspaces maintain distinct node sets and never leak between tenants
        assert seen_nodes["ws-enterprise-mesh"] != seen_nodes["ws-finops-swarm"]
        assert seen_nodes["ws-finops-swarm"] != seen_nodes["ws-support-rag"]

        assert client.get("/api/v1/workspaces/nonexistent-ws/overview").status_code == 404


def test_e2e_quarantine_persistence_and_recovery_lifecycle(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    db_path = tmp_path / "e2e_quarantine.db"
    _init_auth_env(monkeypatch, db_path)

    with TestClient(create_app()) as client:
        _auth_client(client)
        baseline = client.get("/api/v1/workspaces/ws-enterprise-mesh/overview").json()
        baseline_score = baseline["resilience"]["overall_score"]
        assert baseline["quarantined_node_ids"] == []

        # Quarantine support-agent
        quar = client.post(
            "/api/v1/workspaces/ws-enterprise-mesh/nodes/support-agent/quarantine",
            json={"isolated": True, "reason": "Stage 6 E2E isolation"},
        )
        assert quar.status_code == 200
        q_body = quar.json()
        assert q_body["isolated"] is True
        assert q_body["quarantined_node_ids"] == ["support-agent"]
        assert q_body["resilience"]["overall_score"] > baseline_score

        # Invalid node rejected with 404
        bad_node = client.post(
            "/api/v1/workspaces/ws-enterprise-mesh/nodes/ghost-node/quarantine",
            json={"isolated": True, "reason": "Invalid"},
        )
        assert bad_node.status_code == 404

    # Simulate application/backend restart and verify persistence + recovery
    with TestClient(create_app()) as client_restarted:
        _auth_client(client_restarted)
        after_restart = client_restarted.get(
            "/api/v1/workspaces/ws-enterprise-mesh/overview"
        ).json()
        assert after_restart["quarantined_node_ids"] == ["support-agent"]
        assert after_restart["resilience"]["overall_score"] > baseline_score

        # Release quarantine and confirm recovery back to baseline
        rel = client_restarted.post(
            "/api/v1/workspaces/ws-enterprise-mesh/nodes/support-agent/quarantine",
            json={"isolated": False, "reason": "Stage 6 E2E release"},
        )
        assert rel.status_code == 200
        assert rel.json()["quarantined_node_ids"] == []
        assert rel.json()["resilience"]["overall_score"] == baseline_score


def test_e2e_whatif_all_scenarios_quarantine_guard_and_cleanup(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _init_auth_env(monkeypatch, tmp_path / "e2e_whatif.db")

    with TestClient(create_app()) as client:
        _auth_client(client)
        # Test all 3 scenarios in all 3 workspaces
        for spec in WORKSPACE_SEED_CATALOG:
            sc_list = client.get(
                f"/api/v1/workspaces/{spec.id}/whatif/scenarios"
            ).json()["scenarios"]
            assert len(sc_list) == 3

            for sc in sc_list:
                run_res = client.post(
                    f"/api/v1/workspaces/{spec.id}/whatif/run",
                    json={"scenario_id": sc["id"]},
                )
                assert run_res.status_code == 200
                sim = run_res.json()
                assert sim["provenance"] == "SIMULATED"
                assert sim["delta"]["resilience_delta"] < 0.0
                assert sim["delta"]["privacy_exposure_delta"] > 0.0

                # Active simulation endpoint and affected defense layer reflect state
                active = client.get(
                    f"/api/v1/workspaces/{spec.id}/whatif/active"
                ).json()
                assert active["active"] is True
                assert active["simulation"]["simulation_id"] == sim["simulation_id"]

                layers = client.get(
                    f"/api/v1/workspaces/{spec.id}/defense-layers"
                ).json()["layers"]
                target_layer = next(
                    layer for layer in layers if layer["id"] == sc["affected_layer_id"]
                )
                assert target_layer["status"] == "STRESSED"

                # Simulated WhatIf incident refuses manual incident lifecycle mutation
                incidents = client.get(
                    f"/api/v1/workspaces/{spec.id}/incidents"
                ).json()["incidents"]
                sim_incs = [inc for inc in incidents if inc["source_type"] == "whatif"]
                assert len(sim_incs) == 1
                bad_patch = client.patch(
                    f"/api/v1/workspaces/{spec.id}/incidents/{sim_incs[0]['id']}",
                    json={"status": "MITIGATED"},
                )
                assert bad_patch.status_code == 400

                # Clear removes simulation AND all source_type='whatif' incident markers
                clr = client.delete(f"/api/v1/workspaces/{spec.id}/whatif/active")
                assert clr.status_code == 200
                incidents_after = client.get(
                    f"/api/v1/workspaces/{spec.id}/incidents"
                ).json()["incidents"]
                assert not any(
                    inc["source_type"] == "whatif" for inc in incidents_after
                )

        # Consecutive WhatIf runs without clearing must not stack simulated incidents or shift baseline
        sc_a, sc_b = client.get(
            "/api/v1/workspaces/ws-enterprise-mesh/whatif/scenarios"
        ).json()["scenarios"][:2]
        sim_a = client.post(
            "/api/v1/workspaces/ws-enterprise-mesh/whatif/run",
            json={"scenario_id": sc_a["id"]},
        ).json()
        sim_b = client.post(
            "/api/v1/workspaces/ws-enterprise-mesh/whatif/run",
            json={"scenario_id": sc_b["id"]},
        ).json()
        assert (
            sim_b["delta"]["baseline_resilience_score"]
            == sim_a["delta"]["baseline_resilience_score"]
        )
        mesh_incs_during = client.get(
            "/api/v1/workspaces/ws-enterprise-mesh/incidents"
        ).json()["incidents"]
        assert len([i for i in mesh_incs_during if i["source_type"] == "whatif"]) == 1
        client.delete("/api/v1/workspaces/ws-enterprise-mesh/whatif/active")

        # Quarantining target node prevents counterfactual defense stress & cleans CONTAINED sim incident
        mesh_scenarios = client.get(
            "/api/v1/workspaces/ws-enterprise-mesh/whatif/scenarios"
        ).json()["scenarios"]
        target_sc = mesh_scenarios[0]
        client.post(
            f"/api/v1/workspaces/ws-enterprise-mesh/nodes/{target_sc['target_node_id']}/quarantine",
            json={"isolated": True, "reason": "Pre-quarantine WhatIf check"},
        )
        q_sim = client.post(
            "/api/v1/workspaces/ws-enterprise-mesh/whatif/run",
            json={"scenario_id": target_sc["id"]},
        ).json()
        assert q_sim["delta"]["resilience_delta"] == 0.0
        assert q_sim["delta"]["containment_delta"] == 0.0
        assert q_sim["delta"]["privacy_exposure_delta"] == 0.0

        client.delete("/api/v1/workspaces/ws-enterprise-mesh/whatif/active")
        mesh_incidents_after = client.get(
            "/api/v1/workspaces/ws-enterprise-mesh/incidents"
        ).json()["incidents"]
        assert not any(
            inc["source_type"] == "whatif" for inc in mesh_incidents_after
        )


def test_e2e_shadowleak_defense_incidents_and_telemetry_validation(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    db_path = tmp_path / "e2e_ops.db"
    _init_auth_env(monkeypatch, db_path)

    with TestClient(create_app()) as client:
        _auth_client(client)
        # ShadowLeak baseline + rescan + computed provenance
        sl_get = client.get("/api/v1/workspaces/ws-support-rag/shadowleak")
        assert sl_get.status_code == 200
        sl_scan = client.post("/api/v1/workspaces/ws-support-rag/shadowleak/scan")
        assert sl_scan.status_code == 200
        sl_body = sl_scan.json()
        assert sl_body["provenance"] == "COMPUTED"
        assert sl_body["flagged_count"] >= 1
        assert sl_body["scan_id"] != sl_get.json()["scan_id"]

        # Update all 4 defense layers and confirm persistence
        layers = client.get("/api/v1/workspaces/ws-support-rag/defense-layers").json()[
            "layers"
        ]
        assert len(layers) == 4
        for layer in layers:
            note = f"Verified Stage 6 policy for {layer['id']}"
            patch = client.patch(
                f"/api/v1/workspaces/ws-support-rag/defense-layers/{layer['id']}",
                json={"policy_note": note},
            )
            assert patch.status_code == 200
            assert patch.json()["policy_note"] == note

        # Valid and invalid incident status transitions
        incidents = client.get("/api/v1/workspaces/ws-support-rag/incidents").json()[
            "incidents"
        ]
        inc_id = incidents[0]["id"]
        for status_val in ("CONTAINED", "MITIGATED", "INVESTIGATING"):
            r = client.patch(
                f"/api/v1/workspaces/ws-support-rag/incidents/{inc_id}",
                json={"status": status_val},
            )
            assert r.status_code == 200
            assert r.json()["status"] == status_val
        assert (
            client.patch(
                f"/api/v1/workspaces/ws-support-rag/incidents/{inc_id}",
                json={"status": "CLOSED_INVALID"},
            ).status_code
            == 422
        )

        # Telemetry ingestion: valid across time ranges, invalid timestamps & foreign nodes rejected
        now = datetime.now(UTC)
        old_3d = (now - timedelta(days=3)).isoformat()
        recent_5m = (now - timedelta(minutes=5)).isoformat()
        assert (
            client.post(
                "/api/v1/workspaces/ws-support-rag/telemetry/events",
                json={
                    "category": "prompt_injection",
                    "blocked": True,
                    "containment_ms": 140.0,
                    "timestamp": recent_5m,
                },
            ).status_code
            == 201
        )
        assert (
            client.post(
                "/api/v1/workspaces/ws-support-rag/telemetry/events",
                json={
                    "category": "shadow_exfil",
                    "blocked": False,
                    "containment_ms": 0.0,
                    "timestamp": old_3d,
                },
            ).status_code
            == 201
        )

        p_1h = client.get(
            "/api/v1/workspaces/ws-support-rag/attack-pressure?range=1H"
        ).json()
        p_7d = client.get(
            "/api/v1/workspaces/ws-support-rag/attack-pressure?range=7D"
        ).json()
        assert p_1h["totals"]["total_events"] == 1
        assert p_7d["totals"]["total_events"] == 2

        # Invalid timestamp & foreign node checks at both API and service layers
        assert (
            client.post(
                "/api/v1/workspaces/ws-support-rag/telemetry/events",
                json={
                    "category": "prompt_injection",
                    "blocked": True,
                    "timestamp": "not-valid-iso",
                },
            ).status_code
            == 422
        )
        assert (
            client.post(
                "/api/v1/workspaces/ws-support-rag/telemetry/events",
                json={
                    "category": "prompt_injection",
                    "blocked": True,
                    "source_node_id": "orchestrator",
                },
            ).status_code
            == 404
        )

    with connection_scope(db_path) as conn:
        with pytest.raises(ValueError, match="Invalid ISO-8601"):
            record_telemetry_event(
                conn=conn,
                workspace_id="ws-support-rag",
                category="prompt_injection",
                blocked=True,
                timestamp="bad-ts",
            )
