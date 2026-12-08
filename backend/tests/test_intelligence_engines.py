"""Comprehensive unit tests for all 7 Stage 2 backend intelligence engines."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from pathlib import Path

from app.db.database import connection_scope
from app.db.repositories import QuarantineRepository
from app.db.seed import initialize_and_seed_database
from app.services.defense_service import (
    evaluate_defense_layers,
    update_defense_layer_policy,
)
from app.services.incident_service import (
    list_workspace_incidents,
    sync_structural_incidents,
    update_incident_status,
)
from app.services.resilience_engine import compute_resilience
from app.services.risk_engine import compute_risk_matrix
from app.services.shadowleak_engine import get_shadowleak_status, run_shadowleak_scan
from app.services.telemetry_service import get_attack_pressure, record_telemetry_event
from app.services.whatif_engine import (
    clear_whatif_simulation,
    get_available_scenarios,
    run_whatif_simulation,
)


def _setup_db(tmp_path: Path) -> Path:
    db_file = tmp_path / "stage2_engines.db"
    initialize_and_seed_database(db_file)
    return db_file


def test_shadowleak_detects_sensitive_flows_and_responds_to_quarantine(
    tmp_path: Path,
) -> None:
    db_file = _setup_db(tmp_path)
    with connection_scope(db_file) as conn:
        scan = run_shadowleak_scan(conn, "ws-enterprise-mesh")
        assert scan.provenance == "COMPUTED"
        assert scan.overall_exposure_percent > 0.0
        assert any(v.reaches_external for v in scan.vectors)
        assert scan.flagged_count >= 1

        # Cached retrieval returns persisted scan
        cached = get_shadowleak_status(conn, "ws-enterprise-mesh")
        assert cached.scan_id == scan.scan_id

        # Quarantining external-tools eliminates external egress sensitive paths
        QuarantineRepository.set_quarantine(
            conn, "ws-enterprise-mesh", "external-tools", True, "Block egress"
        )
        post_quarantine = run_shadowleak_scan(conn, "ws-enterprise-mesh")
        assert not any(v.reaches_external for v in post_quarantine.vectors)
        assert post_quarantine.flagged_count < scan.flagged_count


def test_risk_matrix_is_computed_from_graph_and_updates_on_quarantine(
    tmp_path: Path,
) -> None:
    db_file = _setup_db(tmp_path)
    with connection_scope(db_file) as conn:
        matrix = compute_risk_matrix(conn, "ws-enterprise-mesh")
        assert len(matrix.cells) == 25
        assert matrix.provenance == "COMPUTED"
        assert matrix.total_risks > 0

        # Isolating orchestrator (a major SPOF) changes matrix totals
        QuarantineRepository.set_quarantine(
            conn, "ws-enterprise-mesh", "orchestrator", True, "Isolate SPOF"
        )
        updated_matrix = compute_risk_matrix(conn, "ws-enterprise-mesh")
        assert updated_matrix.total_risks != matrix.total_risks


def test_defense_layers_evaluate_all_workspaces_and_telemetry(tmp_path: Path) -> None:
    db_file = _setup_db(tmp_path)
    with connection_scope(db_file) as conn:
        for ws_id in ("ws-enterprise-mesh", "ws-finops-swarm", "ws-support-rag"):
            result = evaluate_defense_layers(conn, ws_id)
            assert len(result.layers) == 4
            assert result.provenance == "COMPUTED"

        # Recording blocked telemetry updates layer counters
        for _ in range(5):
            record_telemetry_event(
                conn,
                "ws-finops-swarm",
                category="prompt_injection",
                blocked=True,
                containment_ms=180.0,
            )

        updated = evaluate_defense_layers(conn, "ws-finops-swarm")
        input_layer = next(l for l in updated.layers if l.id == "input-filtering")
        assert input_layer.inspected_count == 5
        assert input_layer.blocked_count == 5

        edited = update_defense_layer_policy(
            conn,
            "ws-finops-swarm",
            "input-filtering",
            policy_note="Strict dual-prompt inspection policy active.",
        )
        assert edited.policy_note == "Strict dual-prompt inspection policy active."


def test_telemetry_aggregation_buckets_real_events_without_mock_data(
    tmp_path: Path,
) -> None:
    db_file = _setup_db(tmp_path)
    now = datetime(2026, 12, 8, 12, 0, 0, tzinfo=UTC)

    with connection_scope(db_file) as conn:
        # Empty DB must return honest zero totals
        empty = get_attack_pressure(conn, "ws-support-rag", "24H", reference_now=now)
        assert empty.totals.total_events == 0
        assert empty.totals.block_rate_percent == 0.0
        assert len(empty.points) == 6

        record_telemetry_event(
            conn,
            "ws-support-rag",
            category="prompt_injection",
            blocked=True,
            containment_ms=200.0,
            timestamp=(now - timedelta(minutes=15)).isoformat(),
        )
        record_telemetry_event(
            conn,
            "ws-support-rag",
            category="shadow_exfil",
            blocked=False,
            containment_ms=0.0,
            timestamp=(now - timedelta(hours=2)).isoformat(),
        )
        record_telemetry_event(
            conn,
            "ws-support-rag",
            category="memory_poisoning",
            blocked=True,
            containment_ms=400.0,
            timestamp=(now - timedelta(days=2)).isoformat(),
        )

        res_1h = get_attack_pressure(conn, "ws-support-rag", "1H", reference_now=now)
        assert res_1h.totals.total_events == 1
        assert res_1h.totals.total_blocked == 1
        assert res_1h.totals.mean_containment_ms == 200.0

        res_24h = get_attack_pressure(conn, "ws-support-rag", "24H", reference_now=now)
        assert res_24h.totals.total_events == 2
        assert res_24h.totals.total_blocked == 1
        assert res_24h.totals.block_rate_percent == 50.0

        res_7d = get_attack_pressure(conn, "ws-support-rag", "7D", reference_now=now)
        assert res_7d.totals.total_events == 3
        assert res_7d.totals.mean_containment_ms == 300.0


def test_incident_service_syncs_and_updates_on_quarantine_and_patch(
    tmp_path: Path,
) -> None:
    db_file = _setup_db(tmp_path)
    with connection_scope(db_file) as conn:
        synced = sync_structural_incidents(conn, "ws-enterprise-mesh")
        assert len(synced) >= 3
        assert any(inc.source_type == "structural" for inc in synced)

        # Quarantining support-agent marks its structural/shadowleak incidents CONTAINED
        QuarantineRepository.set_quarantine(
            conn, "ws-enterprise-mesh", "support-agent", True, "Quarantine test"
        )
        after_quarantine = list_workspace_incidents(conn, "ws-enterprise-mesh")
        support_incs = [
            inc
            for inc in after_quarantine.incidents
            if inc.affected_node_id == "support-agent"
        ]
        assert support_incs
        assert all(inc.status == "CONTAINED" for inc in support_incs)

        # Manual status update persists
        first_id = after_quarantine.incidents[0].id
        patched = update_incident_status(
            conn, "ws-enterprise-mesh", first_id, "MITIGATED"
        )
        assert patched.status == "MITIGATED"
        assert patched.resolved_at is not None


def test_resilience_engine_varies_by_workspace_and_quarantine(tmp_path: Path) -> None:
    db_file = _setup_db(tmp_path)
    with connection_scope(db_file) as conn:
        res_mesh = compute_resilience(conn, "ws-enterprise-mesh")
        res_finops = compute_resilience(conn, "ws-finops-swarm")
        res_rag = compute_resilience(conn, "ws-support-rag")

        assert res_mesh.provenance == "COMPUTED"
        assert res_mesh.active_spof_count == 2
        assert res_finops.overall_score != res_rag.overall_score

        # Quarantining support-agent isolates external/CRM paths and boosts blast_radius_reduction & overall_score
        QuarantineRepository.set_quarantine(
            conn, "ws-enterprise-mesh", "support-agent", True, "Contain SPOF"
        )
        post_q = compute_resilience(conn, "ws-enterprise-mesh")
        assert post_q.quarantined_node_count == 1
        assert post_q.blast_radius_reduction > res_mesh.blast_radius_reduction
        assert post_q.overall_score > res_mesh.overall_score

        # Quarantining orchestrator further increases blast_radius_reduction and overall_score
        QuarantineRepository.set_quarantine(
            conn, "ws-enterprise-mesh", "orchestrator", True, "Isolate central planner"
        )
        post_orch = compute_resilience(conn, "ws-enterprise-mesh")
        assert post_orch.quarantined_node_count == 2
        assert post_orch.blast_radius_reduction > post_q.blast_radius_reduction
        assert post_orch.overall_score > post_q.overall_score

        # Quarantining research-agent as well leaves only isolated leaf edges with zero SPOFs
        QuarantineRepository.set_quarantine(
            conn, "ws-enterprise-mesh", "research-agent", True, "Isolate remaining agent bridge"
        )
        post_all_agents = compute_resilience(conn, "ws-enterprise-mesh")
        assert post_all_agents.active_spof_count == 0


def test_whatif_engine_computes_real_counterfactual_graph_deltas(
    tmp_path: Path,
) -> None:
    db_file = _setup_db(tmp_path)
    with connection_scope(db_file) as conn:
        scenarios = get_available_scenarios(conn, "ws-enterprise-mesh")
        assert len(scenarios) == 3

        egress_sim = run_whatif_simulation(
            conn, "ws-enterprise-mesh", scenario_id=scenarios[0].id
        )
        assert egress_sim.provenance == "SIMULATED"
        assert egress_sim.delta.privacy_exposure_delta > 0.0
        assert len(egress_sim.delta.newly_exposed_sensitive_paths) >= 1

        # Resilience & defense layers reflect active SIMULATED stress
        sim_resilience = compute_resilience(conn, "ws-enterprise-mesh")
        assert sim_resilience.provenance == "SIMULATED"
        sim_defense = evaluate_defense_layers(conn, "ws-enterprise-mesh")
        stressed = next(
            l for l in sim_defense.layers if l.id == scenarios[0].affected_layer_id
        )
        assert stressed.status == "STRESSED"

        # Clearing simulation restores COMPUTED baseline
        clear_whatif_simulation(conn, "ws-enterprise-mesh")
        restored = compute_resilience(conn, "ws-enterprise-mesh")
        assert restored.provenance == "COMPUTED"

        # If target node is quarantined first, counterfactual cannot add lateral egress paths
        QuarantineRepository.set_quarantine(
            conn, "ws-enterprise-mesh", scenarios[0].target_node_id, True, "Pre-isolated"
        )
        contained_sim = run_whatif_simulation(
            conn, "ws-enterprise-mesh", scenario_id=scenarios[0].id
        )
        assert contained_sim.delta.newly_exposed_sensitive_paths == []
        assert contained_sim.delta.blast_radius_delta == 0.0
