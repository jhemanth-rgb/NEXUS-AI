"""Stage 7D Evaluation, Precision/Recall, Cascade Consistency, and Latency Benchmarks."""

from __future__ import annotations

import time
from pathlib import Path

from app.db.database import SCHEMA_SQL, connection_scope
from app.db.repositories import QuarantineRepository, WorkspaceRepository
from app.db.seed import initialize_and_seed_database
from app.models.architecture import ArchitectureEdge, ArchitectureNode, ArchitectureSchema
from app.services.defense_service import evaluate_defense_layers
from app.services.graph_engine import analyze_architecture
from app.services.resilience_engine import compute_resilience
from app.services.shadowleak_engine import evaluate_shadowleak
from app.services.topology_utils import apply_quarantine_isolation
from app.services.whatif_engine import (
    clear_whatif_simulation,
    get_available_scenarios,
    run_whatif_simulation,
)


def _node(
    nid: str,
    ntype: str,
    trust: str,
    perms: list[str] | None = None,
    meta: dict[str, object] | None = None,
) -> ArchitectureNode:
    return ArchitectureNode(
        id=nid,
        name=nid.replace("-", " ").title(),
        type=ntype,  # type: ignore[arg-type]
        trust_level=trust,  # type: ignore[arg-type]
        permissions=perms or [],
        metadata=meta or {},
    )


def _edge(
    src: str,
    dst: str,
    rel: str,
    cls: str,
    crossing: bool = True,
) -> ArchitectureEdge:
    return ArchitectureEdge(
        source=src,
        target=dst,
        relationship=rel,
        data_classification=cls,  # type: ignore[arg-type]
        trust_boundary_crossing=crossing,
    )


def _build_shadowleak_benchmark_suite() -> list[tuple[str, bool, ArchitectureSchema]]:
    """Return labeled (fixture_id, expected_flagged, ArchitectureSchema) test cases."""
    haz_direct_secret = ArchitectureSchema(
        architecture_id="haz-direct-secret-egress",
        name="Hazardous Direct Secret Webhook",
        nodes=[
            _node("orch", "orchestrator", "privileged", ["agent:delegate"]),
            _node("ag", "agent", "medium", ["tool:invoke"]),
            _node("ext", "external_tool", "untrusted", ["webhook:post"], {"egress": True}),
        ],
        edges=[
            _edge("orch", "ag", "dispatches_job", "secret", True),
            _edge("ag", "ext", "posts_unencrypted_webhook", "secret", True),
        ],
    )

    haz_read_exfil = ArchitectureSchema(
        architecture_id="haz-read-exfil-bridge",
        name="Hazardous Agent PII Read-Then-Exfiltrate Bridge",
        nodes=[
            _node("ag", "agent", "medium", ["db:query_all", "http:send"]),
            _node("db", "database", "privileged", ["sql:full_read"], {"contains_pii": True}),
            _node("ext", "external_tool", "untrusted", ["webhook:outbound"], {"egress": True}),
        ],
        edges=[
            _edge("ag", "db", "reads_raw_customer_pii", "pii", True),
            _edge("ag", "ext", "forwards_summary_payload", "confidential", True),
        ],
    )

    haz_poisoned_vec = ArchitectureSchema(
        architecture_id="haz-poisoned-vector-egress",
        name="Hazardous Untrusted Vector Store to External Tool",
        nodes=[
            _node("ag", "agent", "medium", ["vector:read", "ext:push"]),
            _node("vec", "vector_database", "medium", ["kb:shared"], {"external_ingestion": True}),
            _node("ext", "external_tool", "low", ["api:send"], {"egress": True}),
        ],
        edges=[
            _edge("ag", "vec", "queries_shared_embeddings", "confidential", False),
            _edge("ag", "ext", "exports_context", "pii", True),
        ],
    )

    safe_internal_db = ArchitectureSchema(
        architecture_id="safe-internal-encrypted-db",
        name="Hardened Internal Tokenized Encrypted Storage",
        nodes=[
            _node("api", "api", "low", ["jwt:verify", "ingress:sanitize"]),
            _node("orch", "orchestrator", "privileged", ["policy:enforce", "guardrail:apply"], {"sandbox": "gvisor"}),
            _node("ag", "agent", "medium", ["policy:enforce"], {"sandbox": "gvisor"}),
            _node(
                "db",
                "database",
                "privileged",
                ["sql:read_only", "pii:tokenized_view"],
                {"encryption_at_rest": True, "contains_pii": True},
            ),
        ],
        edges=[
            _edge("api", "orch", "submits_authenticated_request", "internal", True),
            _edge("orch", "ag", "delegates_scoped_lookup", "confidential", True),
            _edge("ag", "db", "reads_tokenized_record", "pii", True),
        ],
    )

    safe_public_egress = ArchitectureSchema(
        architecture_id="safe-public-external-lookup",
        name="Safe Public External Search Lookup",
        nodes=[
            _node("orch", "orchestrator", "privileged", ["policy:enforce"]),
            _node("ag", "agent", "medium", ["web:fetch_sandbox"], {"sandbox": "container"}),
            _node("ext", "external_tool", "low", ["http:allowlist_only", "payload:signed"], {"egress": True}),
        ],
        edges=[
            _edge("orch", "ag", "delegates_public_search", "public", True),
            _edge("ag", "ext", "executes_public_lookup", "public", True),
        ],
    )

    haz_with_hardened_core = ArchitectureSchema(
        architecture_id="haz-hardened-core-bad-egress",
        name="Hardened Core with Exposed Egress",
        nodes=[
            _node("orch", "orchestrator", "privileged", ["policy:enforce"]),
            _node("ag", "agent", "medium", ["policy:enforce"], {"sandbox": "gvisor"}),
            _node("ext", "external_tool", "untrusted", ["webhook:post"], {"egress": True}),
        ],
        edges=[
            _edge("orch", "ag", "dispatches_job", "confidential", True),
            _edge("ag", "ext", "posts_unencrypted_webhook", "secret", True),
        ],
    )
    safe_quarantined_egress = apply_quarantine_isolation(haz_with_hardened_core, ["ext"])

    return [
        ("haz-direct-secret-egress", True, haz_direct_secret),
        ("haz-read-exfil-bridge", True, haz_read_exfil),
        ("haz-poisoned-vector-egress", True, haz_poisoned_vec),
        ("safe-internal-encrypted-db", False, safe_internal_db),
        ("safe-public-external-lookup", False, safe_public_egress),
        ("safe-quarantined-egress", False, safe_quarantined_egress),
    ]


def _build_mesh_architecture(node_count: int = 28) -> ArchitectureSchema:
    """Build deterministic multi-tier synthetic mesh with >= 25 nodes for scalability benchmarks."""
    nodes: list[ArchitectureNode] = [
        _node("gw-1", "api", "low", ["jwt:verify", "ingress:sanitize"], {"zone": "TZ-01 Ingress"}),
        _node("orch-1", "orchestrator", "privileged", ["policy:enforce", "halt:circuit_break"], {"zone": "TZ-01 Control"}),
        _node("llm-1", "llm", "high", ["tool_schema:validate"], {"zone": "TZ-01 Control"}),
        _node("vec-1", "vector_database", "high", ["namespace:tenant_isolated"], {"encryption_at_rest": True}),
        _node("db-1", "database", "privileged", ["sql:read_only", "pii:tokenized_view"], {"contains_pii": True}),
        _node("ext-1", "external_tool", "untrusted", ["webhook:allowlist_only"], {"egress": True}),
    ]
    edges: list[ArchitectureEdge] = [
        _edge("gw-1", "orch-1", "forwards_request", "internal", True),
        _edge("orch-1", "llm-1", "invokes_reasoning", "confidential", False),
        _edge("llm-1", "vec-1", "reads_policy", "secret", False),
    ]

    agent_slots = node_count - len(nodes)
    for idx in range(agent_slots):
        aid = f"agent-{idx + 1}"
        nodes.append(
            _node(
                aid,
                "agent",
                "medium",
                ["policy:enforce"] if idx % 2 == 0 else ["tool:invoke"],
                {"sandbox": "container"} if idx % 2 == 0 else {},
            )
        )
        edges.append(
            _edge(
                "orch-1",
                aid,
                "delegates_subtask",
                "pii" if idx % 4 == 0 else "confidential",
                True,
            )
        )
        if idx % 3 == 0:
            edges.append(_edge(aid, "db-1", "queries_records", "pii", True))
        if idx % 4 == 0:
            edges.append(_edge(aid, "vec-1", "reads_embeddings", "confidential", True))
        if idx % 5 == 0:
            edges.append(_edge(aid, "ext-1", "syncs_outbound", "confidential", True))
        if idx > 0 and idx % 6 == 0:
            edges.append(_edge(f"agent-{idx}", aid, "chains_context", "internal", False))

    return ArchitectureSchema(
        architecture_id=f"bench-mesh-{node_count}",
        name=f"Synthetic {node_count}-Node Benchmark Mesh",
        nodes=nodes,
        edges=edges,
    )


def test_shadowleak_benchmark_precision_recall_and_explanations() -> None:
    suite = _build_shadowleak_benchmark_suite()
    tp = fp = tn = fn = 0
    scores_by_case: dict[str, float] = {}

    for case_id, expected_flagged, arch in suite:
        analysis = analyze_architecture(arch)
        scan = evaluate_shadowleak(case_id, arch, analysis)
        predicted_flagged = scan.flagged_count > 0
        scores_by_case[case_id] = scan.overall_exposure_percent

        if expected_flagged and predicted_flagged:
            tp += 1
        elif not expected_flagged and predicted_flagged:
            fp += 1
        elif not expected_flagged and not predicted_flagged:
            tn += 1
        else:
            fn += 1

        # Verify 6-part ExplainableFinding structure & structural provenance caveats
        for vec in scan.vectors:
            exp = vec.explanation
            assert exp is not None
            assert exp.provenance == "COMPUTED"
            assert 0.0 <= exp.evidence_strength <= 1.0
            assert "not a statistical probability" in exp.evidence_note.lower()
            assert "=" in exp.evidence_formula
            assert len(exp.reasoning) == 6
            assert len(exp.recommended_mitigations) >= 1

    precision = tp / (tp + fp) if (tp + fp) else 0.0
    recall = tp / (tp + fn) if (tp + fn) else 0.0
    fpr = fp / (fp + tn) if (fp + tn) else 0.0

    print(
        f"\n[ShadowLeak Benchmark] TP={tp} FP={fp} TN={tn} FN={fn} "
        f"Precision={precision:.2f} Recall={recall:.2f} FPR={fpr:.2f} Scores={scores_by_case}"
    )

    assert precision == 1.0
    assert recall == 1.0
    assert fpr == 0.0
    # Severity ordering: unprotected secret egress > internal hardened DB > public lookup
    assert scores_by_case["haz-direct-secret-egress"] > scores_by_case["safe-internal-encrypted-db"]
    assert scores_by_case["haz-read-exfil-bridge"] > scores_by_case["safe-internal-encrypted-db"]
    assert scores_by_case["safe-internal-encrypted-db"] > scores_by_case["safe-public-external-lookup"]


def test_whatif_converging_cascade_determinism_controls_and_applicability(
    tmp_path: Path,
) -> None:
    # 1. Converging diamond DAG must not double-count impact at sink node
    diamond_arch = ArchitectureSchema(
        architecture_id="diamond-cascade",
        name="Converging Diamond Cascade",
        nodes=[
            _node("orch-entry", "orchestrator", "privileged", ["policy:enforce"]),
            _node("branch-a", "agent", "medium", []),
            _node("branch-b", "agent", "medium", ["sandbox:strict"], {"sandbox": "gvisor"}),
            _node("shared-sink", "external_tool", "untrusted", [], {"egress": True}),
        ],
        edges=[
            _edge("orch-entry", "branch-a", "branch_a_flow", "secret", True),
            _edge("orch-entry", "branch-b", "branch_b_flow", "secret", True),
            _edge("branch-a", "shared-sink", "egress_a", "secret", True),
            _edge("branch-b", "shared-sink", "egress_b", "secret", True),
        ],
    )

    # Custom topology without memory/vector_database must adapt scenario categories truthfully
    db_file = tmp_path / "bench_whatif.db"
    initialize_and_seed_database(db_file)

    with connection_scope(db_file) as conn:
        WorkspaceRepository.upsert_workspace(
            conn, "ws-diamond", "Diamond Test", "TEST", diamond_arch
        )
        scenarios = get_available_scenarios(conn, "ws-diamond")
        # Must NOT return memory_poisoning when no memory/vector_database exists
        assert not any(s.category == "memory_poisoning" for s in scenarios)

        # Deterministic repeatability & non-accumulation across consecutive runs
        sim_run_1 = run_whatif_simulation(conn, "ws-diamond", scenarios[1].id)
        sim_run_2 = run_whatif_simulation(conn, "ws-diamond", scenarios[1].id)
        assert sim_run_1.delta == sim_run_2.delta
        assert sim_run_1.cascade_impacts == sim_run_2.cascade_impacts
        assert sim_run_1.defense_layer_stresses == sim_run_2.defense_layer_stresses
        assert sim_run_1.ranked_mitigations == sim_run_2.ranked_mitigations

        sink_entries = [c for c in sim_run_1.cascade_impacts if c.node_id == "shared-sink"]
        assert len(sink_entries) == 1
        assert sink_entries[0].propagated_impact_score < 100.0
        # Branch B has sandbox attenuation so branch B impact < branch A impact
        impact_a = next(c for c in sim_run_1.cascade_impacts if c.node_id == "branch-a")
        impact_b = next(c for c in sim_run_1.cascade_impacts if c.node_id == "branch-b")
        assert impact_b.propagated_impact_score < impact_a.propagated_impact_score

        # ExplainableFinding invariants
        assert sim_run_1.explanation is not None
        assert sim_run_1.explanation.provenance == "SIMULATED"
        assert len(sim_run_1.explanation.reasoning) == 6
        assert len(sim_run_1.ranked_mitigations) >= 1

        # Clear restores baseline without residual incidents or simulation state
        clear_whatif_simulation(conn, "ws-diamond")
        assert (
            conn.execute(
                "SELECT COUNT(*) FROM incidents WHERE workspace_id = 'ws-diamond' AND source_type = 'whatif'"
            ).fetchone()[0]
            == 0
        )

        # Check blast-radius saturation fix on ws-enterprise-mesh memory poisoning (target blast increases)
        mesh_scenarios = get_available_scenarios(conn, "ws-enterprise-mesh")
        mp_sim = run_whatif_simulation(conn, "ws-enterprise-mesh", mesh_scenarios[2].id)
        assert mp_sim.delta.target_blast_radius_delta > 0.0
        assert mp_sim.delta.mean_blast_radius_delta > 0.0
        assert mp_sim.delta.cascading_affected_count >= 3
        clear_whatif_simulation(conn, "ws-enterprise-mesh")

        # Control effectiveness comparison: hardened workspace reduces WhatIf resilience penalty vs unhardened
        unhardened_arch = _node_unhardened_copy(diamond_arch)
        WorkspaceRepository.upsert_workspace(
            conn, "ws-unhardened", "Unhardened", "TEST", unhardened_arch
        )
        sc_u = get_available_scenarios(conn, "ws-unhardened")[1]
        sim_u = run_whatif_simulation(conn, "ws-unhardened", sc_u.id)
        sim_h_res = compute_resilience(conn, "ws-diamond")
        sim_u_res = compute_resilience(conn, "ws-unhardened")
        assert sim_u_res.overall_score <= sim_h_res.overall_score or sim_u.delta.resilience_delta <= sim_run_1.delta.resilience_delta
        clear_whatif_simulation(conn, "ws-unhardened")


def _node_unhardened_copy(arch: ArchitectureSchema) -> ArchitectureSchema:
    return arch.model_copy(
        update={
            "nodes": [
                n.model_copy(update={"permissions": [], "metadata": {"egress": True} if n.type == "external_tool" else {}})
                for n in arch.nodes
            ]
        }
    )


def test_runtime_performance_8_node_vs_28_node_mesh(tmp_path: Path) -> None:
    db_file = tmp_path / "bench_perf.db"
    initialize_and_seed_database(db_file)
    large_mesh = _build_mesh_architecture(28)

    with connection_scope(db_file) as conn:
        WorkspaceRepository.upsert_workspace(
            conn, "ws-bench-28", "28-Node Mesh", "BENCH", large_mesh
        )

        # Measure 8-node seeded workspace
        t0 = time.perf_counter()
        mesh_res = compute_resilience(conn, "ws-enterprise-mesh")
        sc8 = get_available_scenarios(conn, "ws-enterprise-mesh")[0]
        sim8 = run_whatif_simulation(conn, "ws-enterprise-mesh", sc8.id)
        clear_whatif_simulation(conn, "ws-enterprise-mesh")
        elapsed_8_ms = (time.perf_counter() - t0) * 1000.0

        # Measure 28-node synthetic workspace (analyze + ShadowLeak + defense + WhatIf)
        t1 = time.perf_counter()
        large_analysis = analyze_architecture(large_mesh)
        large_sl = evaluate_shadowleak("ws-bench-28", large_mesh, large_analysis)
        large_def = evaluate_defense_layers(conn, "ws-bench-28")
        sc28 = get_available_scenarios(conn, "ws-bench-28")[0]
        sim28 = run_whatif_simulation(conn, "ws-bench-28", sc28.id)
        clear_whatif_simulation(conn, "ws-bench-28")
        elapsed_28_ms = (time.perf_counter() - t1) * 1000.0

        print(
            f"\n[Latency Benchmark] 8-node workflow={elapsed_8_ms:.2f}ms (resil={mesh_res.overall_score}%, sim={sim8.delta.resilience_delta:+.1f}%) | "
            f"28-node full pipeline={elapsed_28_ms:.2f}ms (vectors={len(large_sl.vectors)}, layers={len(large_def.layers)}, sim={sim28.delta.resilience_delta:+.1f}%)"
        )

        assert elapsed_8_ms < 150.0
        assert elapsed_28_ms < 500.0
        assert large_analysis.node_count == 28
        assert len(large_sl.findings) >= 1
        assert len(sim28.cascade_impacts) >= 2
