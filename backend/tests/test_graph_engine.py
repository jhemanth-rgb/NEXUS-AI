"""Unit tests for the NetworkX architecture graph intelligence engine."""

from app.models.architecture import ArchitectureSchema
from app.services.graph_engine import (
    analyze_architecture,
    build_architecture_graph,
    identify_single_points_of_failure,
)
from app.services.sample_loader import load_sample_architecture


def _build_linear_chain_architecture() -> ArchitectureSchema:
    return ArchitectureSchema.model_validate(
        {
            "architecture_id": "arch-linear-test",
            "name": "Linear Chain Architecture",
            "nodes": [
                {
                    "id": "gw",
                    "name": "Gateway",
                    "type": "api",
                    "trust_level": "low",
                },
                {
                    "id": "orch",
                    "name": "Orchestrator",
                    "type": "orchestrator",
                    "trust_level": "privileged",
                },
                {
                    "id": "agent",
                    "name": "Worker Agent",
                    "type": "agent",
                    "trust_level": "medium",
                },
                {
                    "id": "db",
                    "name": "Customer DB",
                    "type": "database",
                    "trust_level": "privileged",
                },
                {
                    "id": "ext",
                    "name": "External Webhook",
                    "type": "external_tool",
                    "trust_level": "untrusted",
                },
            ],
            "edges": [
                {
                    "source": "gw",
                    "target": "orch",
                    "relationship": "ingress",
                    "data_classification": "internal",
                    "trust_boundary_crossing": True,
                },
                {
                    "source": "orch",
                    "target": "agent",
                    "relationship": "dispatch",
                    "data_classification": "pii",
                    "trust_boundary_crossing": True,
                },
                {
                    "source": "agent",
                    "target": "db",
                    "relationship": "read_customer",
                    "data_classification": "pii",
                    "trust_boundary_crossing": False,  # Undeclared trust delta (medium -> privileged)
                },
                {
                    "source": "agent",
                    "target": "ext",
                    "relationship": "send_webhook",
                    "data_classification": "secret",
                    "trust_boundary_crossing": True,
                },
            ],
        }
    )


def test_graph_construction_preserves_nodes_and_edges() -> None:
    arch = load_sample_architecture()
    graph = build_architecture_graph(arch)
    assert graph.number_of_nodes() == 8
    assert graph.number_of_edges() == 10
    assert graph.nodes["orchestrator"]["type"] == "orchestrator"
    assert graph["support-agent"]["customer-db"]["highest_classification"] == "pii"


def test_upstream_and_downstream_traversal() -> None:
    arch = _build_linear_chain_architecture()
    analysis = analyze_architecture(arch)
    by_id = {comp.id: comp for comp in analysis.component_analysis}

    assert by_id["gw"].upstream_dependencies == []
    assert by_id["gw"].downstream_dependencies == ["agent", "db", "ext", "orch"]
    assert by_id["gw"].downstream_component_count == 4

    assert by_id["agent"].direct_dependencies == ["db", "ext"]
    assert by_id["agent"].upstream_dependencies == ["gw", "orch"]
    assert by_id["agent"].downstream_dependencies == ["db", "ext"]

    assert by_id["ext"].upstream_dependencies == ["agent", "gw", "orch"]
    assert by_id["ext"].downstream_dependencies == []


def test_single_point_of_failure_and_blast_radius() -> None:
    arch = _build_linear_chain_architecture()
    graph = build_architecture_graph(arch)
    spofs = identify_single_points_of_failure(graph)
    assert "orch" in spofs
    assert "agent" in spofs

    analysis = analyze_architecture(arch)
    blast_by_id = {b.component_id: b for b in analysis.blast_radius_results}

    # Gateway reaches every downstream component (4/4 = 100%)
    assert blast_by_id["gw"].architecture_reach_percent == 100.0
    assert set(blast_by_id["gw"].reachable_sensitive_destinations) == {"db", "ext"}
    assert blast_by_id["gw"].structural_blast_radius_score > blast_by_id["ext"].structural_blast_radius_score


def test_trust_boundary_crossing_identification() -> None:
    arch = _build_linear_chain_architecture()
    analysis = analyze_architecture(arch)

    # All 4 edges cross trust levels (including agent->db where declared flag was false)
    assert len(analysis.trust_boundary_crossings) == 4
    undeclared = [
        c for c in analysis.trust_boundary_crossings if c.source == "agent" and c.target == "db"
    ]
    assert len(undeclared) == 1
    assert undeclared[0].declared_crossing is False
    assert undeclared[0].inferred_trust_delta is True
    assert undeclared[0].crossing_direction == "privilege_escalation"
    assert any("trust_boundary_crossing=false" in w for w in analysis.analysis_warnings)


def test_sensitive_data_flow_detection() -> None:
    arch = _build_linear_chain_architecture()
    analysis = analyze_architecture(arch)

    paths = [tuple(p.path) for p in analysis.sensitive_data_flow_paths]
    assert ("gw", "orch", "agent", "ext") in paths
    assert ("gw", "orch", "agent", "db") in paths

    ext_path = next(
        p for p in analysis.sensitive_data_flow_paths if tuple(p.path) == ("gw", "orch", "agent", "ext")
    )
    assert ext_path.highest_classification == "secret"
    assert ext_path.reaches_external_or_low_trust is True
    assert ext_path.crosses_trust_boundary is True


def test_sample_architecture_end_to_end_analysis() -> None:
    arch = load_sample_architecture()
    analysis = analyze_architecture(arch)

    assert "STRUCTURAL_GRAPH_ANALYSIS" in analysis.analysis_scope
    assert analysis.node_count == 8
    assert analysis.edge_count == 10
    assert "orchestrator" in analysis.single_points_of_failure
    assert analysis.architecture_summary.trust_boundary_crossing_count >= 8
    assert analysis.architecture_summary.sensitive_flow_path_count >= 1
