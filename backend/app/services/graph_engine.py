"""NetworkX-based structural graph intelligence engine for AI agent architectures."""

from __future__ import annotations

from collections import Counter

import networkx as nx

from app.core.config import settings
from app.models.architecture import (
    ArchitectureAnalysisResponse,
    ArchitectureEdge,
    ArchitectureNode,
    ArchitectureSchema,
    ArchitectureSummary,
    BlastRadiusResult,
    ComponentAnalysis,
    CriticalityIndicator,
    DataClassification,
    ReachabilitySummary,
    SensitiveDataFlowPath,
    TrustBoundaryCrossing,
    TrustLevel,
)

TRUST_LEVEL_RANK: dict[TrustLevel, int] = {
    "untrusted": 0,
    "low": 1,
    "medium": 2,
    "high": 3,
    "privileged": 4,
}

CLASSIFICATION_RANK: dict[DataClassification, int] = {
    "public": 0,
    "internal": 1,
    "confidential": 2,
    "pii": 3,
    "secret": 4,
}

SENSITIVE_CLASSIFICATIONS: frozenset[DataClassification] = frozenset(
    {"confidential", "pii", "secret"}
)

SENSITIVE_NODE_TYPES: frozenset[str] = frozenset(
    {"database", "vector_database", "memory", "external_tool"}
)


def build_architecture_graph(architecture: ArchitectureSchema) -> nx.DiGraph:
    """Convert a validated ArchitectureSchema into a directed NetworkX graph."""
    graph = nx.DiGraph(
        architecture_id=architecture.architecture_id,
        name=architecture.name,
        version=architecture.version,
    )

    for node in architecture.nodes:
        graph.add_node(
            node.id,
            name=node.name,
            type=node.type,
            trust_level=node.trust_level,
            permissions=list(node.permissions),
            metadata=dict(node.metadata),
        )

    bridge_cutoff = settings.graph_bridge_cutoff
    max_inspections = settings.graph_max_path_inspections
    inspected_bridge_paths = 0
    for edge in architecture.edges:
        if graph.has_edge(edge.source, edge.target):
            existing = graph[edge.source][edge.target]
            existing["relationships"].append(edge.relationship)
            existing["classifications"].append(edge.data_classification)
            existing["trust_boundary_crossing"] = (
                existing["trust_boundary_crossing"] or edge.trust_boundary_crossing
            )
            if (
                CLASSIFICATION_RANK[edge.data_classification]
                > CLASSIFICATION_RANK[existing["highest_classification"]]
            ):
                existing["highest_classification"] = edge.data_classification
        else:
            graph.add_edge(
                edge.source,
                edge.target,
                relationships=[edge.relationship],
                classifications=[edge.data_classification],
                highest_classification=edge.data_classification,
                trust_boundary_crossing=edge.trust_boundary_crossing,
            )

    return graph


def identify_single_points_of_failure(graph: nx.DiGraph) -> set[str]:
    """Identify structural single points of failure via undirected cut vertices and directed reachability."""
    node_count = graph.number_of_nodes()
    if node_count < 3:
        return set()

    spofs: set[str] = set(nx.articulation_points(graph.to_undirected()))

    # Also detect directed cut vertices where removal severs at least one upstream->downstream path
    for node_id in graph.nodes:
        if graph.in_degree(node_id) == 0 or graph.out_degree(node_id) == 0:
            continue

        predecessors = list(graph.predecessors(node_id))
        successors = list(graph.successors(node_id))
        reduced_view = graph.subgraph([n for n in graph.nodes if n != node_id])

        severs_directed_path = False
        for pred in predecessors:
            if pred not in reduced_view:
                continue
            reachable = nx.descendants(reduced_view, pred)
            if any(
                pred != succ and succ in reduced_view and succ not in reachable
                for succ in successors
            ):
                severs_directed_path = True
                break
        if severs_directed_path:
            spofs.add(node_id)

    return spofs


def identify_trust_boundary_crossings(
    architecture: ArchitectureSchema,
    node_map: dict[str, ArchitectureNode],
) -> list[TrustBoundaryCrossing]:
    """Identify edges crossing declared trust boundaries or differing node trust tiers."""
    crossings: list[TrustBoundaryCrossing] = []

    bridge_cutoff = settings.graph_bridge_cutoff
    max_inspections = settings.graph_max_path_inspections
    inspected_bridge_paths = 0
    for edge in architecture.edges:
        src_node = node_map[edge.source]
        tgt_node = node_map[edge.target]
        src_rank = TRUST_LEVEL_RANK[src_node.trust_level]
        tgt_rank = TRUST_LEVEL_RANK[tgt_node.trust_level]
        inferred_delta = src_rank != tgt_rank

        if not (edge.trust_boundary_crossing or inferred_delta):
            continue

        if tgt_rank > src_rank:
            direction = "privilege_escalation"
        elif tgt_rank < src_rank:
            direction = "downward_delegation"
        else:
            direction = "peer_zone_crossing"

        crossings.append(
            TrustBoundaryCrossing(
                source=edge.source,
                source_name=src_node.name,
                source_trust_level=src_node.trust_level,
                target=edge.target,
                target_name=tgt_node.name,
                target_trust_level=tgt_node.trust_level,
                relationship=edge.relationship,
                data_classification=edge.data_classification,
                declared_crossing=edge.trust_boundary_crossing,
                inferred_trust_delta=inferred_delta,
                crossing_direction=direction,
            )
        )

    return crossings


def _is_sensitive_data_destination(
    node_id: str,
    graph: nx.DiGraph,
    node_map: dict[str, ArchitectureNode],
    edges: list[ArchitectureEdge],
) -> bool:
    node = node_map[node_id]
    if node.type in SENSITIVE_NODE_TYPES:
        return True
    if graph.out_degree(node_id) == 0:
        return any(
            edge.target == node_id and edge.data_classification in SENSITIVE_CLASSIFICATIONS
            for edge in edges
        )
    return False


def identify_sensitive_data_flow_paths(
    graph: nx.DiGraph,
    architecture: ArchitectureSchema,
    node_map: dict[str, ArchitectureNode],
) -> list[SensitiveDataFlowPath]:
    """Identify directed simple paths carrying confidential, PII, or secret classifications."""
    if graph.number_of_edges() == 0:
        return []

    max_cutoff = min(max(graph.number_of_nodes(), 2), settings.graph_path_cutoff)
    max_inspections = settings.graph_max_path_inspections
    entry_nodes = [n for n in graph.nodes if graph.in_degree(n) == 0]
    source_candidates = entry_nodes if entry_nodes else list(graph.nodes)
    sink_candidates = [
        n
        for n in graph.nodes
        if graph.out_degree(n) == 0
        or node_map[n].type in SENSITIVE_NODE_TYPES
        or node_map[n].trust_level in {"untrusted", "low"}
    ]
    if not sink_candidates:
        sink_candidates = list(graph.nodes)

    discovered_paths: dict[tuple[str, ...], SensitiveDataFlowPath] = {}

    def record_path(path: list[str]) -> None:
        if len(path) < 2:
            return
        classifications: list[DataClassification] = []
        crosses_boundary = False
        for idx in range(len(path) - 1):
            u, v = path[idx], path[idx + 1]
            edge_data = graph[u][v]
            highest: DataClassification = edge_data["highest_classification"]
            classifications.append(highest)
            if (
                edge_data["trust_boundary_crossing"]
                or node_map[u].trust_level != node_map[v].trust_level
            ):
                crosses_boundary = True

        if not any(cls in SENSITIVE_CLASSIFICATIONS for cls in classifications):
            return

        highest_overall = max(classifications, key=lambda c: CLASSIFICATION_RANK[c])
        terminal = node_map[path[-1]]
        reaches_external_or_low = (
            terminal.type in {"external_tool", "api"}
            or terminal.trust_level in {"untrusted", "low"}
        )

        key = tuple(path)
        discovered_paths[key] = SensitiveDataFlowPath(
            path=path,
            path_names=[node_map[n].name for n in path],
            classifications=classifications,
            highest_classification=highest_overall,
            crosses_trust_boundary=crosses_boundary,
            reaches_external_or_low_trust=reaches_external_or_low,
        )

    inspected_paths = 0
    for src in source_candidates:
        for dst in sink_candidates:
            if src == dst:
                continue
            for path in nx.all_simple_paths(graph, source=src, target=dst, cutoff=max_cutoff):
                inspected_paths += 1
                record_path(path)
                if len(discovered_paths) >= 100 or inspected_paths >= max_inspections:
                    break
            if len(discovered_paths) >= 100 or inspected_paths >= max_inspections:
                break
        if len(discovered_paths) >= 100 or inspected_paths >= max_inspections:
            break

    # Ensure every direct sensitive edge is represented even inside cyclic topologies
    bridge_cutoff = settings.graph_bridge_cutoff
    max_inspections = settings.graph_max_path_inspections
    inspected_bridge_paths = 0
    for edge in architecture.edges:
        if edge.data_classification in SENSITIVE_CLASSIFICATIONS:
            key = (edge.source, edge.target)
            if key not in discovered_paths:
                record_path([edge.source, edge.target])

    sorted_paths = sorted(
        discovered_paths.values(),
        key=lambda p: (
            CLASSIFICATION_RANK[p.highest_classification],
            int(p.reaches_external_or_low_trust),
            int(p.crosses_trust_boundary),
            len(p.path),
        ),
        reverse=True,
    )
    return sorted_paths[:50]


def identify_read_exfil_bridges(
    architecture: ArchitectureSchema,
    graph: nx.DiGraph | None = None,
    node_map: dict[str, ArchitectureNode] | None = None,
) -> list[dict[str, object]]:
    """Detect agents bridging sensitive stores (read edge) and external/low-trust egress."""
    g = graph if graph is not None else build_architecture_graph(architecture)
    nodes = node_map if node_map is not None else {n.id: n for n in architecture.nodes}
    bridges: list[dict[str, object]] = []
    seen_keys: set[tuple[str, ...]] = set()

    store_types = {"database", "vector_database", "memory"}
    egress_ids = [
        nid
        for nid in g.nodes
        if nodes[nid].type == "external_tool"
        or nodes[nid].trust_level in {"low", "untrusted"}
        or bool(nodes[nid].metadata.get("egress"))
    ]

    bridge_cutoff = settings.graph_bridge_cutoff
    max_inspections = settings.graph_max_path_inspections
    inspected_bridge_paths = 0
    for edge in architecture.edges:
        src_node = nodes[edge.source]
        tgt_node = nodes[edge.target]

        # Pattern 1: Agent/orchestrator queries/reads a sensitive data store (edge points agent -> store)
        if (
            src_node.type in {"agent", "orchestrator", "llm"}
            and tgt_node.type in store_types
            and (
                edge.data_classification in SENSITIVE_CLASSIFICATIONS
                or bool(tgt_node.metadata.get("contains_pii"))
            )
        ):
            bridge_id = src_node.id
            store_id = tgt_node.id
            read_rel = edge.relationship
            read_cls = edge.data_classification
        # Pattern 2: Sensitive data store feeds directly into an agent/orchestrator
        elif (
            src_node.type in store_types
            and tgt_node.type in {"agent", "orchestrator"}
            and (
                edge.data_classification in SENSITIVE_CLASSIFICATIONS
                or bool(src_node.metadata.get("contains_pii"))
            )
        ):
            bridge_id = tgt_node.id
            store_id = src_node.id
            read_rel = edge.relationship
            read_cls = edge.data_classification
        else:
            continue

        store_node = nodes[store_id]
        for egress_id in egress_ids:
            if egress_id in {bridge_id, store_id}:
                continue
            for tail_path in nx.all_simple_paths(
                g, source=bridge_id, target=egress_id, cutoff=bridge_cutoff
            ):
                inspected_bridge_paths += 1
                if inspected_bridge_paths > max_inspections:
                    return bridges
                if store_id in tail_path:
                    continue
                # Require outbound segment to carry >= internal/confidential or bridge sensitive store
                tail_cls: list[DataClassification] = [read_cls]
                for idx in range(len(tail_path) - 1):
                    tail_cls.append(g[tail_path[idx]][tail_path[idx + 1]]["highest_classification"])

                logical_path = [store_id, *tail_path]
                key = tuple(logical_path)
                if key in seen_keys:
                    continue
                seen_keys.add(key)

                highest_cls = max(tail_cls, key=lambda c: CLASSIFICATION_RANK[c])
                if bool(store_node.metadata.get("contains_pii")) and CLASSIFICATION_RANK[highest_cls] < CLASSIFICATION_RANK["pii"]:
                    highest_cls = "pii"

                bridges.append(
                    {
                        "path": logical_path,
                        "path_names": [nodes[nid].name for nid in logical_path],
                        "classifications": tail_cls,
                        "highest_classification": highest_cls,
                        "read_relationship": read_rel,
                        "bridge_node_id": bridge_id,
                    }
                )
                if len(bridges) >= 24:
                    return bridges

    return bridges


def compute_blast_radius(
    graph: nx.DiGraph,
    architecture: ArchitectureSchema,
    node_map: dict[str, ArchitectureNode],
    spof_ids: set[str],
) -> list[BlastRadiusResult]:
    """Compute structural downstream blast-radius metrics for every node."""
    total_other_nodes = max(1, len(node_map) - 1)
    results: list[BlastRadiusResult] = []

    for node_id in graph.nodes:
        node = node_map[node_id]
        downstream = sorted(nx.descendants(graph, node_id))
        downstream_count = len(downstream)
        reach_percent = (
            round((downstream_count / total_other_nodes) * 100.0, 1)
            if len(node_map) > 1
            else 0.0
        )

        sensitive_dests = [
            dest_id
            for dest_id in downstream
            if _is_sensitive_data_destination(dest_id, graph, node_map, architecture.edges)
        ]

        subgraph_nodes = set(downstream) | {node_id}
        crosses_boundary = any(
            edge.source in subgraph_nodes
            and edge.target in subgraph_nodes
            and (
                edge.trust_boundary_crossing
                or node_map[edge.source].trust_level != node_map[edge.target].trust_level
            )
            for edge in architecture.edges
        )

        score = (
            (reach_percent * 0.45)
            + min(25.0, len(sensitive_dests) * 8.5)
            + (15.0 if crosses_boundary else 0.0)
            + (15.0 if node_id in spof_ids else 0.0)
        )
        bounded_score = round(min(100.0, score), 1)

        results.append(
            BlastRadiusResult(
                component_id=node_id,
                component_name=node.name,
                component_type=node.type,
                downstream_component_count=downstream_count,
                downstream_components=downstream,
                architecture_reach_percent=reach_percent,
                reachable_sensitive_destinations=sensitive_dests,
                crosses_trust_boundary=crosses_boundary,
                structural_blast_radius_score=bounded_score,
            )
        )

    results.sort(key=lambda r: r.structural_blast_radius_score, reverse=True)
    return results


def _classify_criticality(
    blast_score: float,
    is_spof: bool,
    sensitive_dest_count: int,
    downstream_count: int,
) -> CriticalityIndicator:
    if is_spof and (blast_score >= 60.0 or sensitive_dest_count >= 2):
        return "critical"
    if blast_score >= 70.0:
        return "critical"
    if is_spof or blast_score >= 45.0 or (downstream_count >= 2 and sensitive_dest_count >= 1):
        return "high"
    if blast_score >= 20.0 or downstream_count >= 1:
        return "medium"
    return "low"


def collect_structural_warnings(
    graph: nx.DiGraph,
    architecture: ArchitectureSchema,
    node_map: dict[str, ArchitectureNode],
    spof_ids: set[str],
    crossings: list[TrustBoundaryCrossing],
    sensitive_paths: list[SensitiveDataFlowPath],
) -> list[str]:
    """Generate transparent structural observations without fabricating security findings."""
    warnings: list[str] = []

    isolated = [n for n in graph.nodes if graph.degree(n) == 0]
    if isolated:
        warnings.append(
            f"Isolated components with zero edges detected: {', '.join(sorted(isolated))}."
        )

    if not nx.is_weakly_connected(graph) and graph.number_of_nodes() > 1:
        warnings.append(
            "Architecture graph is not weakly connected; multiple disconnected subgraphs exist."
        )

    if not nx.is_directed_acyclic_graph(graph):
        warnings.append(
            "Directed dependency cycle(s) detected in architecture topology."
        )

    undeclared_crossings = [
        f"{c.source}->{c.target}"
        for c in crossings
        if c.inferred_trust_delta and not c.declared_crossing
    ]
    if undeclared_crossings:
        warnings.append(
            "Edges connect differing trust levels while trust_boundary_crossing=false: "
            + ", ".join(undeclared_crossings)
            + "."
        )

    external_sensitive = [
        " -> ".join(p.path)
        for p in sensitive_paths
        if p.reaches_external_or_low_trust
    ]
    if external_sensitive:
        warnings.append(
            f"Structural sensitive-data flow path(s) reach external or low-trust nodes ({len(external_sensitive)} path(s))."
        )

    if spof_ids:
        warnings.append(
            f"Structural single point(s) of failure identified: {', '.join(sorted(spof_ids))}."
        )

    if len(architecture.edges) == 0:
        warnings.append("Architecture defines zero edges; dependency and flow metrics are empty.")

    return warnings


def analyze_architecture(architecture: ArchitectureSchema) -> ArchitectureAnalysisResponse:
    """Execute full NetworkX structural intelligence analysis on a validated architecture."""
    graph = build_architecture_graph(architecture)
    node_map = {node.id: node for node in architecture.nodes}

    spof_ids = identify_single_points_of_failure(graph)
    crossings = identify_trust_boundary_crossings(architecture, node_map)
    sensitive_paths = identify_sensitive_data_flow_paths(graph, architecture, node_map)
    blast_results = compute_blast_radius(graph, architecture, node_map, spof_ids)
    blast_by_id = {item.component_id: item for item in blast_results}

    component_analysis: list[ComponentAnalysis] = []
    critical_components: list[str] = []

    for node in architecture.nodes:
        direct_deps = sorted(graph.successors(node.id))
        direct_dependents = sorted(graph.predecessors(node.id))
        upstream = sorted(nx.ancestors(graph, node.id))
        downstream = sorted(nx.descendants(graph, node.id))
        blast = blast_by_id[node.id]
        is_spof = node.id in spof_ids

        criticality = _classify_criticality(
            blast_score=blast.structural_blast_radius_score,
            is_spof=is_spof,
            sensitive_dest_count=len(blast.reachable_sensitive_destinations),
            downstream_count=len(downstream),
        )
        if criticality in {"critical", "high"}:
            critical_components.append(node.id)

        component_analysis.append(
            ComponentAnalysis(
                id=node.id,
                name=node.name,
                type=node.type,
                trust_level=node.trust_level,
                in_degree=graph.in_degree(node.id),
                out_degree=graph.out_degree(node.id),
                direct_dependencies=direct_deps,
                direct_dependents=direct_dependents,
                upstream_dependencies=upstream,
                downstream_dependencies=downstream,
                downstream_component_count=len(downstream),
                reachable_sensitive_destinations=blast.reachable_sensitive_destinations,
                is_single_point_of_failure=is_spof,
                criticality_indicator=criticality,
            )
        )

    entry_nodes = sorted(n for n in graph.nodes if graph.in_degree(n) == 0)
    sink_nodes = sorted(n for n in graph.nodes if graph.out_degree(n) == 0)
    reachable_from_entries = {
        entry: sorted(nx.descendants(graph, entry)) for entry in entry_nodes
    }

    reachability_summary = ReachabilitySummary(
        entry_nodes=entry_nodes,
        sink_nodes=sink_nodes,
        is_weakly_connected=nx.is_weakly_connected(graph)
        if graph.number_of_nodes() > 0
        else False,
        has_cycles=not nx.is_directed_acyclic_graph(graph),
        connected_components_count=nx.number_weakly_connected_components(graph),
        reachable_from_entries=reachable_from_entries,
    )

    node_type_counts = dict(sorted(Counter(n.type for n in architecture.nodes).items()))
    classification_counts = dict(
        sorted(Counter(e.data_classification for e in architecture.edges).items())
    )
    max_blast = max(
        (b.structural_blast_radius_score for b in blast_results),
        default=0.0,
    )

    summary = ArchitectureSummary(
        architecture_id=architecture.architecture_id,
        name=architecture.name,
        version=architecture.version,
        description=architecture.description,
        node_types_distribution=node_type_counts,
        classification_distribution=classification_counts,
        trust_boundary_crossing_count=len(crossings),
        sensitive_flow_path_count=len(sensitive_paths),
        single_point_of_failure_count=len(spof_ids),
        max_blast_radius_score=max_blast,
    )

    warnings = collect_structural_warnings(
        graph=graph,
        architecture=architecture,
        node_map=node_map,
        spof_ids=spof_ids,
        crossings=crossings,
        sensitive_paths=sensitive_paths,
    )

    return ArchitectureAnalysisResponse(
        analysis_scope=(
            "STRUCTURAL_GRAPH_ANALYSIS (NetworkX): Deterministic topological dependency, "
            "reachability, trust-boundary, and blast-radius metrics. Structural analysis "
            "does not represent runtime threat detection or live vulnerability scanning."
        ),
        architecture_summary=summary,
        node_count=graph.number_of_nodes(),
        edge_count=len(architecture.edges),
        component_analysis=component_analysis,
        critical_components=sorted(critical_components),
        single_points_of_failure=sorted(spof_ids),
        reachability_summary=reachability_summary,
        blast_radius_results=blast_results,
        trust_boundary_crossings=crossings,
        sensitive_data_flow_paths=sensitive_paths,
        analysis_warnings=warnings,
    )
