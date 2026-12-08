"""ShadowLeak Engine: explainable NetworkX sensitive-data flow, bridge, and egress analyzer."""

from __future__ import annotations

from typing import Literal

from app.db.database import DbConnection
from app.db.repositories import ShadowLeakRepository, utc_now_iso
from app.models.architecture import (
    ArchitectureAnalysisResponse,
    ArchitectureEdge,
    ArchitectureNode,
    ArchitectureSchema,
    DataClassification,
)
from app.models.command_center import (
    ExplainableFinding,
    SeverityType,
    ShadowLeakScanResponse,
    ShadowLeakVector,
)
from app.services.graph_engine import (
    CLASSIFICATION_RANK,
    TRUST_LEVEL_RANK,
    build_architecture_graph,
    identify_read_exfil_bridges,
)
from app.services.topology_utils import analyze_workspace_effective_topology

CLASSIFICATION_BASE_RISK: dict[DataClassification, float] = {
    "public": 2.0,
    "internal": 8.0,
    "confidential": 20.0,
    "pii": 32.0,
    "secret": 42.0,
}

STORAGE_CONTROL_TOKENS: frozenset[str] = frozenset(
    {"tokenized", "masked", "read_only", "strict_row_policy", "tenant_isolated", "namespace"}
)

EGRESS_CONTROL_TOKENS: frozenset[str] = frozenset(
    {"allowlist", "signed", "attachment:disabled", "egress_dlp", "dlp"}
)

AGENT_CONTROL_TOKENS: frozenset[str] = frozenset(
    {"policy:enforce", "policy:dual_control", "guardrail", "halt:circuit_break", "tool_schema:validate"}
)


def _derive_pii_classes(
    highest: DataClassification,
    path_nodes: list[ArchitectureNode],
    reaches_external: bool,
    bridge_type: str,
) -> list[str]:
    classes: list[str] = []
    if highest == "secret":
        classes.append("SECRET_TOKEN")
    elif highest == "pii":
        classes.append("PII_RECORD")
    elif highest == "confidential":
        classes.append("CONFIDENTIAL_DATA")

    for node in path_nodes:
        if node.metadata.get("contains_pii") and "CUSTOMER_PII" not in classes:
            classes.append("CUSTOMER_PII")
        if node.type == "vector_database" and "EMBEDDING_CONTEXT" not in classes:
            classes.append("EMBEDDING_CONTEXT")
        if node.type == "memory" and "SESSION_MEMORY" not in classes:
            classes.append("SESSION_MEMORY")
    if bridge_type == "read_then_exfiltrate" and "READ_EXFIL_BRIDGE" not in classes:
        classes.append("READ_EXFIL_BRIDGE")
    if reaches_external and "EXTERNAL_EGRESS" not in classes:
        classes.append("EXTERNAL_EGRESS")

    return classes or ["INTERNAL_SIGNAL"]


def _evaluate_localized_controls(
    path_nodes: list[ArchitectureNode],
    edges_lookup: dict[tuple[str, str], list[ArchitectureEdge]],
    reaches_external: bool,
    bridge_type: Literal["directed_flow", "read_then_exfiltrate", "ingress_context"],
) -> tuple[float, list[str], list[str], str | None]:
    """Evaluate protections per hop and component role rather than flat whole-path keywords."""
    mitigation_credit = 0.0
    controls_found: list[str] = []
    unprotected_hops: list[str] = []

    origin = path_nodes[0]
    sink = path_nodes[-1]
    intermediaries = path_nodes[1:-1]

    # 1. Storage/Origin protections
    origin_perms = " ".join(origin.permissions).lower()
    if origin.type in {"database", "vector_database", "memory"}:
        if any(tok in origin_perms for tok in STORAGE_CONTROL_TOKENS):
            mitigation_credit += 6.5
            controls_found.append(f"{origin.name}: {', '.join(origin.permissions)}")
        else:
            unprotected_hops.append(f"{origin.name} (lacks tokenized/masked/tenant-isolated policy)")
        if origin.metadata.get("encryption_at_rest") or origin.metadata.get("encrypted"):
            mitigation_credit += 4.5
            controls_found.append(f"{origin.name}: encrypted at rest")
        else:
            unprotected_hops.append(f"{origin.name} (encryption_at_rest not declared)")
        if origin.metadata.get("external_ingestion"):
            unprotected_hops.append(f"{origin.name} (external_ingestion enabled — indirect injection risk)")

    # 2. Intermediary sandbox and policy enforcement
    for mid in intermediaries:
        mid_perms = " ".join(mid.permissions).lower()
        has_sandbox = bool(mid.metadata.get("sandbox"))
        has_policy = any(tok in mid_perms for tok in AGENT_CONTROL_TOKENS)
        if has_sandbox:
            mitigation_credit += 2.5
            controls_found.append(f"{mid.name}: sandbox={mid.metadata['sandbox']}")
        if has_policy:
            mitigation_credit += 2.5
            controls_found.append(f"{mid.name}: orchestration/schema guardrail")
        if mid.type in {"agent", "orchestrator"} and not (has_sandbox or has_policy):
            unprotected_hops.append(f"{mid.name} (no declared sandbox or policy guardrail)")

    # 3. Sink / Egress boundary protections & per-hop boundary checks
    sink_perms = " ".join(sink.permissions).lower()
    trust_exit: str | None = None
    for idx in range(len(path_nodes) - 1):
        u = path_nodes[idx]
        v = path_nodes[idx + 1]
        u_rank = TRUST_LEVEL_RANK[u.trust_level]
        v_rank = TRUST_LEVEL_RANK[v.trust_level]
        edge_list = edges_lookup.get((u.id, v.id), [])
        declared_crossing = any(e.trust_boundary_crossing for e in edge_list)
        if u_rank > v_rank and v.trust_level in {"low", "untrusted"}:
            trust_exit = f"{u.name} ({u.trust_level}) → {v.name} ({v.trust_level})"
        if u_rank != v_rank and not declared_crossing and edge_list:
            unprotected_hops.append(f"{u.name} → {v.name} (undeclared trust crossing)")

    if reaches_external:
        if any(tok in sink_perms for tok in EGRESS_CONTROL_TOKENS):
            mitigation_credit += 5.5
            controls_found.append(f"{sink.name}: egress allowlist/signing declared")
        else:
            unprotected_hops.append(f"{sink.name} (external egress lacks allowlist/signed/DLP control)")
        if not any(tok in sink_perms for tok in ("egress_dlp", "dlp", "masked", "tokenized")):
            unprotected_hops.append(f"{sink.name} (no output DLP/token-scrubbing permission declared)")
    elif sink.type in {"database", "vector_database", "memory"}:
        if any(tok in sink_perms for tok in STORAGE_CONTROL_TOKENS):
            mitigation_credit += 6.0
            controls_found.append(f"{sink.name}: storage scoping ({', '.join(sink.permissions)})")
        if sink.metadata.get("encryption_at_rest") or sink.metadata.get("encrypted"):
            mitigation_credit += 4.5
            controls_found.append(f"{sink.name}: encrypted at rest")
        if sink.metadata.get("external_ingestion"):
            unprotected_hops.append(f"{sink.name} (untrusted ingestion surface)")

    if bridge_type == "ingress_context" and not reaches_external:
        mitigation_credit += 6.0

    # Dedup preserving order
    dedup_unprotected = list(dict.fromkeys(unprotected_hops))
    dedup_controls = list(dict.fromkeys(controls_found))
    bounded_credit = min(28.0, mitigation_credit)
    return bounded_credit, dedup_controls, dedup_unprotected, trust_exit


def _compute_evidence_strength(
    highest: DataClassification,
    crosses_boundary: bool,
    trust_drop: int,
    path_nodes: list[ArchitectureNode],
) -> tuple[float, Literal["HIGH", "MODERATE", "LIMITED"], str]:
    cls_w = 0.35 if highest in {"secret", "pii"} else 0.25 if highest == "confidential" else 0.15
    boundary_w = 0.25 if (crosses_boundary or trust_drop > 0) else 0.10
    has_meta = any(
        bool(
            n.metadata.get("contains_pii")
            or n.metadata.get("egress")
            or n.metadata.get("external_ingestion")
            or n.metadata.get("encryption_at_rest")
            or n.metadata.get("encrypted")
        )
        for n in path_nodes
    )
    meta_w = 0.20 if has_meta else 0.05
    declared_perms = sum(1 for n in path_nodes if len(n.permissions) > 0)
    ctrl_w = 0.20 if declared_perms >= min(2, len(path_nodes)) else 0.10

    total = round(min(1.0, cls_w + boundary_w + meta_w + ctrl_w), 2)
    label: Literal["HIGH", "MODERATE", "LIMITED"] = (
        "HIGH" if total >= 0.80 else "MODERATE" if total >= 0.55 else "LIMITED"
    )
    formula = (
        f"classification_weight({cls_w:.2f}) + boundary_signal({boundary_w:.2f}) "
        f"+ store_egress_metadata({meta_w:.2f}) + permission_coverage({ctrl_w:.2f}) = {total:.2f}"
    )
    return total, label, formula


def _risk_to_severity(
    risk_percent: float,
    highest: DataClassification,
    reaches_external: bool,
    unprotected_count: int,
) -> tuple[Literal["FLAGGED", "GUARDED", "MASKED"], SeverityType]:
    if reaches_external and highest in {"secret", "pii"} and unprotected_count > 0:
        status: Literal["FLAGGED", "GUARDED", "MASKED"] = "FLAGGED"
    elif risk_percent >= 42.0:
        status = "FLAGGED"
    elif risk_percent >= 20.0:
        status = "GUARDED"
    else:
        status = "MASKED"

    if status == "FLAGGED" and (risk_percent >= 65.0 or (reaches_external and highest == "secret")):
        severity: SeverityType = "CRITICAL"
    elif status == "FLAGGED":
        severity = "HIGH"
    elif status == "GUARDED":
        severity = "MEDIUM"
    else:
        severity = "LOW"
    return status, severity


def _build_mitigations(
    path_nodes: list[ArchitectureNode],
    reaches_external: bool,
    bridge_type: str,
    unprotected_hops: list[str],
) -> list[str]:
    recs: list[str] = []
    origin = path_nodes[0]
    sink = path_nodes[-1]
    if bridge_type == "read_then_exfiltrate":
        recs.append(
            f"Decouple PII/secret read permissions from external egress capabilities on intermediary agents between {origin.name} and {sink.name}."
        )
    if reaches_external:
        recs.append(
            f"Enforce strict egress DLP scrubbing, tokenized payload schemas, and signed destination allowlists before {sink.name}."
        )
    if any("external_ingestion" in h for h in unprotected_hops):
        recs.append(
            f"Isolate untrusted ingestion namespaces and apply prompt-injection sanitization upstream of {origin.name}."
        )
    if any("encryption_at_rest" in h for h in unprotected_hops):
        recs.append(f"Enable encryption at rest and scoped tenant namespaces on {origin.name}.")
    if not recs:
        recs.append(
            f"Maintain least-privilege token scoping and periodic audit logging across {origin.name} → {sink.name}."
        )
    return recs[:4]


def _suppress_redundant_prefixes(
    candidates: list[dict[str, object]],
) -> tuple[list[dict[str, object]], int]:
    """Suppress contiguous prefix flows terminating on intermediate relays already covered by a longer path."""
    kept: list[dict[str, object]] = []
    suppressed = 0

    for item in candidates:
        path = list(item["path"])  # type: ignore[arg-type]
        terminal_type = str(item["terminal_type"])
        reaches_ext = bool(item["reaches_external"])
        cls_rank = CLASSIFICATION_RANK[item["highest_classification"]]  # type: ignore[index]

        if terminal_type in {"agent", "orchestrator"} and not reaches_ext:
            dominated = any(
                other is not item
                and len(list(other["path"])) > len(path)  # type: ignore[arg-type]
                and list(other["path"])[: len(path)] == path  # type: ignore[arg-type]
                and CLASSIFICATION_RANK[other["highest_classification"]] >= cls_rank  # type: ignore[index]
                for other in candidates
            )
            if dominated:
                suppressed += 1
                continue
        kept.append(item)

    return kept, suppressed


def evaluate_shadowleak(
    workspace_id: str,
    effective_arch: ArchitectureSchema,
    effective_analysis: ArchitectureAnalysisResponse,
    scan_id: str = "slscan-preview",
    scanned_at: str | None = None,
) -> ShadowLeakScanResponse:
    """Compute explainable ShadowLeak structural exposure vectors from NetworkX graph & metadata."""
    node_map = {n.id: n for n in effective_arch.nodes}
    graph = build_architecture_graph(effective_arch)
    edges_lookup: dict[tuple[str, str], list[ArchitectureEdge]] = {}
    for edge in effective_arch.edges:
        edges_lookup.setdefault((edge.source, edge.target), []).append(edge)

    raw_candidates: list[dict[str, object]] = []
    seen_paths: set[tuple[str, ...]] = set()

    # 1. Read-then-exfiltrate logical bridges (Agent reads sensitive store AND reaches egress)
    for bridge in identify_read_exfil_bridges(effective_arch, graph=graph, node_map=node_map):
        path = list(bridge["path"])  # type: ignore[arg-type]
        key = tuple(path)
        if key in seen_paths or len(path) < 2:
            continue
        seen_paths.add(key)
        raw_candidates.append(
            {
                "path": path,
                "path_names": list(bridge["path_names"]),  # type: ignore[arg-type]
                "highest_classification": bridge["highest_classification"],
                "crosses_trust_boundary": True,
                "reaches_external": True,
                "bridge_type": "read_then_exfiltrate",
                "terminal_type": node_map[path[-1]].type,
                "read_relationship": bridge["read_relationship"],
            }
        )

    # 2. Directed multi-hop paths from NetworkX analysis
    for flow in effective_analysis.sensitive_data_flow_paths:
        key = tuple(flow.path)
        if key in seen_paths or len(flow.path) < 2:
            continue
        origin_node = node_map.get(flow.path[0])
        terminal_node = node_map.get(flow.path[-1])
        if origin_node is None or terminal_node is None:
            continue
        seen_paths.add(key)

        actual_egress = (
            terminal_node.type == "external_tool"
            or terminal_node.trust_level in {"low", "untrusted"}
            or bool(terminal_node.metadata.get("egress"))
            or (terminal_node.type == "api" and flow.path[0] != terminal_node.id)
        )
        bridge_type: Literal["directed_flow", "read_then_exfiltrate", "ingress_context"] = (
            "ingress_context"
            if origin_node.type == "api" and not actual_egress
            else "directed_flow"
        )
        raw_candidates.append(
            {
                "path": list(flow.path),
                "path_names": list(flow.path_names),
                "highest_classification": flow.highest_classification,
                "crosses_trust_boundary": flow.crosses_trust_boundary,
                "reaches_external": actual_egress,
                "bridge_type": bridge_type,
                "terminal_type": terminal_node.type,
                "read_relationship": None,
            }
        )

    filtered_candidates, suppressed_count = _suppress_redundant_prefixes(raw_candidates)
    vectors: list[ShadowLeakVector] = []

    for idx, item in enumerate(filtered_candidates):
        path = list(item["path"])  # type: ignore[arg-type]
        path_nodes = [node_map[nid] for nid in path if nid in node_map]
        if len(path_nodes) < 2:
            continue

        highest: DataClassification = item["highest_classification"]  # type: ignore[assignment]
        crosses_boundary = bool(item["crosses_trust_boundary"])
        reaches_external = bool(item["reaches_external"])
        bridge_type: Literal["directed_flow", "read_then_exfiltrate", "ingress_context"] = item["bridge_type"]  # type: ignore[assignment]

        origin = path_nodes[0]
        sink = path_nodes[-1]
        trust_drop = max(0, TRUST_LEVEL_RANK[origin.trust_level] - TRUST_LEVEL_RANK[sink.trust_level])

        base = CLASSIFICATION_BASE_RISK[highest]
        egress_penalty = 22.0 if reaches_external else 0.0
        bridge_penalty = 8.0 if bridge_type == "read_then_exfiltrate" else 0.0
        trust_drop_penalty = min(14.0, trust_drop * 4.5)
        boundary_penalty = 10.0 if (crosses_boundary and trust_drop == 0) else 0.0
        hop_penalty = max(0, len(path) - 2) * 2.5

        mitigation_credit, controls_found, unprotected_hops, trust_exit = _evaluate_localized_controls(
            path_nodes=path_nodes,
            edges_lookup=edges_lookup,
            reaches_external=reaches_external,
            bridge_type=bridge_type,
        )
        unprotected_penalty = min(12.0, len(unprotected_hops) * 3.5)

        raw_score = (
            base
            + egress_penalty
            + bridge_penalty
            + trust_drop_penalty
            + boundary_penalty
            + hop_penalty
            + unprotected_penalty
            - mitigation_credit
        )
        # Inbound submission or hardened internal DB flows without external egress remain bounded
        if not reaches_external and mitigation_credit >= 10.0:
            raw_score = min(raw_score, 36.0)
        risk_percent = round(max(2.0, min(95.0, raw_score)), 1)

        status, severity = _risk_to_severity(
            risk_percent=risk_percent,
            highest=highest,
            reaches_external=reaches_external,
            unprotected_count=len(unprotected_hops),
        )
        pii_classes = _derive_pii_classes(highest, path_nodes, reaches_external, bridge_type)
        mitigations = _build_mitigations(path_nodes, reaches_external, bridge_type, unprotected_hops)
        ev_strength, ev_label, ev_formula = _compute_evidence_strength(
            highest=highest,
            crosses_boundary=crosses_boundary,
            trust_drop=trust_drop,
            path_nodes=path_nodes,
        )

        finding_id = f"SL-{workspace_id}-{origin.id}-{sink.id}-{idx + 1}".upper()
        channel_label = f"{origin.name} → {sink.name}"
        source_agent = " → ".join(item["path_names"])  # type: ignore[arg-type]

        reasoning = [
            f"1. Data at risk: {', '.join(pii_classes)} (highest edge classification: {highest}).",
            f"2. Origin: {origin.name} (type={origin.type}, trust={origin.trust_level}).",
            f"3. Traversed path ({bridge_type}): {source_agent}.",
            (
                f"4. Trust boundary exit: {trust_exit}."
                if trust_exit
                else f"4. Boundary posture: terminates at {sink.name} (trust={sink.trust_level}, external={reaches_external})."
            ),
            (
                f"5. Severity {severity} ({status}, score {risk_percent}%): base({base}) + egress({egress_penalty}) "
                f"+ bridge({bridge_penalty}) + trust_drop({trust_drop_penalty}) + unprotected({unprotected_penalty}) "
                f"- localized_controls({mitigation_credit}); unprotected checks={len(unprotected_hops)}."
            ),
            f"6. Recommended primary mitigation: {mitigations[0]}",
        ]
        evidence_items = list(controls_found)
        evidence_items.extend([f"Gap: {gap}" for gap in unprotected_hops])
        if item.get("read_relationship"):
            evidence_items.insert(0, f"Bridge read edge: {item['read_relationship']}")

        explanation = ExplainableFinding(
            finding_id=finding_id,
            category=f"shadowleak_{bridge_type}",
            severity=severity,
            evidence_strength=ev_strength,
            evidence_strength_label=ev_label,
            evidence_formula=ev_formula,
            data_at_risk=pii_classes,
            origin=f"{origin.name} ({origin.id})",
            affected_components=[n.id for n in path_nodes],
            propagation_or_flow_path=[n.id for n in path_nodes],
            trust_boundary_exit=trust_exit,
            evidence_items=evidence_items,
            reasoning=reasoning,
            recommended_mitigations=mitigations,
            provenance="COMPUTED",
        )

        vectors.append(
            ShadowLeakVector(
                id=f"sl-{idx + 1}",
                channel=channel_label,
                source_agent=source_agent,
                path=path,
                leak_risk_percent=risk_percent,
                pii_classes=pii_classes,
                highest_classification=highest,
                reaches_external=reaches_external,
                status=status,
                bridge_type=bridge_type,
                unprotected_hops=unprotected_hops,
                mitigation_summary=mitigations[0],
                explanation=explanation,
            )
        )

    vectors.sort(key=lambda v: v.leak_risk_percent, reverse=True)
    top_vectors = vectors[:8]

    if top_vectors:
        weighted = (top_vectors[0].leak_risk_percent * 0.5) + (
            (sum(v.leak_risk_percent for v in top_vectors) / len(top_vectors)) * 0.5
        )
        overall_exposure = round(min(95.0, weighted), 1)
    else:
        overall_exposure = 0.0

    flagged_count = sum(1 for v in top_vectors if v.status == "FLAGGED")
    findings = [v.explanation for v in top_vectors if v.explanation is not None]

    return ShadowLeakScanResponse(
        scan_id=scan_id,
        workspace_id=workspace_id,
        overall_exposure_percent=overall_exposure,
        flagged_count=flagged_count,
        vectors=top_vectors,
        provenance="COMPUTED",
        scanned_at=scanned_at or utc_now_iso(),
        findings=findings,
        suppressed_redundant_count=suppressed_count,
    )


def run_shadowleak_scan(
    conn: DbConnection,
    workspace_id: str,
) -> ShadowLeakScanResponse:
    """Execute a ShadowLeak scan on the workspace's effective graph and persist results."""
    _, _, effective_arch, _, effective_analysis = analyze_workspace_effective_topology(
        conn, workspace_id
    )
    computed = evaluate_shadowleak(workspace_id, effective_arch, effective_analysis)
    scan_id = ShadowLeakRepository.save_scan(
        conn=conn,
        workspace_id=workspace_id,
        overall_exposure_percent=computed.overall_exposure_percent,
        vectors=[v.model_dump() for v in computed.vectors],
    )
    return computed.model_copy(update={"scan_id": scan_id, "persisted": True})


def get_shadowleak_status(
    conn: DbConnection,
    workspace_id: str,
    *,
    persist_if_missing: bool = False,
) -> ShadowLeakScanResponse:
    """Return latest persisted ShadowLeak scan or perform a first-access evaluation.

    When no scan has been persisted yet, ``persist_if_missing=False`` (default for read
    endpoints) evaluates the baseline topology on demand in memory without writing to
    SQLite, returning ``persisted=False`` and an explicit scope note. Callers that intend
    to store a scan snapshot must set ``persist_if_missing=True`` or invoke
    ``run_shadowleak_scan``.
    """
    latest = ShadowLeakRepository.get_latest_scan(conn, workspace_id)
    if latest is None:
        if persist_if_missing:
            return run_shadowleak_scan(conn, workspace_id)
        _, _, effective_arch, _, effective_analysis = analyze_workspace_effective_topology(
            conn, workspace_id
        )
        computed = evaluate_shadowleak(
            workspace_id,
            effective_arch,
            effective_analysis,
            scan_id=f"sl-first-access-{workspace_id}",
        )
        return computed.model_copy(
            update={
                "persisted": False,
                "analysis_scope_note": (
                    "First-access read-only ShadowLeak baseline evaluated from declared graph "
                    "topology and metadata without persisting to SQLite; trigger POST /shadowleak/scan "
                    "to save a scan snapshot. Does not assert observed runtime data leakage."
                ),
            }
        )

    vectors = [ShadowLeakVector.model_validate(item) for item in latest["vectors"]]
    findings = [v.explanation for v in vectors if v.explanation is not None]
    return ShadowLeakScanResponse(
        scan_id=str(latest["id"]),
        workspace_id=workspace_id,
        overall_exposure_percent=float(latest["overall_exposure_percent"]),
        flagged_count=sum(1 for v in vectors if v.status == "FLAGGED"),
        vectors=vectors,
        provenance="COMPUTED",
        scanned_at=str(latest["created_at"]),
        persisted=True,
        findings=findings,
    )
