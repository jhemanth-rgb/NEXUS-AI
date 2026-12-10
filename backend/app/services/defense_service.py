"""Defense Layer Evaluation Service: derives guardrail effectiveness from topology and telemetry."""

from __future__ import annotations

from contextlib import nullcontext
from typing import Literal

from app.db.database import DbConnection, immediate_transaction
from app.db.repositories import (
    DefenseLayerRepository,
    TelemetryRepository,
    WhatIfRepository,
    utc_now_iso,
)
from app.models.command_center import DefenseLayerItem, DefenseLayersResponse
from app.services.topology_utils import analyze_workspace_effective_topology

LAYER_DEFINITIONS: tuple[dict[str, str], ...] = (
    {
        "id": "input-filtering",
        "name": "Input Filtering",
        "code": "DL-01 · PROMPT GUARD",
        "default_note": "Evaluates ingress API sanitization, prompt caps, and planner dispatch boundaries.",
    },
    {
        "id": "tool-permissions",
        "name": "Tool Permissions",
        "code": "DL-02 · LEAST PRIVILEGE",
        "default_note": "Verifies scoped capability tokens between autonomous agents and tools/databases.",
    },
    {
        "id": "memory-isolation",
        "name": "Memory Isolation",
        "code": "DL-03 · TENANT VAULT",
        "default_note": "Audits vector store and session memory namespace partitioning and encryption.",
    },
    {
        "id": "output-inspection",
        "name": "Output Inspection",
        "code": "DL-04 · EGRESS DLP",
        "default_note": "Inspects sensitive data flows (confidential/PII/secret) toward external egress.",
    },
)


def _clamp_pct(value: float) -> float:
    return round(max(30.0, min(99.5, value)), 1)


def _derive_layer_status(
    effectiveness: float,
    stressed_by_sim: bool,
) -> Literal["HARDENED", "ENFORCING", "STRESSED"]:
    if stressed_by_sim or effectiveness < 82.0:
        return "STRESSED"
    if effectiveness >= 91.0:
        return "HARDENED"
    return "ENFORCING"


def _compute_defense_layers_snapshot(
    conn: DbConnection,
    workspace_id: str,
    *,
    persist_metrics: bool,
    include_active_sim: bool = True,
) -> DefenseLayersResponse:
    """Evaluate workspace defense layer scores and optionally persist computed metrics."""
    _, quarantined_ids, effective_arch, _, effective_analysis = (
        analyze_workspace_effective_topology(conn, workspace_id)
    )
    events = TelemetryRepository.list_events(conn, workspace_id)
    existing_rows = {
        str(row["id"]): row
        for row in DefenseLayerRepository.list_defense_layers(conn, workspace_id)
    }
    active_sim = (
        WhatIfRepository.get_active_simulation(conn, workspace_id)
        if include_active_sim
        else None
    )
    sim_affected_layer = (
        str(active_sim["result"].get("delta", {}).get("affected_layer_id", ""))
        if active_sim is not None
        else ""
    )
    sim_layer_penalties: dict[str, float] = {}
    if active_sim is not None:
        raw_stresses = active_sim["result"].get("defense_layer_stresses", [])
        if isinstance(raw_stresses, list) and raw_stresses:
            for item in raw_stresses:
                if isinstance(item, dict) and "layer_id" in item:
                    sim_layer_penalties[str(item["layer_id"])] = float(
                        item.get("stress_penalty", 0.0)
                    )
        elif sim_affected_layer:
            sim_layer_penalties[sim_affected_layer] = 8.0

    # Map telemetry counts per defense_layer_id
    inspected_by_layer: dict[str, int] = {}
    blocked_by_layer: dict[str, int] = {}
    for ev in events:
        lid = str(ev.get("defense_layer_id") or "")
        if not lid:
            continue
        inspected_by_layer[lid] = inspected_by_layer.get(lid, 0) + 1
        if int(ev.get("blocked", 0)) == 1:
            blocked_by_layer[lid] = blocked_by_layer.get(lid, 0) + 1

    # Structural signals from NetworkX & node declarations
    api_nodes = [n for n in effective_arch.nodes if n.type in {"api", "orchestrator"}]
    tool_db_nodes = [
        n for n in effective_arch.nodes if n.type in {"agent", "database", "external_tool"}
    ]
    memory_nodes = [
        n for n in effective_arch.nodes if n.type in {"vector_database", "memory"}
    ]
    egress_nodes = [n for n in effective_arch.nodes if n.type == "external_tool"]

    api_sanitized = sum(
        1
        for n in api_nodes
        if any(
            tok in " ".join(n.permissions).lower()
            for tok in ("sanitize", "verify", "enforce", "cap", "limit")
        )
    )
    scoped_tools = sum(
        1
        for n in tool_db_nodes
        if any(
            tok in " ".join(n.permissions).lower()
            for tok in ("read_only", "masked", "tokenized", "allowlist", "signed", "sandbox")
        )
        or n.metadata.get("sandbox") is not None
    )
    isolated_memory = sum(
        1
        for n in memory_nodes
        if any(
            tok in " ".join(n.permissions).lower()
            for tok in ("tenant_isolated", "namespace", "ttl")
        )
        or bool(n.metadata.get("encryption_at_rest") or n.metadata.get("encrypted"))
    )

    external_sensitive_paths = sum(
        1 for p in effective_analysis.sensitive_data_flow_paths if p.reaches_external_or_low_trust
    )
    undeclared_crossings = sum(
        1
        for c in effective_analysis.trust_boundary_crossings
        if c.inferred_trust_delta and not c.declared_crossing
    )
    quarantine_bonus = min(6.0, len(quarantined_ids) * 2.5)

    structural_scores: dict[str, tuple[float, list[str]]] = {
        "input-filtering": (
            78.0 + (api_sanitized / max(1, len(api_nodes))) * 18.0 - undeclared_crossings * 2.5,
            [n.id for n in api_nodes],
        ),
        "tool-permissions": (
            76.0
            + (scoped_tools / max(1, len(tool_db_nodes))) * 18.0
            - undeclared_crossings * 2.0,
            [n.id for n in tool_db_nodes],
        ),
        "memory-isolation": (
            80.0
            + (isolated_memory / max(1, len(memory_nodes))) * 16.0
            - sum(1 for n in memory_nodes if n.metadata.get("external_ingestion")) * 6.0,
            [n.id for n in memory_nodes],
        ),
        "output-inspection": (
            88.0
            - external_sensitive_paths * 6.5
            + (
                4.0
                if any(
                    "allowlist" in " ".join(n.permissions).lower()
                    or "signed" in " ".join(n.permissions).lower()
                    for n in egress_nodes
                )
                else 0.0
            ),
            [n.id for n in egress_nodes] or [n.id for n in effective_arch.nodes if n.type == "agent"],
        ),
    }

    layers: list[DefenseLayerItem] = []
    for meta in LAYER_DEFINITIONS:
        lid = meta["id"]
        base_score, components = structural_scores[lid]
        inspected = inspected_by_layer.get(lid, 0)
        blocked = blocked_by_layer.get(lid, 0)

        telemetry_adj = 0.0
        if inspected > 0:
            block_rate = blocked / inspected
            telemetry_adj = (block_rate - 0.8) * 15.0

        sim_penalty = sim_layer_penalties.get(lid, 0.0)
        stressed_by_sim = lid == sim_affected_layer or sim_penalty >= 4.0
        effectiveness = _clamp_pct(base_score + quarantine_bonus + telemetry_adj - sim_penalty)

        existing = existing_rows.get(lid)
        policy_note = (
            str(existing["policy_note"]) if existing else meta["default_note"]
        )
        status = _derive_layer_status(effectiveness, stressed_by_sim)

        if persist_metrics:
            DefenseLayerRepository.upsert_defense_layer(
                conn=conn,
                workspace_id=workspace_id,
                layer_id=lid,
                name=meta["name"],
                code=meta["code"],
                status=status,
                policy_note=policy_note,
                inspected_count=inspected,
                blocked_count=blocked,
                effectiveness=effectiveness,
                preserve_existing_policy_note=True,
            )

        layers.append(
            DefenseLayerItem(
                id=lid,
                name=meta["name"],
                code=meta["code"],
                effectiveness=effectiveness,
                inspected_count=inspected,
                blocked_count=blocked,
                status=status,
                policy_note=policy_note,
                evaluated_components=components,
                provenance="SIMULATED" if stressed_by_sim else "COMPUTED",
            )
        )

    return DefenseLayersResponse(
        workspace_id=workspace_id,
        layers=layers,
        provenance="SIMULATED" if sim_affected_layer else "COMPUTED",
        computed_at=utc_now_iso(),
    )


def evaluate_defense_layers(
    conn: DbConnection,
    workspace_id: str,
    *,
    persist: bool = True,
    include_active_sim: bool = True,
) -> DefenseLayersResponse:
    """Compute workspace defense layer posture, persisting atomically when requested."""
    tx_ctx = (
        immediate_transaction(conn, lock_scope=f"workspace:{workspace_id}")
        if persist
        else nullcontext(conn)
    )
    with tx_ctx:
        return _compute_defense_layers_snapshot(
            conn,
            workspace_id,
            persist_metrics=persist,
            include_active_sim=include_active_sim,
        )


def update_defense_layer_policy(
    conn: DbConnection,
    workspace_id: str,
    layer_id: str,
    policy_note: str | None = None,
) -> DefenseLayerItem:
    """Update a single defense layer's policy note atomically without overwriting other layers."""
    valid_ids = {item["id"] for item in LAYER_DEFINITIONS}
    if layer_id not in valid_ids:
        raise ValueError(f"Unknown defense layer '{layer_id}'.")

    cleaned_note = policy_note.strip() if policy_note is not None else ""
    with immediate_transaction(conn, lock_scope=f"workspace:{workspace_id}"):
        current = _compute_defense_layers_snapshot(conn, workspace_id, persist_metrics=False)
        target = next(layer for layer in current.layers if layer.id == layer_id)

        if cleaned_note:
            DefenseLayerRepository.upsert_defense_layer(
                conn=conn,
                workspace_id=workspace_id,
                layer_id=target.id,
                name=target.name,
                code=target.code,
                status=target.status,
                policy_note=cleaned_note,
                inspected_count=target.inspected_count,
                blocked_count=target.blocked_count,
                effectiveness=target.effectiveness,
                preserve_existing_policy_note=False,
            )
            return target.model_copy(update={"policy_note": cleaned_note})

        DefenseLayerRepository.upsert_defense_layer(
            conn=conn,
            workspace_id=workspace_id,
            layer_id=target.id,
            name=target.name,
            code=target.code,
            status=target.status,
            policy_note=target.policy_note,
            inspected_count=target.inspected_count,
            blocked_count=target.blocked_count,
            effectiveness=target.effectiveness,
            preserve_existing_policy_note=True,
        )
        return target
