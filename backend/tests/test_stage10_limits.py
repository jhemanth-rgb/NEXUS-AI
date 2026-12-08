"""Stage 10B.2A Request Validation, Payload Limits, and Graph Complexity Protection Tests."""

from __future__ import annotations

import json
import sys
import time
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from pydantic import ValidationError

from app.core.config import SAMPLE_SYSTEMS_DIR, WORKSPACE_SEED_CATALOG, settings
from app.db.database import connection_scope
from app.db.seed import initialize_and_seed_database
from app.main import create_app
from app.models.architecture import ArchitectureSchema
from app.models.command_center import QuarantineRequest, TelemetryEventRequest
from app.services.graph_engine import (
    analyze_architecture,
    build_architecture_graph,
    identify_sensitive_data_flow_paths,
)
from app.services.sample_loader import load_sample_architecture
from app.services.shadowleak_engine import evaluate_shadowleak
from app.services.whatif_engine import _compute_cascade_propagation, get_available_scenarios, run_whatif_simulation

REPO_ROOT = Path(__file__).resolve().parents[2]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from benchmark.fixtures import (  # noqa: E402
    build_e1_fixtures,
    build_e2_base_architectures,
    build_e3_topologies,
    build_e4_attenuation_architecture,
    build_e5_scaling_architecture,
)

TEST_SECRET = "stage10b2a-limits-super-secret-signing-key-32!"
ADMIN_EMAIL = "limits-admin@nexus.test"
ADMIN_PASS = "AdminLimits!2026"


def _setup_auth_env(monkeypatch: pytest.MonkeyPatch, db_file: Path) -> None:
    monkeypatch.setenv("NEXUS_ENV", "production")
    monkeypatch.setenv("NEXUS_DB_PATH", str(db_file))
    monkeypatch.setenv("NEXUS_AUTH_SECRET", TEST_SECRET)
    monkeypatch.setenv("NEXUS_CORS_ORIGINS", "https://nexus.internal.example")
    monkeypatch.setenv("NEXUS_BOOTSTRAP_ADMIN_EMAIL", ADMIN_EMAIL)
    monkeypatch.setenv("NEXUS_BOOTSTRAP_ADMIN_PASSWORD", ADMIN_PASS)


def _admin_headers(client: TestClient) -> dict[str, str]:
    res = client.post(
        "/api/v1/auth/login",
        json={"email": ADMIN_EMAIL, "password": ADMIN_PASS},
    )
    assert res.status_code == 200
    return {"Authorization": f"Bearer {res.json()['access_token']}"}


def _make_chain_payload(node_count: int, edge_count: int | None = None) -> dict[str, object]:
    nodes = [
        {
            "id": f"node-{idx}",
            "name": f"Node {idx}",
            "type": "api" if idx == 0 else "external_tool" if idx == node_count - 1 else "agent",
            "trust_level": "low" if idx == 0 else "untrusted" if idx == node_count - 1 else "medium",
            "permissions": ["scope:read"],
            "metadata": {"tier": idx},
        }
        for idx in range(node_count)
    ]
    raw_edges = [
        {
            "source": f"node-{idx}",
            "target": f"node-{idx + 1}",
            "relationship": "forwards",
            "data_classification": "internal",
            "trust_boundary_crossing": idx == 0,
        }
        for idx in range(max(0, node_count - 1))
    ]
    if edge_count is not None:
        while len(raw_edges) < edge_count:
            idx = len(raw_edges)
            src = f"node-{idx % node_count}"
            tgt = f"node-{(idx // node_count + 1) % node_count}"
            raw_edges.append(
                {
                    "source": src,
                    "target": tgt,
                    "relationship": f"link-{idx}",
                    "data_classification": "internal",
                    "trust_boundary_crossing": False,
                }
            )
        raw_edges = raw_edges[:edge_count]
    return {
        "architecture_id": "arch-bounds-test",
        "name": "Bounds Test Architecture",
        "version": "1.0.0",
        "nodes": nodes,
        "edges": raw_edges,
    }


def test_seeded_and_benchmark_architectures_remain_valid_under_limits(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    db_file = tmp_path / "valid_all.db"
    _setup_auth_env(monkeypatch, db_file)

    with TestClient(create_app()) as client:
        headers = _admin_headers(client)

        for spec in WORKSPACE_SEED_CATALOG:
            raw = json.loads((SAMPLE_SYSTEMS_DIR / spec.architecture_file.name).read_text(encoding="utf-8"))
            validated = ArchitectureSchema.model_validate(raw)
            assert validated.architecture_id == raw["architecture_id"]
            res = client.post("/api/v1/architectures/analyze", headers=headers, json=raw)
            assert res.status_code == 200
            assert res.json()["node_count"] == len(raw["nodes"])

    # Every Stage 9 benchmark fixture and scaling graph validates under default bounds
    for fixture in build_e1_fixtures():
        ArchitectureSchema.model_validate(fixture.architecture.model_dump())
    for arch in build_e2_base_architectures().values():
        ArchitectureSchema.model_validate(arch.model_dump())
    for arch in build_e3_topologies().values():
        ArchitectureSchema.model_validate(arch.model_dump())
    ArchitectureSchema.model_validate(build_e4_attenuation_architecture().model_dump())
    for size in (8, 16, 28, 48, 64):
        for density in ("sparse", "denser"):
            ArchitectureSchema.model_validate(
                build_e5_scaling_architecture(size, density).model_dump()
            )


def test_startup_config_validation_rejects_invalid_bounds(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _setup_auth_env(monkeypatch, tmp_path / "bad_cfg.db")
    monkeypatch.setenv("NEXUS_MAX_ARCH_NODES", "not-an-int")
    with pytest.raises(RuntimeError, match="NEXUS_MAX_ARCH_NODES"):
        with TestClient(create_app()):
            pass

    monkeypatch.setenv("NEXUS_MAX_ARCH_NODES", "999999")
    with pytest.raises(RuntimeError, match="between"):
        with TestClient(create_app()):
            pass


def test_node_and_edge_limit_boundaries_enforced(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # 1. Verify default production limits directly on exact boundary (128 nodes / 1024 edges)
    ArchitectureSchema.model_validate(_make_chain_payload(node_count=128, edge_count=127))
    with pytest.raises(ValidationError, match="exceeds maximum allowed \\(128\\)"):
        ArchitectureSchema.model_validate(_make_chain_payload(node_count=129, edge_count=128))

    ArchitectureSchema.model_validate(_make_chain_payload(node_count=40, edge_count=1024))
    with pytest.raises(ValidationError, match="exceeds maximum allowed \\(1024\\)"):
        ArchitectureSchema.model_validate(_make_chain_payload(node_count=40, edge_count=1025))

    # 2. Verify configurable env override boundaries end-to-end through FastAPI routes
    db_file = tmp_path / "node_edge_bounds.db"
    _setup_auth_env(monkeypatch, db_file)
    monkeypatch.setenv("NEXUS_MAX_ARCH_NODES", "10")
    monkeypatch.setenv("NEXUS_MAX_ARCH_EDGES", "15")

    with TestClient(create_app()) as client:
        headers = _admin_headers(client)

        # Exact boundary accepted
        ok_payload = _make_chain_payload(node_count=10, edge_count=15)
        assert client.post("/api/v1/architectures/validate", headers=headers, json=ok_payload).status_code == 200
        assert client.post("/api/v1/architectures/analyze", headers=headers, json=ok_payload).status_code == 200

        # Nodes = limit + 1 rejected (422)
        over_nodes = _make_chain_payload(node_count=11, edge_count=10)
        res_nodes = client.post("/api/v1/architectures/analyze", headers=headers, json=over_nodes)
        assert res_nodes.status_code == 422
        assert "exceeds maximum allowed (10)" in str(res_nodes.json())

        # Edges = limit + 1 rejected (422)
        over_edges = _make_chain_payload(node_count=10, edge_count=16)
        res_edges = client.post("/api/v1/architectures/analyze", headers=headers, json=over_edges)
        assert res_edges.status_code == 422
        assert "exceeds maximum allowed (15)" in str(res_edges.json())


def test_oversized_payload_rejected_with_http_413(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    db_file = tmp_path / "payload_413.db"
    _setup_auth_env(monkeypatch, db_file)
    monkeypatch.setenv("NEXUS_MAX_ARCH_BODY_BYTES", "4096")

    with TestClient(create_app()) as client:
        headers = _admin_headers(client)

        huge_payload = _make_chain_payload(node_count=4)
        huge_payload["description"] = "A" * 5000  # Exceeds 4096 body bytes

        res = client.post("/api/v1/architectures/analyze", headers=headers, json=huge_payload)
        assert res.status_code == 413
        assert "exceeds maximum allowed size" in res.json()["detail"]

        res_val = client.post("/api/v1/architectures/validate", headers=headers, json=huge_payload)
        assert res_val.status_code == 413


def test_metadata_permissions_identifiers_and_freetext_validation(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    db_file = tmp_path / "metadata_bounds.db"
    _setup_auth_env(monkeypatch, db_file)

    with TestClient(create_app()) as client:
        headers = _admin_headers(client)

        # Oversized metadata (> 4096 bytes) rejected
        large_meta = _make_chain_payload(node_count=2)
        large_meta["nodes"][0]["metadata"] = {"blob": "x" * 4500}  # type: ignore[index]
        r_meta_bytes = client.post("/api/v1/architectures/validate", headers=headers, json=large_meta)
        assert r_meta_bytes.status_code == 422

        # Deeply nested metadata (> depth 4) rejected
        deep_meta = _make_chain_payload(node_count=2)
        deep_meta["nodes"][0]["metadata"] = {"a": {"b": {"c": {"d": {"e": 1}}}}}  # type: ignore[index]
        r_meta_depth = client.post("/api/v1/architectures/validate", headers=headers, json=deep_meta)
        assert r_meta_depth.status_code == 422

        # Excessive permissions count (> 32) rejected
        many_perms = _make_chain_payload(node_count=2)
        many_perms["nodes"][0]["permissions"] = [f"perm:{i}" for i in range(settings.max_node_permissions + 1)]  # type: ignore[index]
        assert client.post("/api/v1/architectures/validate", headers=headers, json=many_perms).status_code == 422

        # Unsafe node identifier characters or oversized label rejected
        bad_id = _make_chain_payload(node_count=2)
        bad_id["nodes"][0]["id"] = "bad node <script>"  # type: ignore[index]
        assert client.post("/api/v1/architectures/validate", headers=headers, json=bad_id).status_code == 422

        # Invalid node reference rejected
        bad_ref = _make_chain_payload(node_count=2)
        bad_ref["edges"][0]["target"] = "missing-target"  # type: ignore[index]
        r_ref = client.post("/api/v1/architectures/validate", headers=headers, json=bad_ref)
        assert r_ref.status_code == 422
        assert "unknown node IDs" in str(r_ref.json())

        # Free-text & timestamp bounds on operational models
        with pytest.raises(ValidationError):
            QuarantineRequest(isolated=True, reason="r" * 501)
        with pytest.raises(ValidationError):
            TelemetryEventRequest(category="prompt_injection", blocked=True, timestamp="1990-01-01T00:00:00Z")


def test_graph_traversal_cutoffs_and_cyclic_budget_protection(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # 1. Sensitive path length cutoff = 8 preserves no >8-hop paths in a 12-node sensitive chain
    long_chain = _make_chain_payload(node_count=12)
    for edge in long_chain["edges"]:  # type: ignore[attr-defined]
        edge["data_classification"] = "pii"
    arch_chain = ArchitectureSchema.model_validate(long_chain)
    analysis_chain = analyze_architecture(arch_chain)
    assert all(len(p.path) <= settings.graph_path_cutoff + 1 for p in analysis_chain.sensitive_data_flow_paths)
    # Direct 2-hop edges beyond hop 8 still remain covered via fallback loop, while path from node-0->node-11 (>8 edges) is excluded
    assert not any(
        p.path[0] == "node-0" and p.path[-1] == "node-11"
        for p in analysis_chain.sensitive_data_flow_paths
    )

    # 2. Dense cyclic graph with ONLY internal edges hits max path inspection budget without hanging
    monkeypatch.setenv("NEXUS_GRAPH_MAX_PATH_INSPECTIONS", "500")
    dense_nodes = [
        {
            "id": f"n-{i}",
            "name": f"Dense {i}",
            "type": "api" if i == 0 else "external_tool" if i == 19 else "agent",
            "trust_level": "low" if i == 0 else "untrusted" if i == 19 else "medium",
        }
        for i in range(20)
    ]
    dense_edges = [
        {
            "source": f"n-{i}",
            "target": f"n-{j}",
            "relationship": "mesh",
            "data_classification": "internal",
            "trust_boundary_crossing": False,
        }
        for i in range(20)
        for j in range(20)
        if i != j
    ]
    dense_arch = ArchitectureSchema.model_validate(
        {
            "architecture_id": "arch-dense-cycle",
            "name": "Dense Cyclic Stress Test",
            "nodes": dense_nodes,
            "edges": dense_edges,
        }
    )
    started = time.perf_counter()
    graph = build_architecture_graph(dense_arch)
    node_map = {n.id: n for n in dense_arch.nodes}
    paths = identify_sensitive_data_flow_paths(graph, dense_arch, node_map)
    elapsed = time.perf_counter() - started
    assert paths == []
    assert elapsed < 1.0

    # 3. WhatIf cascade cannot bypass NEXUS_WHATIF_MAX_HOPS even if higher max_hops is passed
    impacts = _compute_cascade_propagation(arch_chain, "node-0", False, max_hops=50)
    assert impacts
    assert max(item.hop_distance for item in impacts) <= settings.whatif_max_hops


def test_normal_shadowleak_and_whatif_results_unchanged(tmp_path: Path) -> None:
    db_file = tmp_path / "parity.db"
    initialize_and_seed_database(db_file)

    sample = load_sample_architecture()
    analysis = analyze_architecture(sample)
    sl = evaluate_shadowleak("ws-enterprise-mesh", sample, analysis)
    assert sl.flagged_count >= 1
    assert sl.overall_exposure_percent > 0.0

    with connection_scope(db_file) as conn:
        sc = get_available_scenarios(conn, "ws-enterprise-mesh")[0]
        sim = run_whatif_simulation(conn, "ws-enterprise-mesh", scenario_id=sc.id)
        assert sim.provenance == "SIMULATED"
        assert len(sim.cascade_impacts) >= 1
        assert max(i.hop_distance for i in sim.cascade_impacts) <= settings.whatif_max_hops
