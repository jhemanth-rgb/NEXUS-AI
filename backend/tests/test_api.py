"""Integration tests for FastAPI v1 endpoints."""

from fastapi.testclient import TestClient

from app.main import app

client = TestClient(app)


def test_health_endpoint() -> None:
    response = client.get("/api/v1/health")
    assert response.status_code == 200
    body = response.json()
    assert body["status"] == "ok"
    assert body["graph_engine"] == "networkx"


def test_sample_architecture_endpoint() -> None:
    response = client.get("/api/v1/architectures/sample")
    assert response.status_code == 200
    body = response.json()
    assert body["architecture_id"] == "arch-enterprise-copilot-mesh"
    assert len(body["nodes"]) == 8
    assert len(body["edges"]) == 10


def test_validate_endpoint_accepts_sample_and_rejects_invalid() -> None:
    sample = client.get("/api/v1/architectures/sample").json()
    ok_res = client.post("/api/v1/architectures/validate", json=sample)
    assert ok_res.status_code == 200
    assert ok_res.json()["valid"] is True

    bad_payload = {
        "name": "Broken Architecture",
        "nodes": [
            {"id": "a", "name": "A", "type": "agent", "trust_level": "medium"},
        ],
        "edges": [
            {
                "source": "a",
                "target": "missing-node",
                "relationship": "calls",
                "data_classification": "internal",
                "trust_boundary_crossing": False,
            }
        ],
    }
    bad_res = client.post("/api/v1/architectures/validate", json=bad_payload)
    assert bad_res.status_code == 422


def test_analyze_endpoint_returns_full_intelligence_payload() -> None:
    sample = client.get("/api/v1/architectures/sample").json()
    response = client.post("/api/v1/architectures/analyze", json=sample)
    assert response.status_code == 200
    body = response.json()

    assert body["node_count"] == 8
    assert body["edge_count"] == 10
    assert "STRUCTURAL_GRAPH_ANALYSIS" in body["analysis_scope"]
    assert len(body["component_analysis"]) == 8
    assert len(body["blast_radius_results"]) == 8
    assert len(body["trust_boundary_crossings"]) >= 1
    assert len(body["sensitive_data_flow_paths"]) >= 1
    assert "orchestrator" in body["critical_components"]


def test_cors_allows_vite_origin_and_swagger_available() -> None:
    preflight = client.options(
        "/api/v1/health",
        headers={
            "Origin": "http://localhost:5173",
            "Access-Control-Request-Method": "GET",
        },
    )
    assert preflight.status_code == 200
    assert preflight.headers.get("access-control-allow-origin") == "http://localhost:5173"

    docs_res = client.get("/docs")
    assert docs_res.status_code == 200
