"""Tests for read-only Research Benchmarks API endpoint (/api/v1/research/benchmarks)."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from app.core.config import PROJECT_ROOT
from app.main import create_app

TEST_SECRET = "research-lab-benchmark-api-test-secret-key-32bytes+"
ADMIN_EMAIL = "research-admin@nexus.test"
ADMIN_PASS = "AdminResearch!2026"
VIEWER_EMAIL = "research-viewer@nexus.test"
VIEWER_PASS = "ViewerResearch!2026"
EXPECTED_RESULTS_SHA256 = "31e08953e68058504546c6b9ea62758666b36a396b73cf3bbf20988b23464bd0"


def _setup_test_env(monkeypatch: pytest.MonkeyPatch, tmp_path: Path) -> None:
    monkeypatch.setenv("NEXUS_ENV", "production")
    monkeypatch.setenv("NEXUS_DB_PATH", str(tmp_path / "research_test.db"))
    monkeypatch.setenv("NEXUS_AUTH_SECRET", TEST_SECRET)
    monkeypatch.setenv("NEXUS_CORS_ORIGINS", "https://nexus.internal.example")
    monkeypatch.setenv("NEXUS_BOOTSTRAP_ADMIN_EMAIL", ADMIN_EMAIL)
    monkeypatch.setenv("NEXUS_BOOTSTRAP_ADMIN_PASSWORD", ADMIN_PASS)


def _sha256_bytes(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def test_research_benchmarks_requires_authentication(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _setup_test_env(monkeypatch, tmp_path)
    with TestClient(create_app()) as client:
        unauth = client.get("/api/v1/research/benchmarks")
        assert unauth.status_code == 401


def test_research_benchmarks_serves_verified_read_only_data_to_admin_and_viewer(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _setup_test_env(monkeypatch, tmp_path)
    results_path = PROJECT_ROOT / "benchmark" / "results.json"
    sha_before = _sha256_bytes(results_path)
    assert sha_before == EXPECTED_RESULTS_SHA256
    checked_in = json.loads(results_path.read_text(encoding="utf-8"))

    with TestClient(create_app()) as client:
        admin_login = client.post(
            "/api/v1/auth/login",
            json={"email": ADMIN_EMAIL, "password": ADMIN_PASS},
        )
        assert admin_login.status_code == 200
        admin_token = str(admin_login.json()["access_token"])

        created = client.post(
            "/api/v1/auth/users",
            headers={"Authorization": f"Bearer {admin_token}"},
            json={
                "email": VIEWER_EMAIL,
                "display_name": "Research Viewer",
                "password": VIEWER_PASS,
                "role": "VIEWER",
            },
        )
        assert created.status_code == 201

        viewer_login = client.post(
            "/api/v1/auth/login",
            json={"email": VIEWER_EMAIL, "password": VIEWER_PASS},
        )
        assert viewer_login.status_code == 200
        viewer_token = str(viewer_login.json()["access_token"])

        for token in (admin_token, viewer_token):
            res = client.get(
                "/api/v1/research/benchmarks",
                headers={"Authorization": f"Bearer {token}"},
            )
            assert res.status_code == 200
            body = res.json()
            assert body["provenance"] == "BENCHMARK"
            assert body["results_sha256"] == EXPECTED_RESULTS_SHA256
            assert body["checksum_verified"] is True
            assert body["summary"] == checked_in["summary"]
            assert len(body["experiment_registry"]) == 5
            assert [e["id"] for e in body["experiment_registry"]] == [
                "E1",
                "E2",
                "E3",
                "E4",
                "E5",
            ]
            assert len(body["experiments"]["E1"]["binary_fixture_results"]) == 22
            assert len(body["experiments"]["E1"]["ambiguous_boundary_cases"]) == 3
            assert len(body["experiments"]["E2"]["mutation_results"]) == 16
            assert len(body["experiments"]["E5"]["results"]) == 10
            assert len(body["research_findings"]["conclusions"]) >= 4
            assert len(body["research_findings"]["limitations"]) >= 4
            assert len(body["research_findings"]["reproduction_commands"]) >= 4
            assert Path(body["artifact_path"]).is_file()

    assert _sha256_bytes(results_path) == EXPECTED_RESULTS_SHA256


def test_research_benchmarks_works_from_backend_cwd_and_explicit_override(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _setup_test_env(monkeypatch, tmp_path)
    monkeypatch.chdir(PROJECT_ROOT / "backend")

    with TestClient(create_app()) as client:
        login = client.post(
            "/api/v1/auth/login",
            json={"email": ADMIN_EMAIL, "password": ADMIN_PASS},
        )
        assert login.status_code == 200
        token = str(login.json()["access_token"])

        res_default = client.get(
            "/api/v1/research/benchmarks",
            headers={"Authorization": f"Bearer {token}"},
        )
        assert res_default.status_code == 200
        assert res_default.json()["checksum_verified"] is True

        # Point NEXUS_BENCHMARK_RESULTS_PATH explicitly to a missing path -> 404 diagnostic, never demo data
        missing_path = tmp_path / "missing_results.json"
        monkeypatch.setenv("NEXUS_BENCHMARK_RESULTS_PATH", str(missing_path))
        res_missing = client.get(
            "/api/v1/research/benchmarks",
            headers={"Authorization": f"Bearer {token}"},
        )
        assert res_missing.status_code == 404
        detail = res_missing.json()["detail"]
        assert str(missing_path) in detail
        assert "NEXUS_BENCHMARK_RESULTS_PATH" in detail


def test_research_benchmark_empty_env_override_fails_loudly(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from app.core.config import settings

    monkeypatch.setenv("NEXUS_BENCHMARK_RESULTS_PATH", "   ")
    with pytest.raises(RuntimeError, match="NEXUS_BENCHMARK_RESULTS_PATH"):
        _ = settings.benchmark_results_path


def test_docker_packaging_includes_readonly_benchmark_artifact() -> None:
    dockerfile_txt = (PROJECT_ROOT / "backend" / "Dockerfile").read_text(encoding="utf-8")
    dockerignore_txt = (PROJECT_ROOT / ".dockerignore").read_text(encoding="utf-8")
    compose_txt = (PROJECT_ROOT / "docker-compose.yml").read_text(encoding="utf-8")
    compose_pg_txt = (PROJECT_ROOT / "docker-compose.postgres.yml").read_text(encoding="utf-8")

    assert "!benchmark/results.json" in dockerignore_txt
    assert "/app/benchmark/results.json" in dockerfile_txt
    assert "--chmod=0444" in dockerfile_txt
    assert "chmod 0555 /app/benchmark" in dockerfile_txt
    assert "./benchmark/results.json:/app/benchmark/results.json:ro" in compose_txt
    assert "./benchmark/results.json:/app/benchmark/results.json:ro" in compose_pg_txt
    assert "NEXUS_BENCHMARK_RESULTS_PATH" in compose_txt
    assert "NEXUS_BENCHMARK_RESULTS_PATH" in compose_pg_txt
