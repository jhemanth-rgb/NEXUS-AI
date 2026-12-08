"""Stage 10D.7 CI/CD Workflow, Action Pinning, Security Policy & Release Gate Tests.

Validates workflow YAML schemas, immutable commit-SHA pinning of GitHub Actions,
least-privilege permissions, protected deployment environment gates, and helper scripts.
Never mutates backend/data/nexus.db or benchmark/results.json.
"""

from __future__ import annotations

import re
import subprocess
import sys
from pathlib import Path

import yaml

REPO_ROOT = Path(__file__).resolve().parents[2]
SHA_PIN_RE = re.compile(r"^[^@]+@[0-9a-f]{40}$")


def _iter_uses_steps(workflow_doc: dict) -> list[tuple[str, str]]:
    found: list[tuple[str, str]] = []
    for job_name, job_cfg in workflow_doc.get("jobs", {}).items():
        for step in job_cfg.get("steps", []):
            uses = step.get("uses")
            if isinstance(uses, str):
                found.append((job_name, uses))
    return found


def test_ci_workflow_security_pinning_and_coverage() -> None:
    """CI workflow pins every Action by 40-char SHA, drops permissions, and runs all gates."""
    ci_path = REPO_ROOT / ".github" / "workflows" / "ci.yml"
    assert ci_path.is_file()
    ci = yaml.safe_load(ci_path.read_text(encoding="utf-8"))

    # Note PyYAML converts bare `on:` to boolean True key
    triggers = ci.get("on") if "on" in ci else ci.get(True)
    assert set(triggers.keys()) == {"push", "pull_request"}
    assert ci.get("permissions") == "read-all"

    uses_entries = _iter_uses_steps(ci)
    assert len(uses_entries) >= 12
    for job_name, uses in uses_entries:
        assert SHA_PIN_RE.fullmatch(uses), f"Unpinned Action in ci.yml ({job_name}): {uses}"

    jobs = ci["jobs"]
    assert {
        "config-validation",
        "backend-sqlite-and-benchmarks",
        "backend-postgres-redis",
        "frontend-checks",
        "security-scans",
        "docker-build-scan-sbom",
    }.issubset(jobs.keys())

    pg_job = jobs["backend-postgres-redis"]
    assert "postgres" in pg_job["services"]
    assert "redis" in pg_job["services"]
    assert "postgres:16" in pg_job["services"]["postgres"]["image"]
    assert "redis:7" in pg_job["services"]["redis"]["image"]

    raw_ci = ci_path.read_text(encoding="utf-8")
    for expected in (
        "verify_ci_benchmarks.py",
        "pip-audit",
        "npm --prefix frontend audit --audit-level=high",
        "bandit",
        "gitleaks",
        "cyclonedx-json",
        "spdx-json",
        ".trivyignore.yaml",
    ):
        assert expected in raw_ci


def test_release_workflow_protected_approval_and_pinning() -> None:
    """Release workflow only runs on release tags/manual dispatch, pins SHAs, and guards prod deploy."""
    rel_path = REPO_ROOT / ".github" / "workflows" / "release.yml"
    assert rel_path.is_file()
    rel = yaml.safe_load(rel_path.read_text(encoding="utf-8"))

    triggers = rel.get("on") if "on" in rel else rel.get(True)
    assert "pull_request" not in triggers
    assert "tags" in triggers["push"]
    assert rel.get("permissions") == "read-all"

    for job_name, uses in _iter_uses_steps(rel):
        assert SHA_PIN_RE.fullmatch(uses), f"Unpinned Action in release.yml ({job_name}): {uses}"

    deploy_job = rel["jobs"]["deploy-production"]
    assert deploy_job["environment"] == "production"
    assert set(deploy_job["needs"]) >= {"verify-release", "build-scan-push-images"}
    assert "refs/tags/v" in deploy_job["if"]


def test_trivyignore_and_gitleaks_configs_are_narrowly_scoped() -> None:
    """Verify Trivy exceptions target only verified false-positive PURL and Gitleaks keeps tests covered."""
    trivy_cfg = yaml.safe_load((REPO_ROOT / ".trivyignore.yaml").read_text(encoding="utf-8"))
    vulns = trivy_cfg["vulnerabilities"]
    assert len(vulns) == 1
    assert vulns[0]["id"] == "CVE-2025-47273"
    assert vulns[0]["purls"] == ["pkg:pypi/setuptools@70.3.0"]

    gitleaks_txt = (REPO_ROOT / ".gitleaks.toml").read_text(encoding="utf-8")
    assert "useDefault = true" in gitleaks_txt
    assert "backend/tests" not in gitleaks_txt
    assert ".env" not in gitleaks_txt


def test_ci_benchmark_verification_and_deploy_script_syntax() -> None:
    """E1-E4 CI verification script exits 0 without touching nexus.db and deploy script passes bash -n."""
    res = subprocess.run(
        [sys.executable, str(REPO_ROOT / "scripts" / "verify_ci_benchmarks.py")],
        capture_output=True,
        text=True,
        check=False,
    )
    assert res.returncode == 0, res.stderr
    assert "31e08953e68058504546c6b9ea62758666b36a396b73cf3bbf20988b23464bd0" in res.stdout

    bash_chk = subprocess.run(
        ["bash", "-n", str(REPO_ROOT / "scripts" / "deploy_release.sh")],
        capture_output=True,
        text=True,
        check=False,
    )
    assert bash_chk.returncode == 0, bash_chk.stderr


def test_ci_docker_layer_hygiene_checks_all_images_without_envsh_false_positive() -> None:
    """Layer hygiene verifies backend, frontend, and backup images while allowing .envsh base layers."""
    ci_path = REPO_ROOT / ".github" / "workflows" / "ci.yml"
    raw_ci = ci_path.read_text(encoding="utf-8")
    assert 'for IMG in "$BACKEND_IMG" "$FRONTEND_IMG" "$BACKUP_IMG"' in raw_ci

    match = re.search(r"HYGIENE_RE='([^']+)'", raw_ci)
    assert match is not None, "ci.yml must define HYGIENE_RE for layer hygiene checks"
    posix_re = match.group(1)

    for forbidden in ("COPY .env /app", "COPY backend/.env.production .", "ENV NEXUS_AUTH_SECRET=x", "COPY key.pem /etc/", "COPY /Users/dev/x /app/"):
        chk = subprocess.run(
            ["grep", "-iE", posix_re],
            input=forbidden,
            text=True,
            capture_output=True,
            check=False,
        )
        assert chk.returncode == 0, f"Expected HYGIENE_RE to catch {forbidden!r}"

    benign = subprocess.run(
        ["grep", "-iE", posix_re],
        input="COPY 15-local-resolvers.envsh /docker-entrypoint.d # buildkit\n",
        text=True,
        capture_output=True,
        check=False,
    )
    assert benign.returncode != 0, "HYGIENE_RE must not falsely flag nginx 15-local-resolvers.envsh"


def test_ci_docker_build_to_trivy_and_sbom_tag_consistency() -> None:
    """Build steps load full 40-char SHA tags into Docker daemon matching Trivy and SBOM image refs."""
    ci = yaml.safe_load((REPO_ROOT / ".github" / "workflows" / "ci.yml").read_text(encoding="utf-8"))
    steps = ci["jobs"]["docker-build-scan-sbom"]["steps"]

    expected_images = {
        "meta_backend": "nexus-ai-backend",
        "meta_frontend": "nexus-ai-frontend",
        "meta_backup": "nexus-ai-backup",
    }
    for meta_id, image_name in expected_images.items():
        meta_step = next((s for s in steps if s.get("id") == meta_id), None)
        assert meta_step is not None, f"Missing metadata step '{meta_id}'"
        with_cfg = meta_step["with"]
        assert with_cfg["images"] == image_name
        tags_spec = with_cfg["tags"]
        assert "type=sha" in tags_spec
        assert "prefix=sha-" in tags_spec
        assert "format=long" in tags_spec, f"{meta_id} must set format=long to match full github.sha"

    build_steps = [
        s for s in steps if str(s.get("uses", "")).startswith("docker/build-push-action@")
    ]
    assert len(build_steps) == 3
    for bstep in build_steps:
        with_cfg = bstep["with"]
        assert with_cfg.get("load") is True
        assert with_cfg.get("push") is False
        assert "outputs.tags" in str(with_cfg.get("tags", ""))

    hygiene_step = next(
        s for s in steps if "layer hygiene" in str(s.get("name", "")).lower()
    )
    assert 'docker image inspect "$IMG"' in hygiene_step["run"]

    canonical_refs = {
        "nexus-ai-backend:sha-${{ github.sha }}",
        "nexus-ai-frontend:sha-${{ github.sha }}",
        "nexus-ai-backup:sha-${{ github.sha }}",
    }
    trivy_refs = {
        s["with"]["image-ref"]
        for s in steps
        if str(s.get("uses", "")).startswith("aquasecurity/trivy-action@")
    }
    assert trivy_refs == canonical_refs

    sbom_refs = {
        s["with"]["image"]
        for s in steps
        if str(s.get("uses", "")).startswith("anchore/sbom-action@")
    }
    assert sbom_refs == {
        "nexus-ai-backend:sha-${{ github.sha }}",
        "nexus-ai-frontend:sha-${{ github.sha }}",
    }

    rel = yaml.safe_load((REPO_ROOT / ".github" / "workflows" / "release.yml").read_text(encoding="utf-8"))
    rel_steps = rel["jobs"]["build-scan-push-images"]["steps"]
    rel_loaded_tags = {
        s["with"]["tags"]
        for s in rel_steps
        if str(s.get("uses", "")).startswith("docker/build-push-action@")
        and s["with"].get("load") is True
    }
    rel_trivy_refs = {
        s["with"]["image-ref"]
        for s in rel_steps
        if str(s.get("uses", "")).startswith("aquasecurity/trivy-action@")
    }
    assert rel_trivy_refs == rel_loaded_tags == {
        "release-candidate-backend:${{ github.sha }}",
        "release-candidate-frontend:${{ github.sha }}",
    }


def test_sbom_output_directories_created_before_sbom_actions() -> None:
    """Both CI and release workflows must create parent output directories before anchore/sbom-action runs."""
    workflow_jobs = (
        (".github/workflows/ci.yml", "docker-build-scan-sbom"),
        (".github/workflows/release.yml", "build-scan-push-images"),
    )
    for rel_path, job_name in workflow_jobs:
        wf = yaml.safe_load((REPO_ROOT / rel_path).read_text(encoding="utf-8"))
        steps = wf["jobs"][job_name]["steps"]

        sbom_indices = [
            idx
            for idx, step in enumerate(steps)
            if str(step.get("uses", "")).startswith("anchore/sbom-action@")
        ]
        assert sbom_indices, f"Expected anchore/sbom-action steps in {rel_path}:{job_name}"
        first_sbom_idx = min(sbom_indices)

        output_dirs = {
            Path(str(steps[idx]["with"]["output-file"])).parent.as_posix()
            for idx in sbom_indices
        }
        assert output_dirs and "." not in output_dirs, (
            f"Expected explicit SBOM output directory in {rel_path}:{job_name}, got {output_dirs}"
        )

        prior_run_scripts = "\n".join(
            str(step.get("run", "")) for step in steps[:first_sbom_idx]
        )
        for out_dir in output_dirs:
            assert re.search(rf"\bmkdir\s+-p\b[^\n]*\b{re.escape(out_dir)}\b", prior_run_scripts), (
                f"{rel_path}:{job_name} must run 'mkdir -p {out_dir}' before first anchore/sbom-action step"
            )


def test_backend_dockerfile_supports_injected_port_and_zero_bind() -> None:
    """Backend Dockerfile must bind 0.0.0.0 and honor injected PORT in both runtime CMD and HEALTHCHECK."""
    dockerfile_txt = (REPO_ROOT / "backend" / "Dockerfile").read_text(encoding="utf-8")
    assert '--host 0.0.0.0' in dockerfile_txt
    assert '${PORT:-8000}' in dockerfile_txt
    assert '${NEXUS_UVICORN_WORKERS:-1}' in dockerfile_txt
    assert "/api/v1/health/ready" in dockerfile_txt
    assert "os.environ.get('PORT'" in dockerfile_txt
