# NEXUS-AI Release & CI/CD Verification Runbook (Stage 10E.4)

**Workflows:** [ci.yml](../.github/workflows/ci.yml) | [release.yml](../.github/workflows/release.yml)  
**Detailed Gate Policy:** [CI_CD_AND_RELEASE.md](CI_CD_AND_RELEASE.md)

---

## 1. Local Pre-Push Verification Commands

Run this checklist locally before pushing commits or cutting a release tag:

```bash
# Backend SQLite + PG16/Redis7 tests (start local ephemeral containers or omit PG tests with -k)
backend/.venv/bin/pytest backend/tests -q

# Benchmark parity + active SQLite DB check
backend/.venv/bin/python scripts/verify_ci_benchmarks.py

# Frontend typecheck, ESLint, and Vite production build
npm --prefix frontend exec tsc -- --noEmit
npm --prefix frontend run lint
npm --prefix frontend run build

# Monitoring & Compose static verification
docker run --rm --entrypoint promtool -v "$PWD/monitoring/prometheus:/etc/prometheus:ro" prom/prometheus:v2.55.1 check rules /etc/prometheus/alerts.yml
docker run --rm --entrypoint promtool -v "$PWD/monitoring/prometheus:/etc/prometheus:ro" prom/prometheus:v2.55.1 check config /etc/prometheus/prometheus.yml
docker run --rm --entrypoint amtool -v "$PWD/monitoring/alertmanager:/etc/alertmanager:ro" prom/alertmanager:v0.35.1 check-config /etc/alertmanager/alertmanager.yml
docker run --rm -e LOKI_RETENTION_PERIOD=168h -v "$PWD/monitoring/loki:/etc/loki:ro" grafana/loki:3.7.11 -config.expand-env=true -verify-config -config.file=/etc/loki/loki-config.yml
docker run --rm --entrypoint /usr/bin/alloy -v "$PWD/monitoring/alloy:/etc/alloy:ro" grafana/alloy:v1.22.0 validate /etc/alloy/config.alloy
```

---

## 2. Verifying Continuous Integration (`ci.yml`) on GitHub

Once `main` or a Pull Request is pushed to GitHub:
1. Open the repository **Actions** tab and confirm all 6 `ci.yml` jobs succeed:
   - `config-validation`
   - `backend-sqlite-and-benchmarks`
   - `backend-postgres-redis`
   - `frontend-checks`
   - `security-scans` (`pip-audit`, `npm audit`, `bandit`, `ruff`, `gitleaks`)
   - `docker-build-scan-sbom` (builds `backend`, `frontend`, and `backup` Dockerfiles, enforces Trivy `CRITICAL,HIGH`, verifies layer hygiene, uploads `sboms-*.json` + `SHA256SUMS.txt` artifacts).
2. Download and inspect the uploaded SBOM artifacts from the workflow summary to confirm CycloneDX & SPDX outputs are non-empty.

---

## 3. Executing & Verifying a Tagged Release (`release.yml`)

### Step 1: Create & Push Semantic Release Tag
```bash
git checkout main
git pull --ff-only origin main
git tag -a v1.0.0 -m "Release v1.0.0"
git push origin v1.0.0
```

### Step 2: Verify Build, Scan, GHCR Digests & SBOM Release Assets
1. Confirm `verify-release` passes full SQLite + PostgreSQL 16 + Redis 7 tests, E1–E4 parity, frontend checks, SAST, and full-history Gitleaks.
2. Confirm `build-scan-push-images` passes pre-push Trivy gates and pushes tagged images + `sha-<commit>` images to `ghcr.io/<owner>/nexus-ai-backend` and `nexus-ai-frontend`.
3. Under **Releases -> `v1.0.0`**, verify attached assets:
   - `backend-v1.0.0.cdx.json` / `.spdx.json`
   - `frontend-v1.0.0.cdx.json` / `.spdx.json`
   - `release-image-digests.txt` (`@sha256:...` digests)
   - `SHA256SUMS.txt`

### Step 3: Protected Production Approval & Rollback Verification
1. `deploy-production` pauses at **Waiting for review** under GitHub Environment `production`.
2. Maintainer reviews the `v1.0.0` digest manifest and clicks **Approve and deploy** (only when an authorized target host and `PROD_DEPLOY_*` secrets are configured).
3. On target host, [deploy_release.sh](../scripts/deploy_release.sh) runs pre-deploy DB dump, pulls digest-pinned images, rolls containers, verifies `/api/v1/health/ready` + `/nginx-health`, and automatically rolls back to `./deployments/previous_release.env` if health gates fail.

---

## 4. Verification Status Notice
- **Local Verification Completed:** YAML schemas, Prometheus/Alertmanager/Loki/Alloy configs, Compose manifests, SHA-pinned workflow policy tests ([test_stage10d7_cicd.py](../backend/tests/test_stage10d7_cicd.py)), backend/frontend suites, and local Docker builds passed locally.
- **Remote Execution Pending:** Live GitHub Actions runs, GHCR image pushes, release artifact publication, and `production` environment deployment approvals cannot execute or be claimed verified until a remote GitHub repository is connected and authorized.
