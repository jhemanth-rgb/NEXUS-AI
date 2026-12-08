# NEXUS-AI CI/CD, Security Scanning & Release Pipeline (Stage 10D.7)

This guide covers automated verification, dependency and container vulnerability scanning, CycloneDX/SPDX SBOM artifacts, protected production releases, and rollback procedures.

---

## 1. Pipeline Architecture

NEXUS-AI enforces two separated workflows under [`.github/workflows/`](../.github/workflows/ci.yml):

1. **Continuous Integration ([ci.yml](../.github/workflows/ci.yml)):** Runs on `push` to `main` and `pull_request` targeting `main`. Never deploys or pushes production images, and runs with top-level `permissions: read-all`.
2. **Release & Protected Deployment ([release.yml](../.github/workflows/release.yml)):** Runs **only** on semantic version tags (`v*.*.*`) or explicit manual `workflow_dispatch`. Re-verifies full integration & security gates, pushes digest-pinned GHCR images, attaches CycloneDX + SPDX SBOMs to the GitHub Release, and gates production deployment behind GitHub Environment manual reviewer approval (`environment: production`).

```text
  PR / Push to main ──► ci.yml ──► [Config/Prometheus] + [SQLite + E1-E4 Parity]
                                 + [PG16 + Redis7] + [Frontend TS/Lint/Build]
                                 + [pip-audit / npm audit / Bandit / Ruff / Gitleaks]
                                 ──► [Build Images ─► Trivy Scan ─► CycloneDX/SPDX SBOM Artifacts]

  Tag v*.*.* / Manual ──► release.yml ──► [Full Verification] ──► [Build ─► Pre-Push Trivy ─► SBOM ─► Push GHCR]
                                                                       ├──► [GitHub Release + SBOM Assets]
                                                                       └──► [environment: production (Manual Approval) ─► deploy_release.sh]
```

---

## 2. Workflow Descriptions & Gates

### [ci.yml](../.github/workflows/ci.yml)
| Job | Checks Executed |
| :--- | :--- |
| `config-validation` | YAML validation across workflows, Compose files, monitoring rules, and `.trivyignore.yaml`; `promtool check rules` / `check config`; `docker compose config -q` for SQLite & PostgreSQL + monitoring stacks. |
| `backend-sqlite-and-benchmarks` | Python `3.14` dependencies from [requirements-ci.txt](../backend/requirements-ci.txt); SQLite unit, migration, concurrency, security & observability tests; [verify_ci_benchmarks.py](../scripts/verify_ci_benchmarks.py) validating deterministic E1–E4 parity, `benchmark/results.json` SHA-256 (`31e08953...`), and active `backend/data/nexus.db` preservation. |
| `backend-postgres-redis` | Ephemeral `postgres:16-alpine` & `redis:7-alpine` service containers executing the full `pytest backend/tests` integration, advisory lock, migration, and Redis rate-limit suite. |
| `frontend-checks` | Node `22`, `npm ci`, `tsc --noEmit`, `npm run lint`, `npm run build` (`vite build`). |
| `security-scans` | `pip-audit -r backend/requirements.txt --strict`, `npm audit --audit-level=high`, `bandit` SAST (`-lll` + non-B608 `-ll -ii`), `ruff` critical AST rules, and `gitleaks` (`ghcr.io/gitleaks/gitleaks:v8.30.1`) using [.gitleaks.toml](../.gitleaks.toml). |
| `docker-build-scan-sbom` | Runs after all test/security jobs pass. Builds [backend/Dockerfile](../backend/Dockerfile) and [frontend/Dockerfile](../frontend/Dockerfile) with zero secret build args, scans both with Trivy, verifies layer hygiene, generates CycloneDX & SPDX SBOMs (`anchore/sbom-action`), and uploads 30-day artifacts. |

### [release.yml](../.github/workflows/release.yml)
1. **`verify-release`:** Validates semver tag syntax (`^v[0-9]+\.[0-9]+\.[0-9]+`) and runs full SQLite + PG 16 + Redis 7 tests, E1–E4 benchmark parity, frontend build, dependency audits, Bandit/Ruff, and full-history Gitleaks scan.
2. **`build-scan-push-images`:** Builds candidates locally (`push: false`) and enforces Trivy `CRITICAL,HIGH` gates **before** pushing tagged images to `ghcr.io/<owner>/nexus-ai-backend` and `nexus-ai-frontend`. Outputs immutable `@sha256:...` digests alongside `SHA256SUMS.txt`.
3. **`publish-github-release`:** Creates GitHub Release on `v*.*.*` tags and attaches SBOM JSONs, `release-image-digests.txt`, and checksums.
4. **`deploy-production`:** Runs strictly inside `environment: production`, verifying secrets and executing [deploy_release.sh](../scripts/deploy_release.sh) over verified SSH host keys.

---

## 3. GitHub Actions Security & Required Secrets

### Supply-Chain Hardening
- **Immutable Action Pinning:** Every third-party Action in both workflows is pinned to a verified 40-character Git commit SHA rather than mutable branch/major tags.
- **Least-Privilege Tokens:** Both workflows declare top-level `permissions: read-all`; elevated scopes (`packages: write`, `contents: write`) are granted only to the specific publishing jobs inside `release.yml`.
- **Untrusted PR Isolation:** `release.yml` has no `pull_request` trigger, and production deployment secrets exist exclusively under the `production` GitHub Environment.

### Required `production` Environment Secrets
Configure the following under **Repository Settings → Environments → `production`** along with **Required reviewers** (minimum 1 maintainer) and **Deployment branches and tags (`v*.*.*`)**:

| Secret Name | Purpose |
| :--- | :--- |
| `PROD_DEPLOY_HOST` | SSH hostname/IP of the production Docker host |
| `PROD_DEPLOY_USER` | Unprivileged deployment OS account with Docker access |
| `PROD_DEPLOY_PORT` | SSH port (defaults to `22` if unset) |
| `PROD_DEPLOY_SSH_KEY` | Dedicated Ed25519 SSH private key for automated deployment (written with `0600` inside temp keyfile and wiped on exit) |
| `PROD_DEPLOY_KNOWN_HOSTS` | Verified SSH `known_hosts` entry (`ssh-keyscan`) enforced via `StrictHostKeyChecking=yes` |
| `PROD_DEPLOY_PATH` | Absolute workspace directory on target host containing `docker-compose.postgres.yml`, `docker-compose.monitoring.yml`, `.env.postgres`, `.env.monitoring`, `certs/`, and `scripts/deploy_release.sh` |

Never place application runtime secrets (`NEXUS_AUTH_SECRET`, `POSTGRES_PASSWORD`, `NEXUS_GRAFANA_ADMIN_PASSWORD`) in GitHub repository build variables—manage them strictly on the target host in `chmod 0600` `.env.postgres` and `.env.monitoring` files.

---

## 4. Vulnerability Policy & SBOM Artifacts

- **Python (`pip-audit`):** `--strict` fails on **any** known CVE in [requirements.txt](../backend/requirements.txt).
- **Frontend (`npm audit`):** Fails on any **HIGH** or **CRITICAL** vulnerability (`--audit-level=high`).
- **Docker Images (`Trivy`):**
  - [backend/Dockerfile](../backend/Dockerfile) uses `python:3.14.10-slim` with Debian security upgrades (`apt-get upgrade`) and upgraded `pip`/`setuptools>=78.1.1`.
  - [frontend/Dockerfile](../frontend/Dockerfile) uses `nginxinc/nginx-unprivileged:1.29-alpine` with `apk upgrade --no-cache`.
  - CI/Release gates enforce **zero** unfiltered `CRITICAL` CVEs and **zero** fixable `HIGH`/`CRITICAL` CVEs (`--exit-code 1`).
  - [.trivyignore.yaml](../.trivyignore.yaml) documents a single narrow PURL exception (`CVE-2025-47273` on synthetic `pkg:pypi/setuptools@70.3.0`) verified as a Trivy CPython 3.14 false positive while actual `setuptools` (`84.2.1`) passes clean. All other CVEs and severities fail loudly.
- **SBOMs:** Each CI and release run emits four signed-digest files generated via Syft (`anchore/sbom-action`):
  - `backend-<version>.cdx.json` & `backend-<version>.spdx.json`
  - `frontend-<version>.cdx.json` & `frontend-<version>.spdx.json`
  - `SHA256SUMS.txt`

---

## 5. Release & Rollback Procedures

### Creating a Release
1. Confirm `main` CI is green (`ci.yml`).
2. Tag and push a semantic version:
   ```bash
   git checkout main && git pull
   git tag -a v1.0.0 -m "Release v1.0.0"
   git push origin v1.0.0
   ```
3. Monitor `release.yml` through image scans & SBOM release creation.
4. Inspect the release digest summary and approve the pending `production` Environment deployment in GitHub Actions UI.

### Automated & Manual Rollback
- **Automatic:** [deploy_release.sh](../scripts/deploy_release.sh) saves a `0600` `pg_dump` backup (`./backups/nexus_pre_<tag>_<ts>.sql.gz`) before updating containers and snapshots previous image digests in `./deployments/previous_release.env`. If `/api/v1/health/ready` fails after deployment, it automatically pulls the previous images and restarts them.
- **Manual Application Rollback:**
  ```bash
  cd /path/to/nexus-deploy
  set -a && source ./deployments/previous_release.env && set +a
  docker compose -f docker-compose.postgres.yml -f docker-compose.monitoring.yml \
    --env-file .env.postgres --env-file .env.monitoring pull backend frontend
  docker compose -f docker-compose.postgres.yml -f docker-compose.monitoring.yml \
    --env-file .env.postgres --env-file .env.monitoring up -d --no-build
  ```
- **Schema Rollback (if a future migration requires restoration):** Restore the pre-deploy `pg_dump` archive recorded in `PRE_DEPLOY_BACKUP` inside `./deployments/current_release.env`, then restart the previous image digest.

---

## 6. Troubleshooting

| Symptom | Resolution |
| :--- | :--- |
| `pip-audit` or `npm audit` fails | Upgrade the vulnerable dependency in [requirements.txt](../backend/requirements.txt) or `frontend/package-lock.json` (`npm update`), verify tests/builds, and commit updated pins. |
| Trivy fails on OS package | Rebuild with `--no-cache` so `apt-get upgrade` / `apk upgrade` picks up upstream distro security patches, or bump base image tags. |
| Gitleaks fails on PR/commit | Rotate any accidentally exposed real credential immediately, purge from commit history before merge, or fix synthetic tests to avoid static token literals. |
| `verify_ci_benchmarks.py` fails | Never overwrite `benchmark/results.json` unintentionally; inspect deterministic E1–E4 fixture/scoring changes if parity fails. |
| Production deploy blocked | Confirm a reviewer approved the `production` GitHub Environment gate and all 5 `PROD_DEPLOY_*` secrets are populated. |
