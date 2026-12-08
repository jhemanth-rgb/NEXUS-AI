# GitHub Repository Setup & Publishing Guide (Stage 10E.4)

This guide covers final pre-publish secret/path hygiene, connecting a GitHub remote repository, branch protection, GHCR visibility, and protected production environments for **NEXUS-AI**.

---

## 1. Pre-Publish Repository Hygiene Checklist

Before committing and pushing to a public GitHub repository, verify **every** condition below passes locally:

1. **Zero Secret / Runtime Artifacts Tracked:**
   - Check `git status --ignored -s` confirms `.env`, `.env.*` (except `*.example`), `frontend/.env`, `backend/data/`, `certs/`, `backups/`, `backup/secrets/`, `monitoring/alertmanager/secrets/`, `*.key`, `*.pem`, `*.agekey`, and `*.pgdump.age` are ignored and absent from staged files.
2. **Zero Personal Machine Paths:**
   - Run `grep -rn "/Users/" README.md docs/ backend/app/ frontend/src/ backup/ monitoring/ scripts/ .github/` (must return empty; only test fixtures like synthetic `/Users/secret/path` in `test_stage10_prod_security.py` may reference `/Users/`).
3. **Zero Secret Leaks Across Working Tree & History:**
   - Verified in CI by Gitleaks (`ghcr.io/gitleaks/gitleaks:v8.30.1 --config .gitleaks.toml`), and statically guarded across monitoring/backup suites.
4. **Locked Benchmark Checksum Preserved:**
   - Run `python scripts/verify_ci_benchmarks.py` and confirm `benchmark/results.json` SHA-256 equals `31e08953e68058504546c6b9ea62758666b36a396b73cf3bbf20988b23464bd0`.
5. **Select a License Explicitly:**
   - Add an explicit root `LICENSE` file (Apache-2.0 recommended) via GitHub UI or locally before announcing publicly.

---

## 2. Connecting & Pushing to GitHub (After Explicit Authorization)

### Option A: Create an Empty Repository on GitHub (`https://github.com/<owner>/<repo>`)

```bash
# 1. Inspect current status and verify no secrets or private files are staged
git status

# 2. Stage project files cleanly and review git diff --cached
git add .
git status

# 3. Create clean commit history on main
git commit -m "Complete NEXUS-AI Stages 2-10E: multi-agent security, PG/Redis, TLS, monitoring, logging, encrypted backups & CI/CD"

# 4. Connect authorized GitHub remote (SSH or HTTPS; never embed PATs in git URLs)
git remote add origin git@github.com:<OWNER>/<REPO>.git
git remote -v

# 5. Push main branch cleanly
git push -u origin main
```

---

## 3. Recommended GitHub Repository & Security Settings

### Branch Protection (`Settings -> Branches -> Add rule` for `main`)
- Enable **Require a pull request before merging** (`1` approval when collaborating).
- Enable **Require status checks to pass before merging** and require:
  - `Config, YAML, Prometheus, Alertmanager, Loki & Alloy Validation` (`config-validation`)
  - `Backend SQLite, Migrations & Benchmarks` (`backend-sqlite-and-benchmarks`)
  - `Backend PostgreSQL 16 & Redis 7 Integration` (`backend-postgres-redis`)
  - `Frontend Typecheck, Lint & Build` (`frontend-checks`)
  - `Dependency, SAST & Secret Scans` (`security-scans`)
  - `Docker Build, Trivy Scan & SBOM Generation` (`docker-build-scan-sbom`)
- Enable **Do not allow bypassing the above settings** and **Block force pushes / deletions**.

### Security & Vulnerability Advisories (`Settings -> Code security`)
- Enable **Dependabot alerts** and **Dependabot security updates** (note CI enforces `pip-audit --strict` and `npm audit --audit-level=high`).
- Enable **Secret scanning** and **Push protection** for public repositories.

### Protected Production Deployment Environment (`Settings -> Environments -> production`)
- Enable **Required reviewers** (assign maintainer reviewer(s) for deployment approval gate).
- Restrict **Deployment branches and tags** to `v*.*.*` tags (or protected `main` for audited manual dispatch).
- Configure required `PROD_DEPLOY_*` secrets documented in [CI_CD_AND_RELEASE.md](CI_CD_AND_RELEASE.md) and [RELEASE_AND_CICD_RUNBOOK.md](RELEASE_AND_CICD_RUNBOOK.md).
