# NEXUS-AI

**Production-Hardened Multi-Agent Security, Structural Privacy Exposure & Counterfactual Resilience Platform**

NEXUS-AI models multi-agent AI system topologies using directed NetworkX graphs backed by persistent SQLite (local/single-node) or PostgreSQL + Redis (multi-worker production). It analyzes architectural trust boundaries, identifies structural sensitive-data exposure and read-then-exfiltrate agent bridges (**ShadowLeak**), simulates hop-attenuated compromise propagation (**WhatIf**), and tracks workspace resilience, defense guardrails, incidents, and telemetry across a hardened TLS-served command center with full Prometheus, Alertmanager, Loki/Alloy logging, and encrypted `age` backup/disaster recovery.

> **Scope Note:** NEXUS-AI performs deterministic structural architecture analysis (`COMPUTED`), counterfactual failure simulation (`SIMULATED`), and telemetry/incident aggregation (`OBSERVED`). It does **not** perform runtime LLM payload inspection, live network packet blocking, or confirm real-world data exfiltration.

---

## Core Capabilities

- **Multi-Tenant Workspaces, RBAC & Quarantine Persistence:** Reference multi-agent topologies (`ws-enterprise-mesh`, `ws-finops-swarm`, `ws-support-rag`) plus user-submitted architectures protected by Argon2id password hashing, JWT (`kid`-rotated) session tokens with immediate server-side `jti` revocation, workspace role enforcement (`ADMIN`, `OPERATOR`, `VIEWER`), and fail-closed distributed Redis/SQLite rate limiting.
- **ShadowLeak Structural Privacy Engine:** Traces multi-hop sensitive-data pathways and **Read-Then-Exfiltrate** bridges, evaluates hop/sink controls, suppresses dominated intermediate relay prefixes, and generates 6-part `ExplainableFinding` breakdowns with deterministic `evidence_strength` formulas.
- **WhatIf Counterfactual Cascade Simulator:** Evaluates hop-attenuated compromise propagation across unquarantined edges, computes target/mean blast deltas and per-layer defense stress, ranks counterfactually verified mitigations, and preserves clean baseline state on `Clear`.
- **Resilience, 5x5 Risk Matrix & Security Reports (`/reports`):** Integrates NetworkX cut-vertices (SPOFs), descendant blast radius, and persisted incidents/telemetry into 6-section provenance-tagged reports with structured **JSON** and print-ready **PDF** export.
- **Production Operations & Observability Stack:**
  - **Edge Security:** Nginx TLS 1.2/1.3 termination, strict CSP/HSTS/security headers, non-root `nginxinc/nginx-unprivileged`, and `/metrics` suppression at the edge.
  - **Metrics & Alerting:** Prometheus (`14` alert rules) + Alertmanager severity routing (`critical` vs `warning`), inhibition, and secret-file credential mounting.
  - **Centralized Logging:** Grafana Loki (`tsdb` v13) + Grafana Alloy collector with bounded stream labels, `request_id` structured metadata correlation, and defense-in-depth secret scrubbing.
  - **Encrypted Backups & DR:** Hardened `age` public-key encrypted PostgreSQL snapshots (`pg_dump --format=custom`), SHA-256 manifests, `rclone` off-site replication hooks, and verified restore CLI.

---

## System Architecture

```mermaid
flowchart LR
    Client["Browser SPA (React + TypeScript)"] -->|HTTPS :443 / :8443| Nginx["Nginx TLS & Security Headers Proxy"]
    Nginx -->|"Static Vite Assets & SPA"| Client
    Nginx -->|"/api/v1/* (X-Request-ID)"| API["FastAPI + 4 Uvicorn Workers + NetworkX"]
    API -->|"Pooled SQL (psycopg_pool)"| PG[("PostgreSQL 16 Primary")]
    API -->|"Atomic Lua Rate Limits"| Redis[("Redis 7 Store")]
    API -->|"Metrics :8000 /metrics"| Prom["Prometheus + Exporters"]
    Prom -->|"14 Alert Rules"| AM["Alertmanager (:9093)"]
    Alloy["Grafana Alloy Collector"] -->|"Scrubbed Logs + Correlation IDs"| Loki["Grafana Loki (:3100)"]
    Prom --> Grafana["Grafana Dashboards (127.0.0.1:3000)"]
    Loki --> Grafana
    PG -->|"pg_dump + age Public Key"| Backup["Encrypted Backup Runner (:9105)"]
    Backup -->|"Atomic rclone"| Offsite[("External Off-Site Storage")]
```

---

## Technology Stack

| Layer | Technologies |
| :--- | :--- |
| **Frontend** | React 19, TypeScript, Vite 8, Tailwind CSS 4, `@xyflow/react`, Recharts, Framer Motion, React Router DOM |
| **Backend API** | Python 3.14, FastAPI, Uvicorn (`--workers 4`), NetworkX 3.7, Pydantic v2, Argon2-CFFI, PyJWT |
| **Data & Cache** | PostgreSQL 16 (`psycopg_pool`), Redis 7 (`redis` Lua windows), SQLite 3 (WAL dev/single-node mode) |
| **Reverse Proxy** | `nginxinc/nginx-unprivileged` (TLS 1.2/1.3, HSTS, strict CSP, HTTP->HTTPS redirect) |
| **Observability** | Prometheus `v2.55.1`, Alertmanager `v0.35.1`, Grafana `11.3.0`, Grafana Loki `3.7.11`, Grafana Alloy `v1.22.0` |
| **Backup & DR** | `postgres:16-alpine` custom runner, `age` (asymmetric public-key encryption), `rclone` |
| **CI/CD & Security** | GitHub Actions (SHA-pinned), Trivy, Bandit, Ruff, `pip-audit`, `npm audit`, Gitleaks, CycloneDX & SPDX SBOMs |

---

## Repository Structure

```text
NEXUS-AI/
├── frontend/                   # React + TypeScript SPA, Dockerfile, and hardened Nginx templates
├── backend/                    # FastAPI app, NetworkX engines, SQLite/Postgres adapters, & 141+ pytest tests
│   ├── app/                    # API v1 routers, auth/RBAC, services, logging, metrics, & db migrations
│   └── tests/                  # Unit, integration, security, PostgreSQL/Redis, observability, & DR tests
├── backup/                     # Hardened encrypted PostgreSQL backup & DR container/CLI (`nexus_backup.py`)
├── monitoring/                 # Prometheus, Alertmanager, Loki, Alloy, and Grafana provisioning & dashboards
├── benchmark/                  # Reproducible E1-E5 benchmark fixtures, runner, and locked results checksum
├── research/                   # Formal graph methodology and scientific limitations documentation
├── sample_systems/             # Reference multi-agent architecture topologies
├── scripts/                    # TLS cert helper, CI benchmark parity verifier, and release deploy script
├── docs/                       # Architecture, security audits, DR runbooks, logging/alerting guides, & CI/CD docs
├── .github/workflows/          # SHA-pinned CI (`ci.yml`) and tagged release/deploy (`release.yml`)
├── docker-compose.yml          # Single-node hardened SQLite deployment stack
├── docker-compose.postgres.yml # Multi-worker PostgreSQL 16 + Redis 7 production stack
├── docker-compose.monitoring.yml # Internal Prometheus, Alertmanager, Loki, Alloy, exporters, & Grafana overlay
└── docker-compose.backup.yml   # Hardened scheduled encrypted backup overlay
```

---

## Local Development Setup

### 1. Backend (FastAPI + SQLite + NetworkX)

```bash
cd backend
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
uvicorn app.main:app --host 127.0.0.1 --port 8000
```

- Development mode exposes Swagger UI at `http://127.0.0.1:8000/docs` and seeds the three workspaces in `sample_systems/`.
- Override the SQLite path with `NEXUS_DB_PATH`. Never commit `.db` files or `.env` files.

### 2. Frontend (React + Vite)

```bash
cd frontend
cp .env.example .env   # sets VITE_API_BASE_URL=http://127.0.0.1:8000
npm install
npm run dev -- --host 127.0.0.1 --port 5173
```

---

## Docker Production Deployment

### Option A: Single-Host SQLite Compose Stack

```bash
cp .env.compose.example .env.compose
./scripts/generate_local_tls_cert.sh   # for local TLS testing; mount CA certs in production
# Edit .env.compose to set a >=32-char NEXUS_AUTH_SECRET and explicit NEXUS_CORS_ORIGINS
docker compose --env-file .env.compose up -d --build
```

### Option B: Scaled 4-Worker PostgreSQL + Redis + Full Observability + Encrypted Backup Stack

```bash
cp .env.postgres.example .env.postgres
cp .env.monitoring.example .env.monitoring
cp .env.backup.example .env.backup
./scripts/generate_local_tls_cert.sh
# Edit .env.* templates with strong passwords, >=32-char NEXUS_AUTH_SECRET, and public age key
docker compose \
  -f docker-compose.postgres.yml \
  -f docker-compose.monitoring.yml \
  -f docker-compose.backup.yml \
  --env-file .env.postgres \
  --env-file .env.monitoring \
  --env-file .env.backup \
  up -d --build
```

---

## Environment Templates Reference

Only non-secret `.example` templates are tracked in Git. Always copy locally to uncommitted `.env.*` files or mount Docker secret files under `/run/secrets/*`:

| Template | Scope | Key Required Values |
| :--- | :--- | :--- |
| [`.env.example`](.env.example) | Local backend dev/staging defaults | `NEXUS_ENV`, `NEXUS_AUTH_SECRET`, `NEXUS_CORS_ORIGINS` |
| [`.env.compose.example`](.env.compose.example) | Single-host SQLite Docker stack | `NEXUS_AUTH_SECRET` (>=32 chars), `NEXUS_CORS_ORIGINS`, TLS ports |
| [`.env.postgres.example`](.env.postgres.example) | 4-worker PostgreSQL + Redis stack | `POSTGRES_PASSWORD`, `NEXUS_AUTH_SECRET`, `NEXUS_CORS_ORIGINS` |
| [`.env.monitoring.example`](.env.monitoring.example) | Grafana, Prometheus, Alertmanager, Loki | `NEXUS_GRAFANA_ADMIN_PASSWORD`, `LOKI_RETENTION_PERIOD`, optional Alertmanager secret `*_FILE` paths |
| [`.env.backup.example`](.env.backup.example) | Scheduled encrypted `age` + `rclone` backup | `NEXUS_BACKUP_AGE_RECIPIENT` (`age1...` public key), `NEXUS_BACKUP_OFFSITE_MODE` |

---

## Testing & Benchmark Verification

### Backend Test Suite (SQLite + PostgreSQL 16 + Redis 7)

```bash
# Local SQLite, security, observability, backup/DR unit tests
backend/.venv/bin/pytest backend/tests -k "not test_stage10d4_postgres_redis" -v

# Full suite including PostgreSQL 16 & Redis 7 integration
NEXUS_TEST_PG_URL=postgresql://nexus:<pw>@127.0.0.1:5432/nexus_test \
NEXUS_TEST_REDIS_URL=redis://127.0.0.1:6379/0 \
backend/.venv/bin/pytest backend/tests -v
```

### E1–E5 Benchmarks & Parity Verification

```bash
# Verify CI benchmark parity without mutating benchmark/results.json or backend/data/nexus.db
backend/.venv/bin/python scripts/verify_ci_benchmarks.py

# Re-run full reproducible benchmark suite into an isolated output
backend/.venv/bin/python benchmark/run_benchmarks.py --output /tmp/results.json --warmup 1 --iterations 10
```

### Frontend Typecheck, Lint & Build

```bash
npm --prefix frontend exec tsc -- --noEmit
npm --prefix frontend run lint
npm --prefix frontend run build
```

---

## Documentation Index

- [Technical Architecture Specification](docs/ARCHITECTURE.md)
- [Production Deployment Architecture](docs/PRODUCTION_DEPLOYMENT_ARCHITECTURE.md) & [Roadmap](docs/PRODUCTION_DEPLOYMENT_ROADMAP.md)
- [Docker Deployment Guide](docs/DOCKER_DEPLOYMENT.md) & [PostgreSQL Migrations](docs/DATABASE_MIGRATIONS.md)
- [Observability & Monitoring](docs/OBSERVABILITY_AND_MONITORING.md) | [External Alerting Setup](docs/EXTERNAL_ALERTING_SETUP.md) | [Centralized Logging Setup](docs/CENTRALIZED_LOGGING_SETUP.md)
- [Encrypted Backup Setup](docs/ENCRYPTED_BACKUP_SETUP.md) & [Disaster Recovery Runbook](docs/DISASTER_RECOVERY_RUNBOOK.md)
- [CI/CD & Security Scanning](docs/CI_CD_AND_RELEASE.md) | [GitHub Repository Setup](docs/GITHUB_REPOSITORY_SETUP.md) | [Release & CI/CD Runbook](docs/RELEASE_AND_CICD_RUNBOOK.md)
- [Research Methodology](research/RESEARCH_METHODOLOGY.md) | [Evaluation & Benchmarks](docs/EVALUATION_AND_BENCHMARKS.md) | [Limitations & Future Work](research/LIMITATIONS_AND_FUTURE_WORK.md)

---

## Security & Operational Limitations

- **External Integrations Intentionally Unconfigured by Default:** Real external Alertmanager notification endpoints (Slack/PagerDuty/SMTP) and external cloud off-site storage (`rclone` S3/R2/B2/SFTP) are unconfigured out-of-the-box so deployments never transmit alerts or backups externally without explicit operator credentials.
- **Remote GitHub Actions Pending Connected Remote:** Workflows are validated locally and tested statically (`test_stage10d7_cicd.py`), while live GitHub Actions execution, GHCR publishing, and protected environment approvals require a connected GitHub repository and maintainer configuration.
- **Static Metadata Analysis Scope:** Security scoring inspects declared graph topologies and metadata rather than live network packet payloads.
- **Placeholder Secondary Routes:** Five secondary UI navigation routes remain intentional placeholders (`/topology`, `/adversarial`, `/risk-intelligence`, `/research-lab`, `/settings`).

---

## License Recommendation

No `LICENSE` file has been selected or added automatically; choose intentionally before making the repository public:

- **Apache License 2.0 (Recommended):** Best suited for security platforms and portfolio/enterprise reference architectures because it provides an explicit patent license grant alongside permissive reuse and commercial compatibility.
- **MIT License:** Minimal permissive alternative if short, frictionless boilerplate without explicit patent clauses is preferred.

---

## Contributing

1. Fork or branch off `main` (`git checkout -b feat/<topic>`).
2. Never commit `.env*` files, private keys (`*.key`, `*.agekey`), SQLite `.db` files, backup archives, or local machine paths.
3. Verify all backend tests, frontend `tsc`/`lint`/`build`, and `scripts/verify_ci_benchmarks.py` pass cleanly before opening a Pull Request against `main`.
