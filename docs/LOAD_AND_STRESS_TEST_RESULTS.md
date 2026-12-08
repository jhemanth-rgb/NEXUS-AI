# NEXUS-AI Stage 10D.8 Load, Stress & Failure-Recovery Test Results

Executed against the isolated **`nexus-stage10d8`** Compose stack on `2026-12-08` using TLS 1.2/1.3 Nginx (`127.0.0.1:8494`), **4 Uvicorn workers**, `postgres:16-alpine` (`pool_min=2`, `pool_max=10` per worker), `redis:7-alpine`, and Prometheus/Grafana monitoring (`127.0.0.1:3002`).

---

## 1. Environment & Topology

- **Backend:** [backend/Dockerfile](../backend/Dockerfile) (`python:3.14.10-slim`), `uvicorn --workers 4`, `mem_limit: 1024m`, `cpus: 2.0`, `PROMETHEUS_MULTIPROC_DIR=/tmp/prometheus_multiproc`, `ConnectionPool(..., check=ConnectionPool.check_connection, max_idle=60.0)`.
- **Frontend Proxy:** [frontend/Dockerfile](../frontend/Dockerfile) (`nginxinc/nginx-unprivileged:1.29-alpine`), TLS 1.2/1.3, `mem_limit: 256m`, `cpus: 0.5`.
- **Database & Cache:** `postgres:16-alpine` (`mem_limit: 512m`, `cpus: 1.0`), `redis:7-alpine` (`mem_limit: 128m`, `cpus: 0.25`, `--maxmemory 64mb --maxmemory-policy allkeys-lru`).

---

## 2. Measured Load & Stress Workloads

### Workload A — Sustained Authenticated API Read Traffic (`25` concurrent × `40` requests = `1,000` requests)
Endpoints rotated over TLS Nginx: `/api/v1/workspaces`, `/api/v1/workspaces/ws-enterprise-mesh/overview`, `/api/v1/workspaces/ws-finops-swarm/incidents`, and `/api/v1/health/ready`.

| Metric | Measured Value |
| :--- | :--- |
| Total Requests / Duration | `1,000` requests in `10.774s` |
| Throughput | `92.82 req/s` |
| HTTP Status Breakdown | `200`: `1,000` (`100.0%`), `5xx`: `0` |
| Latency (`min` / `mean`) | `3.43 ms` / `246.24 ms` |
| Latency (`p50` / `p95` / `p99` / `max`) | `188.73 ms` / `638.63 ms` / `796.88 ms` / `946.56 ms` |

### Workload B — High-Concurrency Pool Saturation Burst (`60` concurrent × `10` requests = `600` requests)
Concurrent DB-backed queries exceeding `pool_max=10` per worker (`40` pooled slots across 4 workers) across `/overview` and `/incidents`.

| Metric | Measured Value |
| :--- | :--- |
| Total Requests / Duration | `600` requests in `4.302s` |
| Throughput | `139.46 req/s` |
| HTTP Status Breakdown | `200`: `600` (`100.0%`), `5xx`: `0` |
| Latency (`min` / `mean`) | `21.86 ms` / `400.82 ms` |
| Latency (`p50` / `p95` / `p99` / `max`) | `385.71 ms` / `712.44 ms` / `825.90 ms` / `910.59 ms` |
| Observed Worker Pool State (`/metrics` post-drain) | `min=2`, `max=10`, `size=10`, `available=10`, `in_use=0`, `waiting=0` |

### Workload C — Compute & Distributed Rate-Limit Burst (`24` concurrent ShadowLeak scans)
Burst of 24 concurrent `POST /api/v1/workspaces/ws-enterprise-mesh/shadowleak/scan` calls under the `analysis` policy (`limit=15 / 60s`).

| Metric | Measured Value |
| :--- | :--- |
| Total Requests / Duration | `24` requests in `0.100s` (`239.69 req/s`) |
| HTTP Status Breakdown | `200`: `15`, `429`: `9`, `5xx`: `0` |
| Latency (`min` / `p50` / `p95` / `p99` / `max`) | `30.82 ms` / `42.49 ms` / `92.89 ms` / `93.69 ms` / `93.69 ms` |
| Prometheus `nexus_rate_limit_decisions_total` | `analysis/allowed=16.0` (incl. 1 earlier test scan), `analysis/rejected=9.0` |

WhatIf lifecycle smoke test immediately after Workload C: `POST /whatif/run` -> `200`, `DELETE /whatif/active` -> `200`.

---

## 3. Container Resource Footprint (`docker stats --no-stream`)

| Container | Baseline Memory (% of Limit) | Post-Load Memory (% of Limit) | Post-Load CPU |
| :--- | :--- | :--- | :--- |
| `nexus-stage10d8-backend-1` (4 workers) | `312.5 MiB / 1 GiB` (`30.52%`) | `345.3 MiB / 1 GiB` (`33.72%`) | `0.98%` |
| `nexus-stage10d8-frontend-1` (Nginx TLS) | `14.22 MiB / 256 MiB` (`5.56%`) | `14.31 MiB / 256 MiB` (`5.59%`) | `0.00%` |
| `nexus-stage10d8-postgres-1` | `43.96 MiB / 512 MiB` (`8.59%`) | `118.2 MiB / 512 MiB` (`23.08%`) | `3.19%` |
| `nexus-stage10d8-redis-1` | `10.74 MiB / 128 MiB` (`8.39%`) | `10.73 MiB / 128 MiB` (`8.38%`) | `0.78%` |
| `nexus-stage10d8-prometheus-1` | `44.12 MiB / 512 MiB` (`8.62%`) | `43.41 MiB / 512 MiB` (`8.48%`) | `0.21%` |
| `nexus-stage10d8-grafana-1` | `70.7 MiB / 384 MiB` (`18.41%`) | `70.59 MiB / 384 MiB` (`18.38%`) | `0.06%` |

---

## 4. Chaos & Failure-Recovery Results

### Redis Outage & Recovery (`docker stop` -> outage probes -> `docker start`)
- During Redis outage: `/api/v1/health/ready` returned **`503`**; `POST /api/v1/auth/login` failed closed with **`503`**.
- After `docker start nexus-stage10d8-redis-1`: readiness and login protection recovered to **`200`** in **`0.15s`**.

### PostgreSQL Abrupt Restart & Defect Discovery / Remediation
- **Initial Defect Discovered:** During the initial run, abrupt `docker restart postgres` terminated cached worker sockets (`psycopg.errors.AdminShutdown`), and worker pools without checkout liveness checks or transient backoff handling suffered `PoolTimeout` mapped to HTTP `500`.
- **Scoped Remediation Applied:**
  1. Configured `check=ConnectionPool.check_connection` and `max_idle=60.0` in [database.py](../backend/app/db/database.py).
  2. Added `DatabaseUnavailableError` (`PoolTimeout`, `OperationalError`, `AdminShutdown`, calling `pool.check()` on timeout) mapped cleanly to **HTTP `503`** (`Retry-After: 2`) in [main.py](../backend/app/main.py).
- **Verified Retest Result:** After `docker restart nexus-stage10d8-postgres-1`, transition probes saw `[503, 200]` (`0` `500` errors), first pooled `200` completed in **`10.73s`**, and all 12 follow-up multi-worker overview requests plus `POST /api/v1/auth/login` succeeded with `200`.
