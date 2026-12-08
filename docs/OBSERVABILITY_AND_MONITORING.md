# NEXUS-AI Production Observability, Logging & Monitoring Guide (Stage 10D.6)

This document details the production observability architecture implemented across FastAPI, Nginx TLS reverse proxy, PostgreSQL, Redis, Prometheus, and Grafana.

---

## 1. Architecture Overview

| Layer | Component | Exposure | Signal Produced |
| :--- | :--- | :--- | :--- |
| Edge Reverse Proxy | Nginx ([nginx-tls.conf.template](../frontend/nginx-tls.conf.template), [nginx-common-locations.conf](../frontend/nginx-common-locations.conf)) | `127.0.0.1:8080/8443` | JSON proxy access logs (`nexus-ai-proxy`), `ngx-*` correlation IDs, blocks external `/metrics` |
| Backend API | FastAPI + Uvicorn ([main.py](../backend/app/main.py), [metrics.py](../backend/app/core/metrics.py)) | Internal `8000/tcp` only | Structured JSON app/access/audit/DB logs; multi-worker `/metrics` endpoint |
| Database Exporter | `postgres-exporter:v0.16.0` | Internal `9187/tcp` only | PostgreSQL `pg_up`, connections, commits, locks, replication/table metrics |
| Cache Exporter | `redis_exporter:v1.66.0` | Internal `9121/tcp` only | Redis `redis_up`, clients, memory usage, command rate |
| Metrics Store | `prom/prometheus:v2.55.1` | Internal `9090/tcp` only | Scrapes internal targets on `nexus_internal`; evaluates [alerts.yml](../monitoring/prometheus/alerts.yml); stores TSDB in `nexus_prom_data` |
| Visualization | `grafana/grafana:11.3.0` | `127.0.0.1:3000` (Auth Required) | Provisioned datasource (`nexus-prometheus`) & dashboard (`NEXUS-AI Production Observability Overview`); state in `nexus_grafana_data` |

---

## 2. Structured JSON Logging & Correlation IDs

Implemented in [logging_utils.py](../backend/app/core/logging_utils.py) and [main.py](../backend/app/main.py).

### End-to-End Request Correlation
1. **Nginx Edge (`$nexus_request_id`)**: Accepts client `X-Request-ID` only if it matches `^[A-Za-z0-9._-]{1,64}$`; otherwise generates `ngx-$request_id`. Forwards `$nexus_request_id` upstream via `proxy_set_header X-Request-ID $nexus_request_id;`.
2. **Nginx JSON Logs (`nexus_json`)**: Emits single-line JSON to `/dev/stdout` containing `timestamp`, `service` (`nexus-ai-proxy`), `request_id`, `remote_addr`, `method`, `uri` (without query string), `status`, `body_bytes_sent`, `request_time`, `upstream_response_time`, and `scheme`.
3. **Backend (`RequestCorrelationMiddleware`)**: Accepts sanitized `X-Request-ID` (or generates `req-<hex>`), stores it in `_REQUEST_ID_CTX`, injects it into every `nexus.*` log record, echoes `X-Request-ID` on every HTTP response, and logs request completion via `nexus.access`. Container startup passes `--no-access-log` to Uvicorn so duplicate unstructured Uvicorn access lines are suppressed.

### Structured Log Schema
Every `nexus.*` record formatted via `JsonStructuredFormatter` emits:
- Common fields: `timestamp`, `level`, `service` (`NEXUS_SERVICE_NAME`, default `nexus-ai-backend`), `environment` (`NEXUS_ENV`), `logger`, `log_channel` (`http_access`, `security_audit`, `application`), `request_id`, `message`.
- HTTP access logs (`nexus.access`): additionally emit `method`, `route` (FastAPI route template or `unmatched`), `status_code`, `duration_ms`, and `error_category`.

### Secret Redaction Guarantees
- `scrub_sensitive_text()` redacts credentials inside URLs (`postgresql://user:***@...`, `redis://:***@...`), `Bearer <token>` values, standalone 3-segment JWT strings (`eyJ...`), and inline `password`/`secret`/`token`/`api_key`/`authorization` key-value pairs before serialization—including exception messages and tracebacks.
- `_scrub_metadata()` scrubs sensitive audit dictionary keys (`password`, `passwd`, `secret`, `token`, `authorization`, `cookie`, `jwt`, `api_key`, `db_url`, `database_url`, `redis_url`) to `"[REDACTED]"`.

---

## 3. Bounded-Cardinality Prometheus Metrics (`/metrics`)

Implemented in [metrics.py](../backend/app/core/metrics.py) using `prometheus-client==0.26.0`:

| Metric Name | Type | Labels (Strictly Bounded) | Purpose |
| :--- | :--- | :--- | :--- |
| `nexus_http_requests_total` | Counter | `method`, `route`, `status` | Total HTTP responses by method, FastAPI template route (or `unmatched`), and status code |
| `nexus_http_errors_total` | Counter | `method`, `route`, `error_category`, `status` | HTTP `4xx`/`5xx` counts grouped by normalized `error_category` |
| `nexus_http_request_duration_seconds` | Histogram | `method`, `route` | Request latency distribution (`5ms` to `10s` buckets) |
| `nexus_http_requests_in_progress` | Gauge (`livesum`) | `method` | Active concurrent HTTP requests across worker processes |
| `nexus_db_errors_total` | Counter | `dialect`, `error_kind` | SQLite & PostgreSQL errors (`duplicate`, `integrity`, `operational`, `pool`) |
| `nexus_rate_limit_decisions_total` | Counter | `policy`, `outcome` | Rate-limit decisions (`allowed`, `rejected`, `backend_unavailable`) by policy |
| `nexus_background_task_failures_total` | Counter | `task_name` | Startup init, lifecycle cleanup, migration, and background task failures |
| `nexus_backend_info` | Gauge | `service`, `environment`, `db_backend`, `rate_limit_backend`, `workers_mode` | Active backend runtime topology metadata |
| `nexus_backend_ready` | Gauge | `db_backend` | Live readiness (`1.0` ready, `0.0` unready) |
| `nexus_redis_configured` / `nexus_redis_available` | Gauge | *(none)* | Redis rate-limit configuration state and live connectivity (`PING`) |
| `nexus_db_pool_connections` | Gauge | `state` (`min`, `max`, `size`, `available`, `in_use`, `waiting`) | Active PostgreSQL `psycopg_pool` utilization on the scraped worker |
| `process_*` | ProcessCollector | *(standard)* | Backend worker RSS memory, CPU seconds, open file descriptors |

### Cardinality & Multi-Worker Safety
- **No Unbounded Labels:** Never labels metrics with user IDs, workspace IDs, IP addresses, JWTs, or unmatched scanner paths. Unmatched URLs collapse cleanly to `route="unmatched"`; matched API routes emit parameterized FastAPI templates (e.g., `/api/v1/workspaces/{workspace_id}/overview`).
- **4-Worker Aggregation (`PROMETHEUS_MULTIPROC_DIR`):** Multi-worker PostgreSQL deployments ([docker-compose.postgres.yml](../docker-compose.postgres.yml)) configure `PROMETHEUS_MULTIPROC_DIR=/tmp/prometheus_multiproc`. [docker-entrypoint.sh](../backend/docker-entrypoint.sh) clears stale mmap state on container boot, `MultiProcessCollector` aggregates counters/histograms/live-sum gauges across all workers, and worker shutdown calls `mark_process_dead(os.getpid())`.
- **Internal Exposure Only:** Nginx explicitly returns `404` on `/metrics` and `/api/v1/metrics` ([nginx-common-locations.conf](../frontend/nginx-common-locations.conf)). Setting `NEXUS_METRICS_ENABLED=false` disables `/metrics` in the backend directly.

---

## 4. Monitoring Compose Stack & Grafana Access

Files: [docker-compose.monitoring.yml](../docker-compose.monitoring.yml), [.env.monitoring.example](../.env.monitoring.example).

### Launch Multi-Worker Production + Monitoring Stack
```bash
cp .env.postgres.example .env.postgres
cp .env.monitoring.example .env.monitoring
# Populate strong POSTGRES_PASSWORD, NEXUS_AUTH_SECRET, and NEXUS_GRAFANA_ADMIN_PASSWORD

./scripts/generate_local_tls_cert.sh   # or install PKI/ACME certs in ./certs
docker compose -f docker-compose.postgres.yml -f docker-compose.monitoring.yml \
  --env-file .env.postgres --env-file .env.monitoring up -d --build
```

For single-instance SQLite deployments without Postgres/Redis containers, launch Prometheus & Grafana only:
```bash
docker compose -f docker-compose.yml -f docker-compose.monitoring.yml \
  --env-file .env.compose --env-file .env.monitoring up -d --build prometheus grafana
```

### Security & Retention Controls
- **Grafana (`http://127.0.0.1:3000`):** Bound strictly to loopback (`${NEXUS_BIND_HOST:-127.0.0.1}`), with `GF_AUTH_ANONYMOUS_ENABLED=false`, `GF_USERS_ALLOW_SIGN_UP=false`, Gravatar/telemetry disabled, and required administrator credentials (`NEXUS_GRAFANA_ADMIN_USER`, `NEXUS_GRAFANA_ADMIN_PASSWORD`). For remote team access, front Grafana with an authenticated TLS/SSO reverse proxy or SSH tunnel (`ssh -L 3000:127.0.0.1:3000`).
- **Internal-Only Metrics Targets:** Prometheus (`9090`), `postgres-exporter` (`9187`), and `redis-exporter` (`9121`) have `expose:` declarations only and are unreachable from the host public interface.
- **Persistent Retention:** Prometheus TSDB persists in `nexus_prom_data` with `--storage.tsdb.retention.time=${PROMETHEUS_RETENTION_TIME:-15d}` and `--storage.tsdb.retention.size=${PROMETHEUS_RETENTION_SIZE:-2GB}`. Grafana dashboards/state persist in `nexus_grafana_data`.

---

## 5. Starter Alert Rules & Tuning

Defined in [alerts.yml](../monitoring/prometheus/alerts.yml) and validated with `promtool check rules`. All numeric thresholds and `for:` windows are configurable starter defaults—adjust them to match your production traffic profile and SLOs:

| Alert Rule | Condition (Starter Default) | `for` | Severity |
| :--- | :--- | :--- | :--- |
| `NexusBackendDown` | `up{job="nexus-backend"} == 0` | `1m` | `critical` |
| `NexusBackendNotReady` | `nexus_backend_ready == 0` | `1m` | `critical` |
| `NexusPostgresDown` | `pg_up == 0` | `1m` | `critical` |
| `NexusRedisDown` | `(nexus_redis_configured == 1 and nexus_redis_available == 0) or (redis_up == 0)` | `1m` | `critical` |
| `NexusHigh5xxErrorRate` | 5xx error ratio `> 5%` with traffic `> 0.1 req/s` | `2m` | `critical` |
| `NexusHighRequestLatencyP95` | `p95` request duration `> 1.5s` (excluding `/metrics`) | `5m` | `warning` |
| `NexusRateLimitSpike` | Rate-limit rejections `> 1.0 req/s` | `2m` | `warning` |
| `NexusRateLimitBackendFailures` | `rate_limit_decisions_total{outcome="backend_unavailable"} > 0` | `30s` | `critical` |
| `NexusPostgresPoolWaiters` | `nexus_db_pool_connections{state="waiting"} > 0` | `2m` | `warning` |
| `NexusDatabaseErrors` | Non-duplicate DB errors `> 5` in 5m | `1m` | `warning` |
| `NexusBackgroundTaskFailures` | Any startup, cleanup, migration, or task failure in 15m | `0m` | `critical` |

Validate rule syntax locally after edits:
```bash
docker run --rm --entrypoint promtool -v "$PWD/monitoring/prometheus:/etc/prometheus:ro" \
  prom/prometheus:v2.55.1 check rules /etc/prometheus/alerts.yml
```

### Extending to Alertmanager & Log Aggregation
- **Alertmanager:** Add an `alerting.alertmanagers` target in [prometheus.yml](../monitoring/prometheus/prometheus.yml) pointing to your internal Alertmanager service to route `critical`/`warning` alerts to Slack, PagerDuty, or email.
- **Centralized JSON Logs (Loki/SIEM):** Because all Nginx and FastAPI logs write single-line JSON to container `stdout`/`stderr` via Docker's `json-file` driver (`max-size=10m`, `max-file=5`), vector/Fluent Bit/Promtail log shippers can ingest container stdout logs without mounting host `/var/run/docker.sock` inside application containers or granting root privileges to Grafana/Prometheus.
