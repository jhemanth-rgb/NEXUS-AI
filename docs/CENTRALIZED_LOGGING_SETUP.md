# NEXUS-AI Centralized Logging & Log Intelligence (Stage 10E.2)

**Last Updated:** 2026-12-08  
**Scope:** Internal Grafana Loki (`grafana/loki:3.7.11`) + Grafana Alloy (`grafana/alloy:v1.22.0`) collection pipeline, bounded label schema, structured JSON correlation tracing, defense-in-depth scrubbing, retention, and operational runbook.

---

## 1. Architecture & Isolation

All log aggregation runs strictly inside the private `nexus_internal` Docker network (`ports:` never published on Loki or Alloy):

```mermaid
flowchart LR
    Apps["Core Services (backend, frontend/Nginx, postgres, redis, prometheus, alertmanager)"] -->|stdout/stderr json-file driver| DockerSock["/var/run/docker.sock (ro)"]
    DockerSock -->|Collect & scrub| Alloy["Grafana Alloy v1.22.0 (:12345 internal)"]
    Alloy -->|Push http://loki:3100| Loki["Grafana Loki 3.7.11 (:3100 internal)"]
    Loki -->|Persist TSDB + chunks| VolLoki[("nexus_loki_data")]
    Alloy -->|Persist tail positions| VolAlloy[("nexus_alloy_data")]
    Loki -->|Scrape :3100/metrics| Prom["Prometheus (:9090 internal)"]
    Alloy -->|Scrape :12345/metrics| Prom
    Grafana["Grafana 11.3.0 (127.0.0.1:3000)"] -->|Query datasource nexus-loki| Loki
```

### Pinned Images & Container Hardening
- **Grafana Loki:** `grafana/loki:3.7.11` (distroless `uid=10001`, `read_only: true`, `/tmp` tmpfs, `cap_drop: [ALL]`, `no-new-privileges:true`, `analytics.reporting_enabled: false`).
- **Grafana Alloy:** `grafana/alloy:v1.22.0` (`--disable-reporting`, `read_only: true`, `/tmp` tmpfs, `cap_drop: [ALL]`, `no-new-privileges:true`, read-only Docker socket `/var/run/docker.sock:ro`).

---

## 2. Log Sources, Label Cardinality & Correlation Tracing

Alloy collects logs exclusively for NEXUS-AI services matching `com.docker.compose.service` (`backend`, `frontend`, `postgres`, `redis`, `prometheus`, `alertmanager`, `grafana`).

| Indexed Loki Label | Bounded Values / Purpose |
| :--- | :--- |
| `service` | `nexus-ai-backend`, `nexus-ai-proxy`, `postgres`, `redis`, `prometheus`, `alertmanager`, `grafana` |
| `component` | `api`, `proxy`, `database`, `cache`, `monitoring`, `alerting` |
| `level` | Normalized severity (`debug`, `info`, `warn`, `warning`, `error`, `critical`) |
| `log_channel` | Backend channel (`http_access`, `security_audit`, `application`) |
| `compose_service` / `compose_project` | Compose service/project scope |

- **No High-Cardinality Labels:** `request_id`, `user_id`, `actor_id`, `workspace_id`, `email`, `token`, `remote_addr`, and `route` are **never** indexed as Loki stream labels (`max_label_names_per_series: 15`, `max_streams_per_user: 5000`).
- **Correlation IDs Without Label Explosion:** Backend JSON logs ([logging_utils.py](../backend/app/core/logging_utils.py)) and Nginx JSON access logs (`nexus_json`) share `request_id` propagated via `X-Request-ID`. Alloy extracts `request_id` into Loki **structured metadata** (`stage.structured_metadata`), preserving fast LogQL trace lookups (`{service=~"nexus-ai-backend|nexus-ai-proxy"} | json | request_id="<id>"`) without creating per-request streams.

---

## 3. Privacy, Secret Scrubbing & Outage Resilience

1. **Application Layer ([logging_utils.py](../backend/app/core/logging_utils.py)):**
   - Access logs record only method, route template, status code, duration, and safe error category (never bodies or auth headers).
   - Security audit events (`emit_security_audit_event`) record opaque `actor_id` / `actor_role` and redact sensitive metadata keys (`password`, `secret`, `token`, `authorization`, `jwt`, `api_key`, `db_url`, `redis_url`, `credentials`, `webhook`, `private_key`).
   - `scrub_sensitive_text()` redacts DB/Redis URL passwords, Slack/Discord webhook secret paths, Bearer headers, JWTs, query-string secret params, and key-value secrets.
2. **Nginx Edge Proxy ([nginx-tls.conf.template](../frontend/nginx-tls.conf.template)):**
   - Access logs emit JSON using `$uri` (omitting query strings, request bodies, and `Authorization` headers) to `/dev/stdout`; errors emit to `/dev/stderr`.
3. **Collector Defense-in-Depth ([config.alloy](../monitoring/alloy/config.alloy)):**
   - Applies regex `stage.replace` scrubbing across all container streams (DB/Redis URLs, Bearer tokens, JWTs, Slack/Discord webhooks, key-value credential strings) before pushing to Loki.
4. **Non-Blocking Outage Behavior:**
   - Containers log to Docker's local `json-file` driver cleanly even if Loki or Alloy stops (`loki.write` retries with bounded `max_backoff_period = 1m`). Loki outages never crash or stall FastAPI, Nginx, PostgreSQL, or Redis.

---

## 4. Retention, Storage Limits & Container Log Rotation

- **Docker Container Log Rotation:** Every Compose service configures `driver: json-file` with `max-size: "10m"` and `max-file: "5"` (capped at ~`50 MB` per container on disk).
- **Loki TSDB Retention ([loki-config.yml](../monitoring/loki/loki-config.yml)):**
  - `schema_config`: `tsdb` (`v13`, `object_store: filesystem`).
  - `compactor.retention_enabled: true`, `delete_request_store: filesystem`, `compaction_interval: 10m`, `retention_delete_delay: 2h`.
  - `limits_config.retention_period`: configurable via `LOKI_RETENTION_PERIOD` in `.env.monitoring` (default `168h` = 7 days), plus `ingestion_rate_mb: 8` (`16` MB burst) and `max_line_size: 256kb`.
- **Manual/Ad-hoc Deletion:** Operators can query/delete matching intervals via internal Loki delete API when required (`auth_enabled: false` is scoped strictly to `nexus_internal`; multi-tenant or shared deployments must add gateway authentication and `auth_enabled: true`).

---

## 5. Grafana Querying & Dashboard (`nexus-ai-logs`)

- Provisioned datasource [loki.yml](../monitoring/grafana/provisioning/datasources/loki.yml) (`uid: nexus-loki`, `http://loki:3100`).
- Dark-theme dashboard [nexus-logs.json](../monitoring/grafana/dashboards/nexus-logs.json) (`NEXUS-AI Centralized Logs & Correlation Trace`) provides `$service`, `$level`, and `$request_id` filters without modifying [nexus-overview.json](../monitoring/grafana/dashboards/nexus-overview.json).

### Useful LogQL Examples
- **Trace a single correlation ID across Nginx and backend:**
  `{service=~"nexus-ai-backend|nexus-ai-proxy"} | json | request_id="req-..."`
- **Inspect authentication & RBAC audit events:**
  `{service="nexus-ai-backend", log_channel="security_audit"} | json`
- **Find slow or 5xx Nginx proxy requests:**
  `{service="nexus-ai-proxy"} | json | status >= 500`
- **Check Postgres/Redis errors:**
  `{service=~"postgres|redis"} |~ "(?i)(error|fatal|warning)"`
