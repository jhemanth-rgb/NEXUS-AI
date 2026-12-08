# NEXUS-AI External Monitoring & Alert Delivery (Stage 10E.1)

**Last Updated:** 2026-12-08  
**Scope:** Internal Prometheus Alertmanager (`prom/alertmanager:v0.35.1`), severity-based routing, deduplication/grouping/inhibition, secret-file credential injection, safe local fallback, and operational runbook.

---

## 1. Architecture & Security Posture

Alertmanager sits exclusively on the private Docker internal network (`nexus_internal`) with no public port mapping (`expose: ["9093"]` only):

```mermaid
flowchart LR
    Backend["NEXUS-AI Backend (:8000 /metrics)"] -->|Scrape 15s| Prom["Prometheus (:9090, internal)"]
    PGExp["postgres-exporter (:9187)"] -->|Scrape 15s| Prom
    RedExp["redis-exporter (:9121)"] -->|Scrape 15s| Prom
    Prom -->|Evaluate 11 alert rules| AM["Alertmanager (:9093, internal)"]
    AM -->|Scrape metrics| Prom
    AM -->|"/etc/alertmanager/docker-entrypoint.sh"| Sec["Mounted Secret Files (/run/secrets/*, 0400/0600)"]
    AM -->|"Unconfigured / Invalid creds"| Local["Safe No-Op Receiver (nexus-local-dev)"]
    AM -->|"Configured severity=critical"| Crit["nexus-critical (Webhook / SMTP)"]
    AM -->|"Configured severity=warning"| Warn["nexus-warning (Webhook / SMTP)"]
```

### Container Hardening
- **Pinned Image:** `prom/alertmanager:v0.35.1` (`uid=65534` / `nobody`).
- **Filesystem & Capabilities:** `read_only: true`, `/tmp:rw,noexec,nosuid,size=16m` tmpfs for rendered runtime config, `cap_drop: [ALL]`, `security_opt: [no-new-privileges:true]`.
- **Network Isolation:** Only exposed internally on port `9093`; never published via `ports:`.
- **Persistence:** Named Docker volume `nexus_alertmanager_data:/alertmanager` preserves silences and notification logs (`nflog`) across container restarts.

---

## 2. Alert Routing, Grouping, Deduplication & Inhibition

Both the checked-in baseline [alertmanager.yml](../monitoring/alertmanager/alertmanager.yml) and the runtime template in [docker-entrypoint.sh](../monitoring/alertmanager/docker-entrypoint.sh) implement:

| Feature | Setting | Purpose |
| :--- | :--- | :--- |
| **Resolve Timeout** | `5m` | Marks active alerts resolved when Prometheus stops firing them. |
| **Grouping Key** | `group_by: ["alertname", "severity", "component"]` | Batches related multi-instance alerts (e.g., `NexusRedisDown` from both `backend:8000` and `redis-exporter:9121`) into one notification. |
| **Critical Route (`severity="critical"`)** | `receiver: nexus-critical`, `group_wait: 10s`, `group_interval: 1m`, `repeat_interval: 1h` | Fast paging/notifications for outages and high 5xx error rates. |
| **Warning Route (`severity="warning"`)** | `receiver: nexus-warning`, `group_wait: 30s`, `group_interval: 5m`, `repeat_interval: 6h` | Lower-urgency routing for latency spikes, pool waiters, and rate-limit bursts. |
| **Inhibition Rule 1** | `NexusBackendDown` inhibits `component=~"backend\|api"` (`alertname!="NexusBackendDown"`, same `job`) | Prevents noisy cascading HTTP/readiness alerts while backend scraping itself fails. |
| **Inhibition Rule 2** | `NexusRedisDown` inhibits `NexusBackendNotReady` | Suppresses redundant readiness pages when Redis is already alerting as down. |
| **Resolution Delivery** | `send_resolved: true` on configured receivers | Emits a single `status: "resolved"` recovery notification when the incident ends. |

All 11 alerting rules remain defined in [alerts.yml](../monitoring/prometheus/alerts.yml), and Prometheus references `alertmanager:9093` under `alerting.alertmanagers` and `scrape_configs` in [prometheus.yml](../monitoring/prometheus/prometheus.yml).

---

## 3. Secret-Safe External Delivery Configuration

> [!IMPORTANT]
> Never store real webhook URLs, API tokens, bearer tokens, or SMTP passwords in Git, image layers, CLI flags, or checked-in YAML files.

### Safe Fallback Behavior (Default Out-of-the-Box)
- With no external receiver variables or secret files mounted, `docker-entrypoint.sh` logs:
  `INFO: External Alertmanager receivers are unconfigured; retaining safe local no-op receiver ('nexus-local-dev').`
- If any provided `*_FILE`, secret mount, or SMTP setting is malformed, empty, or unreadable, `docker-entrypoint.sh` logs a `WARN` explicitly stating that external alert delivery is **DISABLED**, never logs secret contents, and falls back to `/etc/alertmanager/alertmanager.yml` so Prometheus, Grafana, and NEXUS-AI startup never fail.

### Option A (Recommended): Mounted Docker Secret Files
Place secret files outside Git (for example in `monitoring/alertmanager/secrets/`, which is gitignored) readable only by container UID `65534` (`chown 65534:65534` and `chmod 0400` on Linux hosts):

- `monitoring/alertmanager/secrets/critical_webhook_url`
- `monitoring/alertmanager/secrets/warning_webhook_url`
- `monitoring/alertmanager/secrets/webhook_bearer_token`
- `monitoring/alertmanager/secrets/smtp_password`

Reference them cleanly in a local, uncommitted Compose override (`docker-compose.monitoring.override.yml`) or Docker `secrets:`:

```yaml
services:
  alertmanager:
    volumes:
      - ./monitoring/alertmanager/secrets/critical_webhook_url:/run/secrets/alertmanager_critical_webhook_url:ro
      - ./monitoring/alertmanager/secrets/warning_webhook_url:/run/secrets/alertmanager_warning_webhook_url:ro
      - ./monitoring/alertmanager/secrets/webhook_bearer_token:/run/secrets/alertmanager_webhook_bearer_token:ro
```

`docker-entrypoint.sh` automatically detects `/run/secrets/alertmanager_*` (or explicit `ALERTMANAGER_*_FILE` paths) and writes `/tmp/alertmanager.runtime.yml` (`chmod 0600`) referencing Alertmanager native `url_file:`, `credentials_file:`, and `smtp_auth_password_file:` directives — ensuring secrets are never interpolated onto command-line arguments (`ps`), process environment listings, or logs.

### Option B: Authenticated HTTPS Webhook (`ALERTMANAGER_WEBHOOK_BEARER_TOKEN_FILE`)
Supported out of the box when `webhook_bearer_token` is mounted: Alertmanager sends `Authorization: Bearer <token>` using `http_config.authorization.credentials_file`.

### Option C: Slack, Microsoft Teams / Generic Webhook, or PagerDuty-Compatible Relay
- **Slack Incoming Webhook:** Write the Slack incoming webhook URL (`https://hooks.slack.com/services/...`) as a single line inside `critical_webhook_url` / `warning_webhook_url` (or route through an internal webhook relay for custom formatting). Note: Slack expects `text`/`blocks`; Alertmanager's generic `webhook_configs` sends Alertmanager JSON schema, so direct Slack webhooks typically work best via an internal webhook-transformer sidecar or Slack workflow webhook trigger, or by configuring `slack_configs` if dedicated Slack formatting is desired later.
- **SMTP Email Notifications:** Set non-secret routing vars in your local uncommitted `.env.monitoring` and mount the password via `/run/secrets/alertmanager_smtp_password`:

```dotenv
ALERTMANAGER_SMTP_SMARTHOST=smtp.example.com:587
ALERTMANAGER_SMTP_FROM=nexus-alerts@example.com
ALERTMANAGER_SMTP_TO=oncall@example.com
ALERTMANAGER_CRITICAL_EMAIL_TO=oncall-critical@example.com
ALERTMANAGER_WARNING_EMAIL_TO=ops-warnings@example.com
ALERTMANAGER_SMTP_USERNAME=nexus-smtp-user
ALERTMANAGER_SMTP_PASSWORD_FILE=/run/secrets/alertmanager_smtp_password
ALERTMANAGER_SMTP_REQUIRE_TLS=true
ALERTMANAGER_EMAIL_WARNINGS=true
```

---

## 4. Validation & Safe Local Testing

### Static Config Validation
```bash
docker run --rm --entrypoint amtool \
  -v "$PWD/monitoring/alertmanager:/etc/alertmanager:ro" \
  prom/alertmanager:v0.35.1 check-config /etc/alertmanager/alertmanager.yml

docker run --rm --entrypoint promtool \
  -v "$PWD/monitoring/prometheus:/etc/prometheus:ro" \
  prom/prometheus:v2.55.1 check config /etc/prometheus/prometheus.yml
```

### Silencing & Recovery Notes
- Create/list silences internally via `amtool` or Alertmanager API (`/api/v2/silences`) inside the Docker network (`nexus_internal`); silences persist on `nexus_alertmanager_data`.
- Verify Prometheus recognizes Alertmanager at `/api/v1/alertmanagers` and scrapes `up{job="alertmanager"} == 1`.

### Current Environment Scope
- Local end-to-end verification in Stage 10E.1 validated Alertmanager against an **isolated internal mock webhook server** on a dedicated Compose project (`nexus-stage10e1`), including live `NexusRedisDown` firing and resolution.
- Real external Slack, PagerDuty, Opsgenie, or SMTP delivery targets remain **intentionally unconfigured** until production credentials/endpoints are explicitly provisioned by the operator via mounted secret files.
