# NEXUS-AI Docker & Compose Deployment Guide (Stages 10D.3–10D.5)

**Profiles:**
- **Single-Instance SQLite ([docker-compose.yml](../docker-compose.yml)):** `uvicorn --workers 1` over local SQLite WAL (`nexus_db_data`) behind TLS Nginx.
- **Multi-Worker PostgreSQL + Redis ([docker-compose.postgres.yml](../docker-compose.postgres.yml)):** `uvicorn --workers 4` with `psycopg_pool`, PostgreSQL 16, and shared Redis 7 rate limiting behind TLS Nginx.

**Related Docs:** [PRODUCTION_DEPLOYMENT_ARCHITECTURE.md](PRODUCTION_DEPLOYMENT_ARCHITECTURE.md), [PRODUCTION_DEPLOYMENT_ROADMAP.md](PRODUCTION_DEPLOYMENT_ROADMAP.md), [DATABASE_BACKUP_RECOVERY.md](DATABASE_BACKUP_RECOVERY.md).

---

## 1. Container Architecture & Edge Hardening

| Artifact | Purpose | Key Details |
| :--- | :--- | :--- |
| [backend/Dockerfile](../backend/Dockerfile) | FastAPI + Uvicorn runtime image (`297MB`) | Base `python:3.14.2-slim`; strips `pytest`/`httpx` from [requirements.txt](../backend/requirements.txt); copies only `backend/app` and `sample_systems`; runs as non-root `10001:10001` (`nexus`); internal port `8000`; `HEALTHCHECK` against `/api/v1/health/ready`; graceful shutdown (`30s`). |
| [frontend/Dockerfile](../frontend/Dockerfile) | Multi-stage React SPA + Hardened Nginx image | Builder `node:22-alpine` (`npm ci`, `ARG VITE_API_BASE_URL=/`, `npm run build`); runtime `nginxinc/nginx-unprivileged:1.27-alpine` (`USER 101:101`); ports `8080` (HTTP redirect / dev) & `8443` (HTTPS); [docker-entrypoint.sh](../frontend/docker-entrypoint.sh) renders runtime config into `/tmp` so `/` stays `read_only: true`. |
| [nginx-tls.conf.template](../frontend/nginx-tls.conf.template) & [nginx-common-locations.conf](../frontend/nginx-common-locations.conf) | Production TLS 1.2/1.3 edge & reverse proxy | HTTP `:8080` permanently redirects (`301`) to HTTPS without sending HSTS; HTTPS `:8443 ssl` terminates TLS 1.2/1.3 (`http2 on`), disables session tickets, hides server version, overwrites client `X-Forwarded-For` with `$remote_addr`, sets `X-Forwarded-Proto` & `X-Request-ID`, caches `/assets/*` immutably, disables SPA `/index.html` caching, and provides `try_files` SPA fallback. |
| [nginx-security-headers-https.conf](../frontend/nginx-security-headers-https.conf) & [nginx-security-headers-http.conf](../frontend/nginx-security-headers-http.conf) | Strict security header bundles | Applied to server block **and** every `location` block (preventing Nginx `add_header` override drops). HSTS (`max-age=31536000; includeSubDomains`) and `upgrade-insecure-requests` are emitted strictly on HTTPS responses. |
| [generate_local_tls_cert.sh](../scripts/generate_local_tls_cert.sh) | Local/staging test certificate helper | Generates gitignored ECDSA P-256 self-signed cert/key for `localhost` / `127.0.0.1` into `certs/`. Never use self-signed certs for public production endpoints. |
| [docker-compose.yml](../docker-compose.yml) & [docker-compose.postgres.yml](../docker-compose.postgres.yml) | Hardened service orchestration | Only `frontend` (`8080`, `8443`) binds to host (`127.0.0.1` default via `NEXUS_BIND_HOST`); `backend` (`8000`), `postgres` (`5432`), and `redis` (`6379`) stay private on `nexus_internal`. All application/proxy containers run non-root, `read_only: true`, `cap_drop: ["ALL"]`, `no-new-privileges:true`. |
| [.dockerignore](../.dockerignore) & [.gitignore](../.gitignore) | Secret & cert exclusion | Excludes `.env*` (except examples), `certs/`, `*.pem`, `*.key`, `*.crt`, `*.csr`, tests, and dev databases from git and Docker build contexts. |

```mermaid
flowchart LR
    Client["Browser / API Client"] -->|"HTTP :NEXUS_HTTP_PORT (301 Redirect)"| Nginx["frontend (nginx-unprivileged UID 101)"]
    Client -->|"HTTPS :NEXUS_HTTPS_PORT (TLS 1.2/1.3 + CSP + HSTS)"| Nginx
    Nginx -->|"Static /dist & SPA fallback"| Nginx
    Nginx -->|"proxy_pass /api/ (nexus_internal, X-Forwarded-For=$remote_addr)"| Backend["backend (Uvicorn :8000, UID 10001)"]
    Backend -->|"SQLite WAL or PostgreSQL 16 + Redis 7"| Data[("Private Data Tier")]
```

---

## 2. TLS Setup & Certificate Management

### Local / Staging Verification (`NEXUS_TLS_ENABLED=true`)
1. Generate local test certificates (stored in gitignored `certs/`):
   ```bash
   ./scripts/generate_local_tls_cert.sh certs
   ```
2. Configure environment (choose either [.env.compose.example](../.env.compose.example) or [.env.postgres.example](../.env.postgres.example)):
   ```bash
   cp .env.postgres.example .env.postgres
   # Set POSTGRES_PASSWORD, NEXUS_AUTH_SECRET (>=32 chars), and NEXUS_CORS_ORIGINS=https://localhost:8443
   docker compose -f docker-compose.postgres.yml --env-file .env.postgres up -d --build --wait
   ```
   > Startup fails closed if `NEXUS_TLS_ENABLED=true` and `tls.crt` / `tls.key` are unreadable at `/etc/nginx/certs`.

### Production Certificate Setup (Manual Host Prerequisites)
1. Provision trusted CA certificates on the host (e.g., Let's Encrypt / Certbot or internal PKI) and set `NEXUS_HTTPS_PORT=443`, `NEXUS_HTTP_PORT=80`, `NEXUS_BIND_HOST=0.0.0.0`, and `NEXUS_CORS_ORIGINS=https://nexus.example.com`.
2. Mount certificates read-only into `frontend` via `NEXUS_TLS_CERT_DIR` containing `tls.crt` (full chain PEM) and `tls.key` (or override `NEXUS_TLS_CERT_FILE` / `NEXUS_TLS_KEY_FILE`). Ensure private key permissions allow read-only access by container UID `101` (`chown root:101 tls.key && chmod 0640 tls.key` on Linux).
3. On automated certificate renewal (e.g., `certbot renew --deploy-hook`), reload Nginx gracefully (`docker compose exec frontend nginx -c /tmp/nginx-runtime.conf -s reload`).

### Local HTTP Convenience Override (`NEXUS_TLS_ENABLED=false`)
- For rapid local HTTP-only development without managing self-signed browser trust, set `NEXUS_TLS_ENABLED=false` and `NEXUS_CORS_ORIGINS=http://localhost:8080,http://127.0.0.1:8080`.
- Container startup emits an explicit warning (`NOT production-secure`), omits `Strict-Transport-Security` and `upgrade-insecure-requests`, and does **not** misrepresent plain HTTP as production-ready.

---

## 3. Audited Content-Security-Policy & Proxy Trust

- **Verified CSP Policy:**
  `default-src 'self'; script-src 'self'; style-src 'self' https://fonts.googleapis.com 'unsafe-inline'; font-src 'self' https://fonts.gstatic.com data:; img-src 'self' data: blob:; connect-src 'self'; object-src 'none'; base-uri 'self'; form-action 'self'; frame-ancestors 'none'` (plus `upgrade-insecure-requests` on HTTPS).
  - **`script-src 'self'`:** Zero `'unsafe-inline'` and zero `'unsafe-eval'`; Vite outputs external ES module bundles only.
  - **`style-src ... 'unsafe-inline'` Exception:** Required solely by runtime inline style attributes emitted by React (`style={{...}}`), `@xyflow/react`, `framer-motion`, `recharts`, and SVG masks; `https://fonts.googleapis.com` + `fonts.gstatic.com` support typography declared in [index.html](../frontend/index.html).
  - **`img-src 'self' data: blob:`:** Supports local SVG assets and client-side JSON export downloads via `URL.createObjectURL` in [ReportsPage.tsx](../frontend/src/pages/ReportsPage.tsx).
- **Anti-Spoofing Trusted Proxy Handling:** Nginx sets `proxy_set_header X-Forwarded-For $remote_addr;` at the edge so arbitrary client `X-Forwarded-For` headers cannot bypass FastAPI rate limiting (`resolve_client_ip` in [rate_limit_service.py](../backend/app/services/rate_limit_service.py) trusts only private bridge CIDRs configured via `NEXUS_TRUSTED_PROXIES`).

---

## 4. Backup, Verification & Restore Operations

- **SQLite Compose Stack ([backup.py](../backend/app/db/backup.py)):**
  ```bash
  docker compose --env-file .env.compose exec -T backend \
    python -m app.db.backup backup --db /data/db/nexus.db --backup-dir /data/backups
  docker compose --env-file .env.compose exec -T backend \
    python -m app.db.backup verify --backup /data/backups/<backup-filename>.db
  ```
- **SQLite → PostgreSQL Migration ([migrate_to_postgres.py](../backend/app/db/migrate_to_postgres.py)):**
  ```bash
  python -m app.db.migrate_to_postgres --source backend/data/nexus.db --target-url "$NEXUS_DB_URL" --dry-run
  ```
- **Operational PostgreSQL Backups:** Use `pg_dump --format=custom` off-host alongside encrypted retention (`0600`).
