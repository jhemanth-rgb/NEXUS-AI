# NEXUS-AI Disaster Recovery Runbook (Stage 10E.3)

**Last Updated:** 2026-12-08  
**Backup CLI / Container:** [nexus_backup.py](../backup/nexus_backup.py) (`backup/Dockerfile`, `postgres:16-alpine` + `age` + `rclone`)

---

## 1. Recovery Objectives & Measured Drill Baselines

| Metric | Target / Definition | Latest Isolated Drill (`nexus-stage10e3`) |
| :--- | :--- | :--- |
| **RPO (Recovery Point Objective)** | Configurable `NEXUS_BACKUP_INTERVAL_SECONDS` (default `24h`; alert at `26h`) + pre-deploy snapshot | `0` data loss relative to latest verified encrypted snapshot (`28,355 B` encrypted custom dump) |
| **Verify + Decrypt + Restore Time** | Manifest checksum + `age` decrypt + `pg_restore` + row-count verification | **`0.186s`** (`0.197s` into fresh DB `nexus_dr_fresh`) |
| **Full Application RTO** | Verified restore + 4-worker backend + Nginx TLS proxy `/api/v1/health/ready == 200` | **`2.703s`** |

---

## 2. Prerequisites Before Recovery

1. **Offline Decryption Key:** Retrieve `nexus-backup-age-key.txt` (`AGE-SECRET-KEY-1...`) from the secure offline vault into a restricted host path (`chmod 0400`, removed immediately after recovery).
2. **Fetch Encrypted Snapshot & Manifest (if recovering from off-site):**
   ```bash
   rclone --config /run/secrets/backup_rclone_conf copy \
     nexus-offsite:nexus-backups/ ./recovery-stage/ \
     --include "nexus-pg-<BACKUP_ID>*"
   ```
3. **Always Verify Before Touching Any Database:**
   ```bash
   docker run --rm --read-only --tmpfs /tmp:rw,size=64m \
     -v "$PWD/recovery-stage:/recovery:ro" \
     -v "/secure-temp/nexus-backup-age-key.txt:/vault/age-key.txt:ro" \
     nexus-ai-backup:local \
     verify --backup /recovery/nexus-pg-<BACKUP_ID>.pgdump.age \
            --identity-file /vault/age-key.txt
   ```
   Confirm JSON output shows `"verified": true` and expected `"schema_version": 3`. Tampered archives fail immediately with checksum mismatch.

---

## 3. Scenario A — Restore Into a Fresh Isolated PostgreSQL Database (Recommended Staging Check)

1. Provision target PostgreSQL (`postgres:16-alpine`) and create a clean database:
   ```bash
   docker compose -f docker-compose.postgres.yml --env-file .env.postgres exec -T postgres \
     psql -U "${POSTGRES_USER:-nexus}" -d postgres -c "CREATE DATABASE nexus_dr_verify;"
   ```
2. Run verified restore (plus optional encrypted config metadata restore):
   ```bash
   docker run --rm --network nexus-ai_nexus_internal \
     --read-only --tmpfs /tmp:rw,size=64m \
     -e "NEXUS_DB_URL=postgresql://${POSTGRES_USER:-nexus}:${POSTGRES_PASSWORD}@postgres:5432/nexus_dr_verify" \
     -v "$PWD/recovery-stage:/recovery:ro" \
     -v "/secure-temp/nexus-backup-age-key.txt:/vault/age-key.txt:ro" \
     nexus-ai-backup:local \
     restore --backup /recovery/nexus-pg-<BACKUP_ID>.pgdump.age \
             --identity-file /vault/age-key.txt
   ```
3. Confirm `"restored": true`, `"schema_version": 3`, and exact `table_row_counts` parity.

---

## 4. Scenario B — Full Production Database Loss Recovery (`--force-clean`)

1. **Stop Backend & Frontend Workers** so no active connections write or lock tables:
   ```bash
   docker compose -f docker-compose.postgres.yml --env-file .env.postgres stop frontend backend
   ```
2. **Verify Encrypted Backup First** (Section 2). Never drop or overwrite before `verify` passes.
3. **Execute Verified Atomic Schema + Data + Sequence Restore:**
   ```bash
   docker run --rm --network nexus-ai_nexus_internal \
     --read-only --tmpfs /tmp:rw,size=64m \
     -e "NEXUS_DB_URL=postgresql://${POSTGRES_USER:-nexus}:${POSTGRES_PASSWORD}@postgres:5432/${POSTGRES_DB:-nexus_ai}" \
     -v "$PWD/recovery-stage:/recovery:ro" \
     -v "/secure-temp/nexus-backup-age-key.txt:/vault/age-key.txt:ro" \
     nexus-ai-backup:local \
     restore --backup /recovery/nexus-pg-<BACKUP_ID>.pgdump.age \
             --identity-file /vault/age-key.txt \
             --force-clean
   ```
4. **Restore Essential Host Config/Secrets** (if the host itself was lost): restore `.env.postgres`, `.env.monitoring`, `.env.backup`, TLS certs (`./certs`), and Alertmanager secret files from the separate secrets vault (`--config-dest` extracts non-secret release tracking if bundled).
5. **Start Backend & Proxy Workers and Verify Readiness:**
   ```bash
   docker compose -f docker-compose.postgres.yml -f docker-compose.monitoring.yml \
     --env-file .env.postgres --env-file .env.monitoring start backend frontend
   curl -fsSk https://127.0.0.1:${NEXUS_HTTPS_PORT:-8443}/api/v1/health/ready
   ```
6. **Clean Up Offline Private Key From Host Disk Immediately:** remove `/secure-temp/nexus-backup-age-key.txt` (`shred` / `rm -f`).

---

## 5. Alert Troubleshooting (`NexusBackupFailed`, `NexusBackupOffsiteReplicationFailed`, `NexusBackupStale`)

- Inspect structured backup logs in Grafana Loki (`{service="nexus-ai-backup"}`) or `docker compose -f docker-compose.postgres.yml -f docker-compose.backup.yml logs backup`.
- Common causes: unreachable PostgreSQL, invalid/missing `age1...` public key, missing `/run/secrets/backup_rclone_conf`, or failed remote network/permissions.
- Once resolved, trigger an immediate manual run (`docker compose ... exec -T backup python3 /app/nexus_backup.py backup` or `kill -USR1 1` on the daemon) and confirm `NexusBackupFailed` resolves cleanly.
