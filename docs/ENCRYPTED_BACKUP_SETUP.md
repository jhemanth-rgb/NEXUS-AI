# NEXUS-AI Encrypted Off-Site Backup Setup (Stage 10E.3)

**Last Updated:** 2026-12-08  
**Scope:** Automated encrypted PostgreSQL backups (`pg_dump --format=custom` + `age`), optional encrypted release config snapshots, atomic off-site replication (`rclone`), retention, Prometheus metrics/alerts, and Loki log collection.

---

## 1. Persistent State Inventory

| Data Asset | Classification | Backup / Protection Strategy |
| :--- | :--- | :--- |
| **PostgreSQL (`nexus_pg_data`, 13 v3 tables)** | **Critical Primary State** | Daily + pre-deploy `pg_dump --format=custom --compress=9` encrypted with `age` public key + manifest SHA-256 + off-site replication. |
| **Essential Operational State (`deployments/current_release.env`, non-secret templates)** | **Critical Config** | Optionally bundled via `NEXUS_BACKUP_CONFIG_PATHS` into `<backup_id>.config.tar.gz.age` (strictly excludes private keys). |
| **Secret Vault (`.env.postgres`, `.env.monitoring`, TLS private keys, Alertmanager secrets, `rclone.conf`)** | **Secrets — Separate Custodian** | Managed out-of-band in an offline/cloud secrets vault; never stored alongside plaintext or unencrypted config archives. |
| **`age` Private Decryption Key (`AGE-SECRET-KEY-1...`)** | **Root Decryption Secret** | **Strictly offline / separate vault.** Backup runner container ONLY mounts the `age1...` public recipient key. |
| **Redis (`redis`)** | Ephemeral | Distributed rate-limit sliding buckets (`--save "" --appendonly no`); auto-rebuilds. |
| **Grafana / Prometheus / Loki / Alertmanager Volumes** | Observability State | Rules/dashboards/datasources live in Git; time-series & log volumes retained locally per retention policy. |
| **Single-Node SQLite (`backend/data/nexus.db`)** | Dev / Single-Host Mode | Handled by WAL-safe `python -m app.db.backup` ([DATABASE_BACKUP_RECOVERY.md](DATABASE_BACKUP_RECOVERY.md)). |

---

## 2. Architecture & Security Controls

```mermaid
flowchart LR
    PG[("PostgreSQL 16 (nexus_pg_data)")] -->|"pg_dump --format=custom via 0600 PGPASSFILE"| Runner["backup Container (UID 10002, RO rootfs)"]
    PubKey["Mounted age Public Key (/run/secrets/backup_age_recipient)"] -->|"age -r age1..."| Runner
    Runner -->|"Encrypted .pgdump.age + .manifest.json (0600)"| Staging[("nexus_backup_staging (/backups)")]
    Runner -->|"Atomic .part -> verify size -> moveto"| Rclone["rclone Off-Site Target (/run/secrets/backup_rclone_conf)"]
    Rclone --> Remote[("External Object / SFTP / Object-Lock Storage")]
    Runner -->|":9105 /metrics"| Prom["Prometheus + Alertmanager"]
    Runner -->|"Structured JSON logs"| Alloy["Grafana Alloy -> Loki"]
```

- **Asymmetric Encryption (`age`):** Backup host only receives the public recipient (`age1...`). Compromising the application host, backup staging volume, or off-site storage bucket cannot decrypt archives.
- **No Secret Leakage:** `pg_dump`/`psql` passwords are written into mode-`0600` ephemeral `PGPASSFILE` files inside `/tmp` and removed in `finally:`; errors and logs scrub DB URLs and `AGE-SECRET-KEY-` strings.
- **Public Non-Exposure:** `nexus_backup_staging` is mounted ONLY inside `backup`; never mounted into `backend`, `frontend` (Nginx), `grafana`, or `loki`, and `9105/tcp` uses `expose:` only.
- **Concurrency & Partial Upload Guard:** Exclusive `fcntl.flock` on `/backups/.nexus_backup.lock` prevents overlapping runs. Off-site uploads stage to hidden `.part` paths, validate size/checksum before finalizing (`rclone moveto`), and upload the `.manifest.json` commit marker last.
- **Failure Integrity:** Any failure in `pg_dump`, `pg_restore --list`, `age`, checksums, or configured off-site replication preserves stale backups cleanly (retention skips on error), sets `nexus_backup_last_run_status 0`, emits structured `ERROR` JSON logs to Loki, and triggers Alertmanager rules (`NexusBackupFailed`, `NexusBackupOffsiteReplicationFailed`, `NexusBackupStale`).

---

## 3. Production Setup & Key Management

### Step 1: Generate an Offline `age` Keypair
Run on an **offline operator workstation** (never commit the private key or leave it on the DB server):
```bash
age-keygen -o /offline-vault/nexus-backup-age-key.txt
chmod 0400 /offline-vault/nexus-backup-age-key.txt
grep '^# public key: ' /offline-vault/nexus-backup-age-key.txt | sed 's/^# public key: //' > ./backup/secrets/recipient.txt
chmod 0644 ./backup/secrets/recipient.txt
```

### Step 2: Configure Off-Site Storage (`rclone`) & Object Lock
Create an uncommitted `./backup/secrets/rclone.conf` (mode `0600` or `10002:10002` readable) targeting **AWS S3, Cloudflare R2, Backblaze B2, GCS, or SFTP**:
- **Immutability / Ransomware Defense:** Enable **S3 Object Lock (Governance/Compliance mode)** with retention matching `NEXUS_BACKUP_KEEP_LAST` (e.g. `14`–`30` days) and bucket versioning on the destination bucket so compromised host credentials cannot delete recent encrypted snapshots.

### Step 3: Launch Alongside Production Stack
```bash
cp .env.backup.example .env.backup
# Edit .env.backup with public recipient (`age1...` or file), retention, and rclone target
docker compose \
  -f docker-compose.postgres.yml \
  -f docker-compose.monitoring.yml \
  -f docker-compose.backup.yml \
  --env-file .env.postgres \
  --env-file .env.monitoring \
  --env-file .env.backup \
  up -d --build
```

### Step 4: Key Rotation Procedure
1. Generate a new offline keypair (`nexus-backup-age-key-v2.txt`) and extract its `age1...` public key.
2. Replace `backup/secrets/recipient.txt` (`NEXUS_BACKUP_AGE_RECIPIENT_FILE`) with the new public key and recreate `backup`.
3. Retain old offline private keys safely until all backups encrypted under the prior key age out past `NEXUS_BACKUP_KEEP_LAST`.

---

## 4. Current Environment Limitations
- **External Cloud/S3 Destination Unconfigured:** Isolated validation tested `rclone` replication cleanly against a temporary mounted local mock target inside `nexus-stage10e3`. Off-site cloud protection is active **only** after an operator supplies valid external `rclone.conf` credentials and bucket configuration and verifies a live upload + restore against that remote.
