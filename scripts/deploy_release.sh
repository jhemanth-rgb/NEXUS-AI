#!/usr/bin/env bash
# Zero-downtime digest-pinned production release & automatic rollback helper (Stage 10D.7).
# Executed on the target production host by .github/workflows/release.yml (or manually during rollback).

set -euo pipefail
umask 077

COMPOSE_ARGS=(
  -f docker-compose.postgres.yml
  -f docker-compose.monitoring.yml
  --env-file .env.postgres
  --env-file .env.monitoring
)

: "${NEXUS_DEPLOY_TAG:?Set NEXUS_DEPLOY_TAG (e.g. v1.0.0)}"
: "${NEXUS_BACKEND_IMAGE:?Set NEXUS_BACKEND_IMAGE (registry/repo@sha256:...)}"
: "${NEXUS_FRONTEND_IMAGE:?Set NEXUS_FRONTEND_IMAGE (registry/repo@sha256:...)}"

mkdir -p ./backups ./deployments
STATE_FILE="./deployments/current_release.env"
PREV_FILE="./deployments/previous_release.env"

if [ -f "$STATE_FILE" ]; then
  cp "$STATE_FILE" "$PREV_FILE"
fi

check_stack_ready() {
  for _ in $(seq 1 24); do
    backend_ok=0
    frontend_ok=0

    if docker compose "${COMPOSE_ARGS[@]}" exec -T backend \
      python -c "import urllib.request, sys; sys.exit(0 if urllib.request.urlopen('http://127.0.0.1:8000/api/v1/health/ready', timeout=3).status == 200 else 1)" >/dev/null 2>&1; then
      backend_ok=1
    fi

    if docker compose "${COMPOSE_ARGS[@]}" exec -T frontend \
      sh -c 'if [ "${NEXUS_TLS_ENABLED:-true}" = "true" ]; then curl -fsSk https://127.0.0.1:8443/nginx-health >/dev/null; else curl -fsS http://127.0.0.1:8080/nginx-health >/dev/null; fi' >/dev/null 2>&1; then
      frontend_ok=1
    fi

    if [ "$backend_ok" -eq 1 ] && [ "$frontend_ok" -eq 1 ]; then
      return 0
    fi
    sleep 5
  done
  return 1
}

echo "[1/5] Capturing pre-deployment PostgreSQL backup (when running)..."
TS="$(date -u +%Y%m%dT%H%M%SZ)"
BACKUP_FILE="none"
set +a
source .env.postgres
PG_RUNNING_ID="$(docker compose "${COMPOSE_ARGS[@]}" ps --status running -q postgres || true)"
if [ -n "$PG_RUNNING_ID" ]; then
  BACKUP_FILE="./backups/nexus_pre_${NEXUS_DEPLOY_TAG}_${TS}.sql.gz"
  TMP_BACKUP="${BACKUP_FILE}.tmp"
  docker compose "${COMPOSE_ARGS[@]}" exec -T postgres \
    pg_dump -U "${POSTGRES_USER:-nexus}" -d "${POSTGRES_DB:-nexus_ai}" --clean --if-exists \
    | gzip -9 > "$TMP_BACKUP"
  test -s "$TMP_BACKUP"
  mv "$TMP_BACKUP" "$BACKUP_FILE"
  chmod 0600 "$BACKUP_FILE"
else
  echo "PostgreSQL container is not yet running (initial host bootstrap); skipping pre-deploy pg_dump."
fi

echo "[2/5] Pulling verified release images (${NEXUS_DEPLOY_TAG})..."
docker compose "${COMPOSE_ARGS[@]}" pull backend frontend

echo "[3/5] Applying release update..."
docker compose "${COMPOSE_ARGS[@]}" up -d --no-build

echo "[4/5] Verifying internal backend readiness and frontend proxy health..."
if ! check_stack_ready; then
  echo "ERROR: Readiness or proxy health gate failed after deploying ${NEXUS_DEPLOY_TAG}!"
  if [ -f "$PREV_FILE" ]; then
    echo "Triggering automatic rollback using $PREV_FILE..."
    # shellcheck disable=SC1090
    source "$PREV_FILE"
    export NEXUS_BACKEND_IMAGE NEXUS_FRONTEND_IMAGE
    docker compose "${COMPOSE_ARGS[@]}" pull backend frontend
    docker compose "${COMPOSE_ARGS[@]}" up -d --no-build
    check_stack_ready || echo "WARNING: Rollback stack failed automated health check; inspect containers immediately."
    echo "Rollback to ${NEXUS_DEPLOY_TAG:-previous} complete. Pre-deploy DB backup: ${BACKUP_FILE}"
  fi
  exit 1
fi

echo "[5/5] Recording deployed release metadata..."
cat > "$STATE_FILE" << EOF
NEXUS_DEPLOY_TAG=${NEXUS_DEPLOY_TAG}
NEXUS_BACKEND_IMAGE=${NEXUS_BACKEND_IMAGE}
NEXUS_FRONTEND_IMAGE=${NEXUS_FRONTEND_IMAGE}
DEPLOYED_AT_UTC=${TS}
PRE_DEPLOY_BACKUP=${BACKUP_FILE}
EOF
chmod 0600 "$STATE_FILE"
echo "Production release ${NEXUS_DEPLOY_TAG} is healthy."
