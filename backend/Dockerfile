# Production-oriented FastAPI backend image (Stage 10D.3 / 10D.7)
FROM python:3.14.10-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1 \
    PYTHONPATH=/app/backend

WORKDIR /app

# Apply latest Debian security patches and upgrade pip/setuptools before installing runtime packages
RUN apt-get update \
    && apt-get upgrade -y --no-install-recommends \
    && rm -rf /var/lib/apt/lists/* \
    && pip install --no-cache-dir --upgrade pip "setuptools>=78.1.1"

# Install runtime dependencies only (strip pytest / httpx test packages)
COPY backend/requirements.txt /tmp/requirements.txt
RUN grep -vE '^(pytest|httpx)([=<>!~]|$)' /tmp/requirements.txt > /tmp/requirements.prod.txt \
    && pip install --no-cache-dir -r /tmp/requirements.prod.txt \
    && rm -f /tmp/requirements.txt /tmp/requirements.prod.txt

# Non-root application identity + writable persistent directories for SQLite & backups
RUN groupadd --gid 10001 nexus \
    && useradd --uid 10001 --gid 10001 --create-home --shell /usr/sbin/nologin nexus \
    && mkdir -p /data/db /data/backups /app/benchmark \
    && chown -R 10001:10001 /app /data

# Copy strictly runtime backend code, sample_systems catalog, and read-only benchmark artifact (never tests, .venv, .env, or dev DB)
COPY --chown=10001:10001 backend/app /app/backend/app
COPY --chown=10001:10001 backend/docker-entrypoint.sh /app/backend/docker-entrypoint.sh
COPY --chown=10001:10001 sample_systems /app/sample_systems
COPY --chown=0:0 --chmod=0444 benchmark/results.json /app/benchmark/results.json
RUN chown 0:0 /app/benchmark && chmod 0555 /app/benchmark && chmod 755 /app/backend/docker-entrypoint.sh

WORKDIR /app/backend
USER 10001:10001

EXPOSE 8000

HEALTHCHECK --interval=10s --timeout=5s --retries=5 --start-period=15s \
    CMD ["python", "-c", "import urllib.request, sys; sys.exit(0 if urllib.request.urlopen('http://127.0.0.1:8000/api/v1/health/ready', timeout=3).status == 200 else 1)"]

ENTRYPOINT ["/app/backend/docker-entrypoint.sh"]
# Single worker strictly required for SQLite WAL single-instance profile + graceful drain
CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000", "--workers", "1", "--timeout-graceful-shutdown", "30", "--no-access-log", "--no-server-header"]
