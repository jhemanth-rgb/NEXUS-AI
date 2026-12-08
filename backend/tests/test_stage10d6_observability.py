"""Stage 10D.6 Monitoring, Observability, Structured Logging & Metrics Tests.

All tests execute strictly in isolation using ``tmp_path`` without mutating
``backend/data/nexus.db`` or ``benchmark/results.json``.
"""

from __future__ import annotations

import json
import logging
import subprocess
import sys
from pathlib import Path

import pytest
import yaml
from fastapi.testclient import TestClient

from app.core.logging_utils import JsonStructuredFormatter, emit_security_audit_event, scrub_sensitive_text
from app.core.metrics import record_background_task_failure
from app.db.database import DatabaseError, DuplicateRecordError, connection_scope, init_db
from app.main import create_app
from app.services.rate_limit_service import clear_rate_limit_caches, set_rate_limit_store_override

REPO_ROOT = Path(__file__).resolve().parents[2]


@pytest.fixture(autouse=True)
def _reset_rate_limit_state() -> object:
    clear_rate_limit_caches()
    set_rate_limit_store_override(None)
    yield
    clear_rate_limit_caches()
    set_rate_limit_store_override(None)


def test_secret_and_url_redaction_in_structured_logs(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Passwords, Bearer tokens, JWTs, and DB/Redis URLs are scrubbed from log output."""
    monkeypatch.setenv("NEXUS_ENV", "production")
    monkeypatch.setenv("NEXUS_DB_PATH", str(tmp_path / "obs_logs.db"))
    monkeypatch.setenv("NEXUS_AUTH_SECRET", "stage10d6-secret-key-at-least-32-characters!!")
    monkeypatch.setenv("NEXUS_CORS_ORIGINS", "https://nexus.internal.example")

    # Construct synthetic test JWT dynamically so static secret scanners never flag test fixtures.
    sample_jwt = ".".join(
        [
            "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9",
            "eyJzdWIiOiJ1c2VyMSJ9",
            "SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c",
        ]
    )
    raw_msg = (
        f"Failed connecting postgresql://nexus:SuperSecretDB123@postgres:5432/nexus_ai "
        f"and redis://:RedisPass99@redis:6379/0 with Authorization: Bearer topsecret.bearer.tok "
        f"and jwt={sample_jwt} password=AnotherPassword!"
    )
    redacted = scrub_sensitive_text(raw_msg)
    assert "SuperSecretDB123" not in redacted
    assert "RedisPass99" not in redacted
    assert "topsecret.bearer.tok" not in redacted
    assert "SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c" not in redacted
    assert "AnotherPassword!" not in redacted
    assert "postgresql://nexus:***@postgres:5432/nexus_ai" in redacted

    formatter = JsonStructuredFormatter()
    record = logging.LogRecord(
        name="nexus.app",
        level=logging.ERROR,
        pathname=__file__,
        lineno=42,
        msg="Database login failed for url %s token=%s",
        args=("postgresql://nexus:SecretPG!@pg:5432/app", sample_jwt),
        exc_info=None,
    )
    rendered = json.loads(formatter.format(record))
    assert rendered["service"] == "nexus-ai-backend"
    assert rendered["environment"] == "production"
    assert rendered["level"] == "ERROR"
    assert "SecretPG!" not in rendered["message"]
    assert "SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c" not in rendered["message"]


def test_http_access_logs_emit_required_structured_json_fields(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    caplog: pytest.LogCaptureFixture,
) -> None:
    """Every HTTP request emits structured access JSON with correlation ID, route template, and duration."""
    db_file = tmp_path / "access_log.db"
    monkeypatch.setenv("NEXUS_ENV", "production")
    monkeypatch.setenv("NEXUS_DB_PATH", str(db_file))
    monkeypatch.setenv("NEXUS_AUTH_SECRET", "stage10d6-secret-key-at-least-32-characters!!")
    monkeypatch.setenv("NEXUS_CORS_ORIGINS", "https://nexus.internal.example")
    monkeypatch.setenv("NEXUS_LOG_FORMAT", "json")
    monkeypatch.setenv("NEXUS_SERVICE_NAME", "nexus-ai-test-svc")
    init_db(db_file)

    app = create_app()
    formatter = JsonStructuredFormatter()

    with caplog.at_level(logging.INFO, logger="nexus.access"):
        with TestClient(app) as client:
            resp = client.get(
                "/api/v1/health",
                headers={"X-Request-ID": "ngx-trace-abc123"},
            )
            assert resp.status_code == 200
            assert resp.headers["X-Request-ID"] == "ngx-trace-abc123"

            resp_404 = client.get(
                "/api/v1/workspaces/sensitive-ws-id-999/not-here",
                headers={"X-Request-ID": "bad\nheader\rvalue"},
            )
            assert resp_404.status_code == 404
            assert resp_404.headers["X-Request-ID"].startswith("req-")

    access_records = [r for r in caplog.records if r.name == "nexus.access"]
    assert len(access_records) >= 2
    parsed = [json.loads(formatter.format(r)) for r in access_records]

    health_log = next(p for p in parsed if p["route"] == "/api/v1/health")
    assert health_log["timestamp"]
    assert health_log["level"] == "INFO"
    assert health_log["service"] == "nexus-ai-test-svc"
    assert health_log["environment"] == "production"
    assert health_log["request_id"] == "ngx-trace-abc123"
    assert health_log["method"] == "GET"
    assert health_log["status_code"] == 200
    assert isinstance(health_log["duration_ms"], float)
    assert health_log["error_category"] == "none"

    not_found_log = next(p for p in parsed if p["status_code"] == 404)
    assert not_found_log["route"] == "unmatched"
    assert not_found_log["error_category"] == "not_found"
    assert "sensitive-ws-id-999" not in json.dumps(not_found_log)


def test_metrics_endpoint_bounded_cardinality_and_toggle(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """/metrics exposes bounded-cardinality Prometheus series and respects NEXUS_METRICS_ENABLED."""
    db_file = tmp_path / "metrics.db"
    monkeypatch.setenv("NEXUS_ENV", "production")
    monkeypatch.setenv("NEXUS_DB_PATH", str(db_file))
    monkeypatch.setenv("NEXUS_AUTH_SECRET", "stage10d6-secret-key-at-least-32-characters!!")
    monkeypatch.setenv("NEXUS_CORS_ORIGINS", "https://nexus.internal.example")
    monkeypatch.setenv("NEXUS_BOOTSTRAP_ADMIN_EMAIL", "admin@nexus.test")
    monkeypatch.setenv("NEXUS_BOOTSTRAP_ADMIN_PASSWORD", "Stage10D6Admin!2026")
    init_db(db_file)

    app = create_app()
    with TestClient(app) as client:
        assert client.get("/api/v1/health").status_code == 200
        assert client.get("/api/v1/health/ready").status_code == 200
        assert client.get("/wp-admin/probe-secret-path-9988").status_code == 404

        login = client.post(
            "/api/v1/auth/login",
            json={"email": "admin@nexus.test", "password": "Stage10D6Admin!2026"},
        )
        assert login.status_code == 200
        token = login.json()["access_token"]

        ws_resp = client.get(
            "/api/v1/workspaces/ws-prod-alpha/overview",
            headers={"Authorization": f"Bearer {token}"},
        )
        assert ws_resp.status_code in {200, 404}

        metrics_resp = client.get("/metrics")
        assert metrics_resp.status_code == 200
        assert "text/plain" in metrics_resp.headers["content-type"]
        body = metrics_resp.text

        assert 'nexus_http_requests_total{' in body
        assert 'nexus_http_request_duration_seconds_bucket{' in body
        assert 'nexus_http_errors_total{' in body
        assert 'nexus_http_requests_in_progress{' in body
        assert 'nexus_backend_ready{db_backend="sqlite"} 1.0' in body
        assert 'nexus_backend_info{' in body
        assert 'nexus_rate_limit_decisions_total{outcome="allowed",policy="auth_login"}' in body
        assert 'route="unmatched"' in body
        assert 'route="/api/v1/workspaces/{workspace_id}/overview"' in body
        assert "probe-secret-path-9988" not in body
        assert "ws-prod-alpha" not in body
        assert "Stage10D6Admin" not in body
        assert token not in body

        monkeypatch.setenv("NEXUS_METRICS_ENABLED", "false")
        assert client.get("/metrics").status_code == 404


def test_db_error_and_task_failure_counters_increment(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Database errors and background/lifecycle task failures increment bounded Prometheus counters."""
    db_file = tmp_path / "errors_metrics.db"
    monkeypatch.setenv("NEXUS_ENV", "production")
    monkeypatch.setenv("NEXUS_DB_PATH", str(db_file))
    monkeypatch.setenv("NEXUS_AUTH_SECRET", "stage10d6-secret-key-at-least-32-characters!!")
    monkeypatch.setenv("NEXUS_CORS_ORIGINS", "https://nexus.internal.example")
    init_db(db_file)

    record_background_task_failure("backup_job")
    with connection_scope(db_file) as conn:
        with pytest.raises(DatabaseError):
            conn.execute("SELECT * FROM table_that_does_not_exist;")
        with pytest.raises(DuplicateRecordError):
            conn.execute(
                "INSERT INTO workspaces (id, name, environment, architecture_json, created_at, updated_at) "
                "VALUES (?, ?, ?, ?, ?, ?);",
                ("ws-dup", "Dup", "production", "{}", "2026-01-01T00:00:00Z", "2026-01-01T00:00:00Z"),
            )
            conn.execute(
                "INSERT INTO workspaces (id, name, environment, architecture_json, created_at, updated_at) "
                "VALUES (?, ?, ?, ?, ?, ?);",
                ("ws-dup", "Dup", "production", "{}", "2026-01-01T00:00:00Z", "2026-01-01T00:00:00Z"),
            )

    with TestClient(create_app()) as client:
        body = client.get("/metrics").text
        assert 'nexus_db_errors_total{dialect="sqlite",error_kind="operational"}' in body
        assert 'nexus_db_errors_total{dialect="sqlite",error_kind="duplicate"}' in body
        assert 'nexus_background_task_failures_total{task_name="backup_job"}' in body


def test_prometheus_multiprocess_aggregation_across_pids(tmp_path: Path) -> None:
    """MultiProcessCollector aggregates counters written by independent worker processes."""
    mp_dir = tmp_path / "prom_multiproc"
    mp_dir.mkdir(parents=True, exist_ok=True)
    backend_dir = str(REPO_ROOT / "backend")

    worker_script = (
        "from app.core.metrics import record_http_request\n"
        "record_http_request(method='GET', route='/api/v1/health', status_code=200, duration_seconds=0.01)\n"
    )
    env = {"PATH": "", "PROMETHEUS_MULTIPROC_DIR": str(mp_dir), "PYTHONPATH": backend_dir}
    for _ in range(2):
        res = subprocess.run(
            [sys.executable, "-c", worker_script],
            env=env,
            capture_output=True,
            text=True,
            check=False,
        )
        assert res.returncode == 0, res.stderr

    reader_script = (
        "from app.core.metrics import render_prometheus_metrics\n"
        "payload, _ = render_prometheus_metrics()\n"
        "print(payload.decode('utf-8'))\n"
    )
    read_res = subprocess.run(
        [sys.executable, "-c", reader_script],
        env={**env, "NEXUS_DB_PATH": str(tmp_path / "unused.db")},
        capture_output=True,
        text=True,
        check=True,
    )
    assert 'nexus_http_requests_total{method="GET",route="/api/v1/health",status="200"} 2.0' in read_res.stdout


def test_nginx_and_monitoring_compose_hardening_artifacts() -> None:
    """Verify edge proxy hides /metrics, propagates request IDs, and Grafana/Prometheus stay locked down."""
    common_conf = (REPO_ROOT / "frontend" / "nginx-common-locations.conf").read_text(encoding="utf-8")
    assert "location = /metrics" in common_conf
    assert "location = /api/v1/metrics" in common_conf
    assert "return 404;" in common_conf
    assert "proxy_set_header X-Request-ID $nexus_request_id;" in common_conf

    for template_name in ("nginx-tls.conf.template", "nginx-http.conf.template"):
        tpl = (REPO_ROOT / "frontend" / template_name).read_text(encoding="utf-8")
        assert "map $http_x_request_id $nexus_request_id" in tpl
        assert "log_format nexus_json escape=json" in tpl
        assert "access_log /dev/stdout nexus_json;" in tpl

    compose_mon = yaml.safe_load((REPO_ROOT / "docker-compose.monitoring.yml").read_text(encoding="utf-8"))
    services = compose_mon["services"]
    assert "ports" not in services["prometheus"]
    assert services["prometheus"]["expose"] == ["9090"]
    assert "ports" not in services["postgres-exporter"]
    assert "ports" not in services["redis-exporter"]

    grafana_env = services["grafana"]["environment"]
    assert grafana_env["GF_AUTH_ANONYMOUS_ENABLED"] == "false"
    assert grafana_env["GF_USERS_ALLOW_SIGN_UP"] == "false"
    assert services["grafana"]["ports"] == ["${NEXUS_BIND_HOST:-127.0.0.1}:${NEXUS_GRAFANA_PORT:-3000}:3000"]

    assert "nexus_prom_data" in compose_mon["volumes"]
    assert "nexus_grafana_data" in compose_mon["volumes"]

    alerts_doc = yaml.safe_load((REPO_ROOT / "monitoring" / "prometheus" / "alerts.yml").read_text(encoding="utf-8"))
    rule_names = {rule["alert"] for grp in alerts_doc["groups"] for rule in grp["rules"]}
    assert {
        "NexusBackendDown",
        "NexusBackendNotReady",
        "NexusHigh5xxErrorRate",
        "NexusHighRequestLatencyP95",
        "NexusRateLimitSpike",
        "NexusRateLimitBackendFailures",
        "NexusPostgresDown",
        "NexusPostgresPoolWaiters",
        "NexusDatabaseErrors",
        "NexusRedisDown",
        "NexusBackgroundTaskFailures",
    }.issubset(rule_names)

    dash_doc = json.loads(
        (REPO_ROOT / "monitoring" / "grafana" / "dashboards" / "nexus-overview.json").read_text(encoding="utf-8")
    )
    assert dash_doc["uid"] == "nexus-ai-overview"
    assert len(dash_doc["panels"]) >= 12
