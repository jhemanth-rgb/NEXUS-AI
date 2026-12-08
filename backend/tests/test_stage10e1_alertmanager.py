"""Stage 10E.1 regression tests for Alertmanager integration and secret-handling posture."""

from __future__ import annotations

from pathlib import Path
import re

import yaml


REPO_ROOT = Path(__file__).resolve().parents[2]


def test_alertmanager_compose_service_and_hardening() -> None:
    """Alertmanager must be pinned, hardened, internal-only, and backed by persistent volume."""
    compose_mon = yaml.safe_load((REPO_ROOT / "docker-compose.monitoring.yml").read_text(encoding="utf-8"))
    services = compose_mon["services"]
    assert "alertmanager" in services

    am = services["alertmanager"]
    assert am["image"] == "prom/alertmanager:v0.35.1"
    assert am["read_only"] is True
    assert am["cap_drop"] == ["ALL"]
    assert am["security_opt"] == ["no-new-privileges:true"]
    assert "ports" not in am
    assert am["expose"] == ["9093"]
    assert "nexus_internal" in am["networks"]
    assert "nexus_alertmanager_data:/alertmanager" in am["volumes"]
    assert "./monitoring/alertmanager:/etc/alertmanager:ro" in am["volumes"]
    assert "/tmp:rw,noexec,nosuid,size=16m" in am["tmpfs"]
    assert "nexus_alertmanager_data" in compose_mon["volumes"]

    prom = services["prometheus"]
    assert prom["depends_on"]["alertmanager"]["condition"] == "service_healthy"


def test_prometheus_wires_alertmanager_target_and_scrape() -> None:
    """Prometheus config must deliver alerts to alertmanager:9093 and scrape Alertmanager metrics."""
    prom_doc = yaml.safe_load((REPO_ROOT / "monitoring" / "prometheus" / "prometheus.yml").read_text(encoding="utf-8"))
    targets = [
        target
        for am_cfg in prom_doc["alerting"]["alertmanagers"]
        for sc in am_cfg["static_configs"]
        for target in sc["targets"]
    ]
    assert "alertmanager:9093" in targets

    scrape_jobs = {job["job_name"]: job for job in prom_doc["scrape_configs"]}
    assert "alertmanager" in scrape_jobs
    am_targets = [t for sc in scrape_jobs["alertmanager"]["static_configs"] for t in sc["targets"]]
    assert "alertmanager:9093" in am_targets


def test_alertmanager_static_routing_inhibit_and_secret_hygiene() -> None:
    """Checked-in Alertmanager baseline must route cleanly without embedding real external secrets."""
    am_path = REPO_ROOT / "monitoring" / "alertmanager" / "alertmanager.yml"
    am_text = am_path.read_text(encoding="utf-8")
    am_doc = yaml.safe_load(am_text)

    route = am_doc["route"]
    assert route["receiver"] == "nexus-local-dev"
    assert route["group_by"] == ["alertname", "severity", "component"]
    sub_routes = {r["receiver"]: r for r in route["routes"]}
    assert 'severity="critical"' in sub_routes["nexus-critical"]["matchers"]
    assert 'severity="warning"' in sub_routes["nexus-warning"]["matchers"]

    inhibit_sources = {
        matcher
        for rule in am_doc["inhibit_rules"]
        for matcher in rule.get("source_matchers", [])
    }
    assert 'alertname="NexusBackendDown"' in inhibit_sources
    assert 'alertname="NexusRedisDown"' in inhibit_sources

    receivers = {r["name"]: r for r in am_doc["receivers"]}
    assert set(receivers.keys()) == {"nexus-local-dev", "nexus-critical", "nexus-warning"}
    for rec in receivers.values():
        assert "webhook_configs" not in rec
        assert "email_configs" not in rec

    # Checked-in monitoring files must never embed external SaaS webhook URLs or secrets.
    for rel in (
        "monitoring/alertmanager/alertmanager.yml",
        "monitoring/alertmanager/docker-entrypoint.sh",
        ".env.monitoring.example",
        "docker-compose.monitoring.yml",
    ):
        content = (REPO_ROOT / rel).read_text(encoding="utf-8")
        assert not re.search(r"https://hooks\.slack\.com/services/", content)
        assert not re.search(r"https://discord(?:app)?\.com/api/webhooks/", content)

    gitignore = (REPO_ROOT / ".gitignore").read_text(encoding="utf-8")
    assert "monitoring/alertmanager/secrets/" in gitignore
    assert "!.env.monitoring.example" in gitignore
