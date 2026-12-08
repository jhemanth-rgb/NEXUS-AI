"""Stage 10E.2 centralized logging, secret scrubbing, and Loki/Alloy security regression tests."""

from __future__ import annotations

import json
from pathlib import Path

import yaml

from app.core.logging_utils import scrub_sensitive_text


REPO_ROOT = Path(__file__).resolve().parents[2]


def test_extended_log_secret_scrubbing() -> None:
    """Webhook URLs, query tokens, SMTP passwords, credentials, and JWTs must be redacted."""
    sample_jwt = ".".join(
        [
            "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9",
            "eyJzdWIiOiJhZG1pbiIsInJvbGUiOiJBRE1JTiJ9",
            "dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk",
        ]
    )
    slack_webhook = "/".join(["https://hooks.slack.com", "services", "T000000", "B000000", "secretpath123"])
    raw = (
        f"webhook={slack_webhook} "
        f"url=https://api.example.com/callback?token=querytok999&api_key=keysecret888 "
        f"smtp_password=SmtpSecret!42 credentials=CredVal99 "
        f"Authorization: Bearer {sample_jwt}"
    )
    redacted = scrub_sensitive_text(raw)
    assert "secretpath123" not in redacted
    assert "querytok999" not in redacted
    assert "keysecret888" not in redacted
    assert "SmtpSecret!42" not in redacted
    assert "CredVal99" not in redacted
    assert "dBjftJeZ4CVP" not in redacted
    assert "https://hooks.slack.com/services/[REDACTED]" in redacted


def test_loki_and_alloy_compose_hardening_and_rotation() -> None:
    """Loki and Alloy must use pinned images, internal-only exposure, hardened flags, and rotation."""
    compose_mon = yaml.safe_load((REPO_ROOT / "docker-compose.monitoring.yml").read_text(encoding="utf-8"))
    services = compose_mon["services"]

    loki = services["loki"]
    assert loki["image"] == "grafana/loki:3.7.11"
    assert loki["read_only"] is True
    assert loki["cap_drop"] == ["ALL"]
    assert loki["security_opt"] == ["no-new-privileges:true"]
    assert "ports" not in loki
    assert loki["expose"] == ["3100"]
    assert "nexus_loki_data:/loki" in loki["volumes"]
    assert loki["logging"] == {"driver": "json-file", "options": {"max-size": "10m", "max-file": "5"}}

    alloy = services["alloy"]
    assert alloy["image"] == "grafana/alloy:v1.22.0"
    assert alloy["read_only"] is True
    assert alloy["cap_drop"] == ["ALL"]
    assert alloy["security_opt"] == ["no-new-privileges:true"]
    assert "ports" not in alloy
    assert alloy["expose"] == ["12345"]
    assert "/var/run/docker.sock:/var/run/docker.sock:ro" in alloy["volumes"]
    assert "nexus_alloy_data:/data/alloy" in alloy["volumes"]
    assert "--disable-reporting" in alloy["command"]
    assert alloy["logging"] == {"driver": "json-file", "options": {"max-size": "10m", "max-file": "5"}}

    assert "nexus_loki_data" in compose_mon["volumes"]
    assert "nexus_alloy_data" in compose_mon["volumes"]


def test_loki_config_retention_privacy_and_cardinality_bounds() -> None:
    """Loki config must disable telemetry, enable retention compaction, and bound stream cardinality."""
    raw = (REPO_ROOT / "monitoring" / "loki" / "loki-config.yml").read_text(encoding="utf-8")
    doc = yaml.safe_load(raw.replace("${LOKI_RETENTION_PERIOD:-168h}", "168h"))
    assert doc["analytics"]["reporting_enabled"] is False
    assert doc["compactor"]["retention_enabled"] is True
    assert doc["compactor"]["delete_request_store"] == "filesystem"
    assert doc["limits_config"]["retention_period"] == "168h"
    assert doc["limits_config"]["allow_structured_metadata"] is True
    assert doc["limits_config"]["max_streams_per_user"] <= 5000
    assert doc["limits_config"]["max_label_names_per_series"] <= 15


def test_alloy_config_bounded_labels_and_scrubbing() -> None:
    """Alloy must filter to NEXUS services, keep request_id out of labels, and scrub secrets."""
    cfg = (REPO_ROOT / "monitoring" / "alloy" / "config.alloy").read_text(encoding="utf-8")
    for svc in ("backend", "frontend", "postgres", "redis", "prometheus", "alertmanager"):
        assert svc in cfg
    assert "stage.structured_metadata" in cfg
    assert 'request_id = "request_id"' in cfg
    assert "stage.replace" in cfg
    assert "[REDACTED]" in cfg
    assert "[REDACTED_JWT]" in cfg

    # Verify high-cardinality fields are never assigned inside stage.labels blocks.
    labels_section = cfg.split("stage.labels")
    for block in labels_section[1:]:
        snippet = block.split("}", 1)[0]
        for forbidden in ("request_id", "user_id", "actor_id", "email", "token", "remote_addr"):
            assert forbidden not in snippet


def test_grafana_loki_datasource_and_dark_logs_dashboard() -> None:
    """Grafana must provision Loki datasource cleanly and preserve existing overview dashboard."""
    ds_doc = yaml.safe_load(
        (REPO_ROOT / "monitoring" / "grafana" / "provisioning" / "datasources" / "loki.yml").read_text(encoding="utf-8")
    )
    loki_ds = ds_doc["datasources"][0]
    assert loki_ds["uid"] == "nexus-loki"
    assert loki_ds["type"] == "loki"
    assert loki_ds["url"] == "http://loki:3100"

    logs_dash = json.loads(
        (REPO_ROOT / "monitoring" / "grafana" / "dashboards" / "nexus-logs.json").read_text(encoding="utf-8")
    )
    assert logs_dash["uid"] == "nexus-ai-logs"
    assert logs_dash["style"] == "dark"
    assert len(logs_dash["panels"]) >= 8

    overview_dash = json.loads(
        (REPO_ROOT / "monitoring" / "grafana" / "dashboards" / "nexus-overview.json").read_text(encoding="utf-8")
    )
    assert overview_dash["uid"] == "nexus-ai-overview"
    assert len(overview_dash["panels"]) >= 12
