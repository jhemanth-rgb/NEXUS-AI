"""Stage 10E.3 regression tests for encrypted PostgreSQL backups, key separation, alerts, and Compose hardening."""

from __future__ import annotations

import importlib.util
from pathlib import Path

import pytest
import yaml


REPO_ROOT = Path(__file__).resolve().parents[2]


def _load_backup_module():
    spec = importlib.util.spec_from_file_location("nexus_backup", REPO_ROOT / "backup" / "nexus_backup.py")
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    import sys

    sys.modules[spec.name] = mod
    spec.loader.exec_module(mod)
    return mod


def test_backup_compose_hardening_and_key_separation() -> None:
    """Backup container must be non-root, hardened, internal-only, and hold zero private keys."""
    compose_bak = yaml.safe_load((REPO_ROOT / "docker-compose.backup.yml").read_text(encoding="utf-8"))
    bak = compose_bak["services"]["backup"]

    assert bak["read_only"] is True
    assert bak["cap_drop"] == ["ALL"]
    assert bak["security_opt"] == ["no-new-privileges:true"]
    assert "ports" not in bak
    assert bak["expose"] == ["9105"]
    assert "nexus_internal" in bak["networks"]
    assert "nexus_backup_staging:/backups" in bak["volumes"]
    assert "nexus_backup_staging" in compose_bak["volumes"]

    dockerfile_txt = (REPO_ROOT / "backup" / "Dockerfile").read_text(encoding="utf-8")
    assert "FROM postgres:16-alpine" in dockerfile_txt
    assert "USER 10002:10002" in dockerfile_txt
    assert "age" in dockerfile_txt and "rclone" in dockerfile_txt

    gitignore = (REPO_ROOT / ".gitignore").read_text(encoding="utf-8")
    for pattern in (".env.backup", "!.env.backup.example", "backup/secrets/", "*.pgdump.age", "*.agekey"):
        assert pattern in gitignore


def test_backup_module_recipient_validation_and_secret_scrubbing(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Private age keys and DB passwords must be rejected/scrubbed across helpers."""
    mod = _load_backup_module()

    scrubbed = mod.scrub_text(
        "pg_dump postgresql://nexus:SuperPgPass!@postgres:5432/nexus_ai failed AGE-SECRET-KEY-1ABCDEF12345"
    )
    assert "SuperPgPass!" not in scrubbed
    assert "AGE-SECRET-KEY-1ABCDEF12345" not in scrubbed
    assert "postgresql://nexus:***@postgres:5432/nexus_ai" in scrubbed
    assert "[REDACTED_AGE_KEY]" in scrubbed

    monkeypatch.delenv("NEXUS_BACKUP_AGE_RECIPIENT", raising=False)
    monkeypatch.delenv("NEXUS_BACKUP_AGE_RECIPIENT_FILE", raising=False)
    with pytest.raises(mod.BackupError, match="No age encryption recipient"):
        mod.resolve_age_recipient()

    bad_rec_file = tmp_path / "bad_rec.txt"
    bad_rec_file.write_text("AGE-SECRET-KEY-1SHOULDNEVERBEHERE\n", encoding="utf-8")
    with pytest.raises(mod.BackupError, match="Refusing secret key"):
        mod.resolve_age_recipient(str(bad_rec_file))

    good_rec_file = tmp_path / "pub_rec.txt"
    good_rec_file.write_text("# comment\nage1ql3z7hjy54pw3hyww5ayyfg7zqgvc7w3j2elw8zmrj2kg5sfn9aqmcac8p\n", encoding="utf-8")
    assert mod.resolve_age_recipient(str(good_rec_file)).startswith("age1")

    state = mod.MetricsState()
    state.record_failure(offsite_failed=True)
    rendered = state.render_prometheus()
    assert "nexus_backup_last_run_status 0" in rendered
    assert "nexus_backup_offsite_replication_status 0" in rendered
    assert "nexus_backup_failures_total 1" in rendered


def test_backup_prometheus_alerts_scrape_and_alloy_collection() -> None:
    """Prometheus alerts/scrape and Alloy collection must include nexus-backup cleanly."""
    prom_doc = yaml.safe_load((REPO_ROOT / "monitoring" / "prometheus" / "prometheus.yml").read_text(encoding="utf-8"))
    scrape_jobs = {j["job_name"]: j for j in prom_doc["scrape_configs"]}
    assert "nexus-backup" in scrape_jobs
    targets = [t for sc in scrape_jobs["nexus-backup"]["static_configs"] for t in sc["targets"]]
    assert "backup:9105" in targets

    alerts_doc = yaml.safe_load((REPO_ROOT / "monitoring" / "prometheus" / "alerts.yml").read_text(encoding="utf-8"))
    rule_names = {rule["alert"] for grp in alerts_doc["groups"] for rule in grp["rules"]}
    assert {"NexusBackupFailed", "NexusBackupOffsiteReplicationFailed", "NexusBackupStale"}.issubset(rule_names)

    alloy_cfg = (REPO_ROOT / "monitoring" / "alloy" / "config.alloy").read_text(encoding="utf-8")
    assert "nexus-ai-backup" in alloy_cfg
    assert "backup_ops" in alloy_cfg
    assert "AGE-SECRET-KEY-" in alloy_cfg


def test_backup_dockerfile_upgrades_alpine_and_removes_privilege_drop_helpers() -> None:
    """Backup image must patch Alpine OS packages and strip unused gosu/su-exec binaries from base image."""
    dockerfile_txt = (REPO_ROOT / "backup" / "Dockerfile").read_text(encoding="utf-8")
    assert "FROM postgres:16-alpine" in dockerfile_txt
    assert "apk update" in dockerfile_txt
    assert "apk upgrade --no-cache" in dockerfile_txt
    assert "rm -f /usr/local/bin/gosu /usr/local/bin/su-exec" in dockerfile_txt
    assert "USER 10002:10002" in dockerfile_txt
