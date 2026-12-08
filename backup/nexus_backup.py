#!/usr/bin/env python3
"""NEXUS-AI Encrypted Off-Site PostgreSQL Backup & Disaster Recovery Agent (Stage 10E.3).

Design principles:
- Public-key asymmetric encryption with `age` (`-R <recipient>`): the backup runner only holds the
  public recipient key (`age1...`), while private decryption keys stay offline until recovery.
- Database passwords stay in ephemeral mode-0600 `PGPASSFILE` files, never CLI arguments or logs.
- Concurrency locking (`fcntl.flock`) prevents overlapping backup runs from corrupting archives.
- Atomic `.tmp` / `.part` staging with SHA-256 verification prevents partial uploads or half-written backups.
- Backup failures never silently report success: Prometheus metrics, Alertmanager rules, and JSON logs
  surface any local dump, encryption, verification, or off-site replication error immediately.
"""

from __future__ import annotations

import argparse
from dataclasses import asdict, dataclass
from datetime import UTC, datetime
import fcntl
import hashlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
from pathlib import Path
import re
import shutil
import signal
import subprocess
import sys
import tarfile
import tempfile
import threading
import time
from typing import Any
from urllib.parse import unquote, urlparse


EXPECTED_SCHEMA_MAX = 3
KNOWN_PG_TABLES = (
    "schema_migrations",
    "workspaces",
    "node_quarantines",
    "analysis_runs",
    "defense_layers",
    "telemetry_events",
    "incidents",
    "shadowleak_scans",
    "whatif_simulations",
    "users",
    "workspace_memberships",
    "auth_sessions",
    "rate_limit_buckets",
)

_URL_PASS_RE = re.compile(r"([a-zA-Z0-9+.-]+://[^:\s/@]+:)([^@\s]+)(@)")
_AGE_SECRET_RE = re.compile(r"AGE-SECRET-KEY-1[0-9A-Z]+")


def scrub_text(text: str) -> str:
    """Remove any accidental DB URI passwords or age private keys from logs/errors."""
    clean = _URL_PASS_RE.sub(r"\1***\3", text)
    clean = _AGE_SECRET_RE.sub("[REDACTED_AGE_KEY]", clean)
    return clean


def log_event(level: str, event: str, **fields: Any) -> None:
    """Emit structured single-line JSON logs for Alloy -> Loki collection."""
    payload: dict[str, Any] = {
        "timestamp": datetime.now(UTC).isoformat(),
        "level": level.upper(),
        "service": os.environ.get("NEXUS_BACKUP_SERVICE_NAME", "nexus-ai-backup"),
        "environment": os.environ.get("NEXUS_ENV", "production"),
        "log_channel": "backup_ops",
        "event": event,
    }
    for k, v in fields.items():
        payload[k] = scrub_text(v) if isinstance(v, str) else v
    stream = sys.stderr
    print(json.dumps(payload, ensure_ascii=True, separators=(",", ":")), file=stream, flush=True)


class BackupError(RuntimeError):
    """Sanitized failure raised when backup, encryption, replication, verify, or restore fails."""


@dataclass(frozen=True)
class PgTarget:
    host: str
    port: int
    dbname: str
    user: str
    password: str

    @classmethod
    def from_url(cls, db_url: str) -> "PgTarget":
        parsed = urlparse(db_url)
        if parsed.scheme not in {"postgresql", "postgres"}:
            raise BackupError(f"Unsupported PostgreSQL URL scheme: {parsed.scheme!r}")
        if not parsed.hostname or not parsed.path.lstrip("/"):
            raise BackupError("PostgreSQL URL must include host and database name.")
        return cls(
            host=parsed.hostname,
            port=parsed.port or 5432,
            dbname=unquote(parsed.path.lstrip("/")),
            user=unquote(parsed.username or "nexus"),
            password=unquote(parsed.password or ""),
        )

    @classmethod
    def from_env(cls, explicit_url: str | None = None) -> "PgTarget":
        db_url = explicit_url or os.environ.get("NEXUS_BACKUP_DB_URL") or os.environ.get("NEXUS_DB_URL") or ""
        if db_url:
            return cls.from_url(db_url)
        host = os.environ.get("POSTGRES_HOST", "postgres")
        port = int(os.environ.get("POSTGRES_PORT", "5432"))
        dbname = os.environ.get("POSTGRES_DB", "nexus_ai")
        user = os.environ.get("POSTGRES_USER", "nexus")
        pw_file = os.environ.get("POSTGRES_PASSWORD_FILE", "")
        password = ""
        if pw_file and Path(pw_file).is_file():
            password = Path(pw_file).read_text(encoding="utf-8").strip()
        elif os.environ.get("POSTGRES_PASSWORD"):
            password = os.environ["POSTGRES_PASSWORD"]
        if not password:
            raise BackupError("PostgreSQL credentials are not configured (set NEXUS_DB_URL or POSTGRES_PASSWORD).")
        return cls(host=host, port=port, dbname=dbname, user=user, password=password)


def compute_sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _create_pgpass_env(target: PgTarget, tmp_dir: Path) -> tuple[dict[str, str], Path]:
    pgpass_path = tmp_dir / f".pgpass.{os.getpid()}.{time.monotonic_ns()}"
    escaped_pw = target.password.replace("\\", "\\\\").replace(":", "\\:")
    line = f"{target.host}:{target.port}:{target.dbname}:{target.user}:{escaped_pw}\n"
    pgpass_path.write_text(line, encoding="utf-8")
    os.chmod(pgpass_path, 0o600)
    env = {k: v for k, v in os.environ.items() if "PASSWORD" not in k.upper() and "AUTH_SECRET" not in k.upper()}
    env["PGPASSFILE"] = str(pgpass_path)
    return env, pgpass_path


def _run_cmd(args: list[str], *, env: dict[str, str] | None = None, timeout: int = 300) -> str:
    res = subprocess.run(args, env=env, capture_output=True, text=True, timeout=timeout, check=False)
    if res.returncode != 0:
        err = scrub_text((res.stderr or res.stdout or "command failed").strip())
        raise BackupError(f"Command {' '.join(args[:2])} failed (exit {res.returncode}): {err}")
    return res.stdout


def _query_pg_metadata(target: PgTarget, pg_env: dict[str, str]) -> tuple[int, str, dict[str, int]]:
    schema_sql = "SELECT COALESCE(MAX(version), 0) FROM schema_migrations;"
    ver_out = _run_cmd(
        ["psql", "-h", target.host, "-p", str(target.port), "-U", target.user, "-d", target.dbname, "-At", "-c", schema_sql],
        env=pg_env,
    ).strip()
    schema_version = int(ver_out or "0")

    pg_ver = _run_cmd(
        ["psql", "-h", target.host, "-p", str(target.port), "-U", target.user, "-d", target.dbname, "-At", "-c", "SHOW server_version;"],
        env=pg_env,
    ).strip()

    counts: dict[str, int] = {}
    for table in KNOWN_PG_TABLES:
        c_sql = (
            f"SELECT CASE WHEN to_regclass('public.{table}') IS NULL "
            f"THEN -1 ELSE (SELECT COUNT(*) FROM public.{table}) END;"
        )
        c_out = _run_cmd(
            ["psql", "-h", target.host, "-p", str(target.port), "-U", target.user, "-d", target.dbname, "-At", "-c", c_sql],
            env=pg_env,
        ).strip()
        val = int(c_out)
        if val >= 0:
            counts[table] = val
    return schema_version, pg_ver, counts


def resolve_age_recipient(explicit_file: str | None = None) -> str:
    """Resolve `age1...` public recipient string from mounted secret file or explicit env var."""
    candidates = [
        explicit_file or "",
        os.environ.get("NEXUS_BACKUP_AGE_RECIPIENT_FILE", ""),
        "/run/secrets/backup_age_recipient",
    ]
    for cand in candidates:
        if cand and Path(cand).is_file():
            for raw_line in Path(cand).read_text(encoding="utf-8").splitlines():
                line = raw_line.strip()
                if line and not line.startswith("#"):
                    if line.startswith("AGE-SECRET-KEY-"):
                        raise BackupError("Refusing secret key in recipient file; provide public key ('age1...').")
                    if not line.startswith("age1"):
                        raise BackupError("Invalid age recipient key format; expected 'age1...'.")
                    return line
            raise BackupError(f"Age recipient file {cand} is empty.")
    env_rec = os.environ.get("NEXUS_BACKUP_AGE_RECIPIENT", "").strip()
    if env_rec:
        if env_rec.startswith("AGE-SECRET-KEY-"):
            raise BackupError("Refusing age secret key in NEXUS_BACKUP_AGE_RECIPIENT; supply public key 'age1...'.")
        if not env_rec.startswith("age1"):
            raise BackupError("Invalid NEXUS_BACKUP_AGE_RECIPIENT format; expected 'age1...'.")
        return env_rec
    raise BackupError("No age encryption recipient configured; refusing to write unencrypted backup.")


def _encrypt_with_age(src_path: Path, dst_age_path: Path, recipient: str) -> None:
    tmp_enc = dst_age_path.with_name(f"{dst_age_path.name}.part")
    if tmp_enc.exists():
        tmp_enc.unlink()
    _run_cmd(["age", "-r", recipient, "-o", str(tmp_enc), str(src_path)])
    if not tmp_enc.is_file() or tmp_enc.stat().st_size == 0:
        raise BackupError("Age encryption produced an empty artifact.")
    os.chmod(tmp_enc, 0o600)
    os.replace(tmp_enc, dst_age_path)


def _decrypt_with_age(src_age_path: Path, dst_plain_path: Path, identity_file: Path) -> None:
    if not identity_file.is_file():
        raise BackupError(f"Age identity file not found: {identity_file}")
    tmp_out = dst_plain_path.with_name(f"{dst_plain_path.name}.dec")
    if tmp_out.exists():
        tmp_out.unlink()
    _run_cmd(["age", "-d", "-i", str(identity_file), "-o", str(tmp_out), str(src_age_path)])
    if not tmp_out.is_file() or tmp_out.stat().st_size == 0:
        raise BackupError("Age decryption produced an empty file.")
    os.chmod(tmp_out, 0o600)
    os.replace(tmp_out, dst_plain_path)


def _build_encrypted_config_bundle(backup_dir: Path, backup_id: str, recipient: str) -> tuple[str | None, str | None]:
    raw_paths = os.environ.get("NEXUS_BACKUP_CONFIG_PATHS", "").strip()
    if not raw_paths:
        return None, None
    selected = [Path(p.strip()) for p in raw_paths.split(",") if p.strip()]
    existing = [p for p in selected if p.exists()]
    if not existing:
        return None, None

    cfg_name = f"{backup_id}.config.tar.gz.age"
    cfg_dest = backup_dir / cfg_name
    with tempfile.NamedTemporaryFile(prefix="nexus_cfg_", suffix=".tar.gz", dir="/tmp", delete=False) as tf:
        tmp_tar = Path(tf.name)
    try:
        os.chmod(tmp_tar, 0o600)
        with tarfile.open(tmp_tar, "w:gz") as tar:
            for item in existing:
                if "AGE-SECRET-KEY" in item.name or item.name.endswith(".key"):
                    raise BackupError(f"Refusing to include private key file {item.name} in backup config bundle.")
                tar.add(item, arcname=item.name)
        _encrypt_with_age(tmp_tar, cfg_dest, recipient)
        return cfg_name, compute_sha256(cfg_dest)
    finally:
        if tmp_tar.exists():
            tmp_tar.unlink()


def _replicate_file_filesystem(src: Path, dest_dir: Path) -> None:
    dest_dir.mkdir(parents=True, exist_ok=True)
    final_dest = dest_dir / src.name
    part_dest = dest_dir / f".{src.name}.part.{os.getpid()}"
    if part_dest.exists():
        part_dest.unlink()
    shutil.copyfile(src, part_dest)
    os.chmod(part_dest, 0o600)
    src_hash = compute_sha256(src)
    dst_hash = compute_sha256(part_dest)
    if src_hash != dst_hash:
        part_dest.unlink(missing_ok=True)
        raise BackupError(f"Off-site filesystem checksum mismatch for {src.name}")
    os.replace(part_dest, final_dest)


def _replicate_file_rclone(src: Path, remote_target: str, rclone_conf: Path) -> None:
    if not rclone_conf.is_file():
        raise BackupError(f"rclone config file not found: {rclone_conf}")
    remote_base = remote_target.rstrip("/")
    part_remote = f"{remote_base}/.{src.name}.part.{os.getpid()}"
    final_remote = f"{remote_base}/{src.name}"
    base_cmd = ["rclone", "--config", str(rclone_conf)]
    _run_cmd([*base_cmd, "copyto", str(src), part_remote])
    size_out = _run_cmd([*base_cmd, "lsf", "--format", "s", part_remote]).strip()
    expected_size = str(src.stat().st_size)
    if size_out != expected_size:
        subprocess.run([*base_cmd, "deletefile", part_remote], capture_output=True, check=False)
        raise BackupError(f"Partial off-site upload detected for {src.name}: expected {expected_size}B, got {size_out!r}")
    _run_cmd([*base_cmd, "moveto", part_remote, final_remote])


def replicate_artifacts(
    artifacts: list[Path],
    *,
    offsite_mode: str,
    offsite_target: str,
    rclone_conf: Path | None,
    retries: int,
) -> tuple[str, str]:
    """Replicate encrypted backup files and final manifest atomically with retries."""
    if offsite_mode == "none":
        return "local_only", "none"
    if offsite_mode not in {"filesystem", "rclone"}:
        raise BackupError(f"Unsupported NEXUS_BACKUP_OFFSITE_MODE: {offsite_mode!r}")
    if not offsite_target:
        raise BackupError("NEXUS_BACKUP_OFFSITE_TARGET must be set when offsite replication is enabled.")

    last_err: Exception | None = None
    for attempt in range(1, max(1, retries) + 1):
        try:
            for item in artifacts:
                if offsite_mode == "filesystem":
                    _replicate_file_filesystem(item, Path(offsite_target))
                else:
                    assert rclone_conf is not None
                    _replicate_file_rclone(item, offsite_target, rclone_conf)
            redacted_target = (
                f"filesystem:{offsite_target}"
                if offsite_mode == "filesystem"
                else f"rclone:{offsite_target.split(':', 1)[0]}"
            )
            return "replicated", redacted_target
        except Exception as exc:
            last_err = exc
            log_event(
                "WARNING",
                "backup.offsite_retry",
                attempt=attempt,
                max_attempts=retries,
                offsite_mode=offsite_mode,
                error=str(exc),
            )
            if attempt < retries:
                time.sleep(min(8, 2 ** (attempt - 1)))
    raise BackupError(f"Off-site replication failed after {retries} attempt(s): {last_err}")


def list_manifests(backup_dir: Path) -> list[dict[str, Any]]:
    if not backup_dir.exists():
        return []
    manifests: list[dict[str, Any]] = []
    for path in backup_dir.glob("*.manifest.json"):
        try:
            data = json.loads(path.read_text(encoding="utf-8"))
            data["_manifest_path"] = str(path)
            manifests.append(data)
        except Exception:
            continue
    manifests.sort(key=lambda m: str(m.get("created_at_utc", "")), reverse=True)
    return manifests


def apply_retention(backup_dir: Path, keep_last: int, *, offsite_mode: str, offsite_target: str, rclone_conf: Path | None) -> int:
    if keep_last <= 0:
        return 0
    manifests = list_manifests(backup_dir)
    if len(manifests) <= keep_last:
        return len(manifests)
    stale = manifests[keep_last:]
    for entry in stale:
        bid = entry["backup_id"]
        to_delete = [
            f"{bid}.manifest.json",
            entry.get("encrypted_filename"),
            entry.get("config_bundle_filename"),
        ]
        for fname in to_delete:
            if not fname:
                continue
            local_p = backup_dir / fname
            if local_p.exists():
                local_p.unlink()
            if offsite_mode == "filesystem" and offsite_target:
                off_p = Path(offsite_target) / fname
                if off_p.exists():
                    off_p.unlink()
            elif offsite_mode == "rclone" and offsite_target and rclone_conf and rclone_conf.is_file():
                subprocess.run(
                    ["rclone", "--config", str(rclone_conf), "deletefile", f"{offsite_target.rstrip('/')}/{fname}"],
                    capture_output=True,
                    check=False,
                )
    return keep_last


def run_backup(
    *,
    backup_dir: Path,
    target: PgTarget,
    recipient_file: str | None = None,
    keep_last: int = 14,
    offsite_mode: str = "none",
    offsite_target: str = "",
    rclone_conf: Path | None = None,
    retries: int = 3,
) -> dict[str, Any]:
    """Execute a locked, verified, encrypted PostgreSQL backup + optional off-site replication."""
    started = time.perf_counter()
    backup_dir.mkdir(parents=True, exist_ok=True)
    os.chmod(backup_dir, 0o700)
    lock_path = backup_dir / ".nexus_backup.lock"
    lock_fd = os.open(lock_path, os.O_CREAT | os.O_RDWR, 0o600)
    try:
        try:
            fcntl.flock(lock_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError as exc:
            raise BackupError("Another backup job is already running; refusing concurrent execution.") from exc

        recipient = resolve_age_recipient(recipient_file)
        ts_slug = datetime.now(UTC).strftime("%Y%m%dT%H%M%SZ")
        backup_id = f"nexus-pg-{ts_slug}-{os.getpid()}"

        tmp_dump_dir = Path(tempfile.mkdtemp(prefix="nexus_pgdump_", dir="/tmp"))
        pgpass_file: Path | None = None
        enc_dump_path = backup_dir / f"{backup_id}.pgdump.age"
        manifest_path = backup_dir / f"{backup_id}.manifest.json"
        cfg_bundle_name: str | None = None
        try:
            os.chmod(tmp_dump_dir, 0o700)
            pg_env, pgpass_file = _create_pgpass_env(target, tmp_dump_dir)

            schema_version, pg_ver, table_counts = _query_pg_metadata(target, pg_env)
            plain_dump = tmp_dump_dir / f"{backup_id}.pgdump"
            _run_cmd(
                [
                    "pg_dump",
                    "-h",
                    target.host,
                    "-p",
                    str(target.port),
                    "-U",
                    target.user,
                    "-d",
                    target.dbname,
                    "--format=custom",
                    "--compress=9",
                    "--no-owner",
                    "--no-privileges",
                    "-f",
                    str(plain_dump),
                ],
                env=pg_env,
            )
            # Sanity-verify custom archive TOC before encrypting.
            _run_cmd(["pg_restore", "--list", str(plain_dump)], env=pg_env)
            plain_size = plain_dump.stat().st_size
            plain_sha256 = compute_sha256(plain_dump)

            _encrypt_with_age(plain_dump, enc_dump_path, recipient)
            enc_size = enc_dump_path.stat().st_size
            enc_sha256 = compute_sha256(enc_dump_path)

            cfg_bundle_name, cfg_sha256 = _build_encrypted_config_bundle(backup_dir, backup_id, recipient)

            manifest: dict[str, Any] = {
                "backup_id": backup_id,
                "created_at_utc": datetime.now(UTC).isoformat(),
                "app_release": os.environ.get("NEXUS_DEPLOY_TAG", os.environ.get("NEXUS_APP_RELEASE", "stage10e3")),
                "database_name": target.dbname,
                "schema_version": schema_version,
                "pg_server_version": pg_ver,
                "backup_format": "pg_dump-custom+age-v1",
                "plaintext_size_bytes": plain_size,
                "plaintext_sha256": plain_sha256,
                "encrypted_filename": enc_dump_path.name,
                "encrypted_size_bytes": enc_size,
                "encrypted_sha256": enc_sha256,
                "config_bundle_filename": cfg_bundle_name,
                "config_bundle_sha256": cfg_sha256,
                "table_row_counts": table_counts,
                "replication_status": "local_only" if offsite_mode == "none" else "pending",
                "replication_target": "none",
            }
            tmp_manifest = backup_dir / f".{manifest_path.name}.tmp"
            tmp_manifest.write_text(json.dumps(manifest, indent=2, sort_keys=True), encoding="utf-8")
            os.chmod(tmp_manifest, 0o600)
            os.replace(tmp_manifest, manifest_path)

            artifacts = [enc_dump_path]
            if cfg_bundle_name:
                artifacts.append(backup_dir / cfg_bundle_name)
            artifacts.append(manifest_path)

            rep_status, rep_target = replicate_artifacts(
                artifacts,
                offsite_mode=offsite_mode,
                offsite_target=offsite_target,
                rclone_conf=rclone_conf,
                retries=retries,
            )
            manifest["replication_status"] = rep_status
            manifest["replication_target"] = rep_target
            manifest_path.write_text(json.dumps(manifest, indent=2, sort_keys=True), encoding="utf-8")
            os.chmod(manifest_path, 0o600)
            if rep_status == "replicated":
                replicate_artifacts(
                    [manifest_path],
                    offsite_mode=offsite_mode,
                    offsite_target=offsite_target,
                    rclone_conf=rclone_conf,
                    retries=retries,
                )

            retained = apply_retention(
                backup_dir,
                keep_last,
                offsite_mode=offsite_mode,
                offsite_target=offsite_target,
                rclone_conf=rclone_conf,
            )
            manifest["retained_snapshots"] = retained
            manifest["duration_seconds"] = round(time.perf_counter() - started, 3)

            if offsite_mode == "none":
                log_event(
                    "WARNING",
                    "backup.local_only",
                    backup_id=backup_id,
                    message="Off-site replication is unconfigured (NEXUS_BACKUP_OFFSITE_MODE=none); encrypted backup staged locally only.",
                )
            log_event(
                "INFO",
                "backup.completed",
                backup_id=backup_id,
                schema_version=schema_version,
                encrypted_size_bytes=enc_size,
                replication_status=rep_status,
                retained_snapshots=retained,
                duration_seconds=manifest["duration_seconds"],
            )
            return manifest
        except Exception:
            if enc_dump_path.exists():
                enc_dump_path.unlink(missing_ok=True)
            if cfg_bundle_name and (backup_dir / cfg_bundle_name).exists():
                (backup_dir / cfg_bundle_name).unlink(missing_ok=True)
            if manifest_path.exists():
                manifest_path.unlink(missing_ok=True)
            raise
        finally:
            if pgpass_file and pgpass_file.exists():
                pgpass_file.unlink(missing_ok=True)
            shutil.rmtree(tmp_dump_dir, ignore_errors=True)
    finally:
        try:
            fcntl.flock(lock_fd, fcntl.LOCK_UN)
        finally:
            os.close(lock_fd)


def verify_encrypted_backup(
    *,
    backup_path: Path,
    identity_file: Path,
    manifest_path: Path | None = None,
) -> dict[str, Any]:
    """Verify manifest, encrypted checksum, age decryption, plaintext SHA-256, and pg_restore TOC."""
    if not backup_path.is_file():
        raise BackupError(f"Encrypted backup file not found: {backup_path}")

    resolved_manifest = manifest_path or backup_path.with_name(
        backup_path.name.removesuffix(".pgdump.age") + ".manifest.json"
    )
    if not resolved_manifest.is_file():
        raise BackupError(f"Required backup manifest not found: {resolved_manifest}")

    manifest = json.loads(resolved_manifest.read_text(encoding="utf-8"))
    actual_enc_size = backup_path.stat().st_size
    actual_enc_sha = compute_sha256(backup_path)
    if actual_enc_size != manifest["encrypted_size_bytes"] or actual_enc_sha != manifest["encrypted_sha256"]:
        raise BackupError("Encrypted archive checksum or size mismatch against manifest (possible corruption or tampering).")

    cfg_name = manifest.get("config_bundle_filename")
    if cfg_name:
        cfg_path = backup_path.parent / cfg_name
        if not cfg_path.is_file():
            raise BackupError(f"Referenced encrypted config bundle missing: {cfg_path}")
        if compute_sha256(cfg_path) != manifest.get("config_bundle_sha256"):
            raise BackupError("Encrypted config bundle checksum mismatch against manifest.")

    tmp_dir = Path(tempfile.mkdtemp(prefix="nexus_verify_", dir="/tmp"))
    try:
        os.chmod(tmp_dir, 0o700)
        plain_path = tmp_dir / "verified.pgdump"
        _decrypt_with_age(backup_path, plain_path, identity_file)
        plain_size = plain_path.stat().st_size
        plain_sha = compute_sha256(plain_path)
        if plain_size != manifest["plaintext_size_bytes"] or plain_sha != manifest["plaintext_sha256"]:
            raise BackupError("Decrypted dump checksum/size mismatch against manifest.")
        _run_cmd(["pg_restore", "--list", str(plain_path)])
        return {
            "verified": True,
            "backup_id": manifest["backup_id"],
            "schema_version": int(manifest["schema_version"]),
            "plaintext_sha256": plain_sha,
            "encrypted_sha256": actual_enc_sha,
            "manifest_path": str(resolved_manifest),
        }
    finally:
        shutil.rmtree(tmp_dir, ignore_errors=True)


def restore_encrypted_backup(
    *,
    backup_path: Path,
    identity_file: Path,
    target: PgTarget,
    manifest_path: Path | None = None,
    force_clean: bool = False,
    config_dest: Path | None = None,
) -> dict[str, Any]:
    """Verify, decrypt, check schema compatibility, restore into PostgreSQL, and verify row parity."""
    started = time.perf_counter()
    verify_res = verify_encrypted_backup(
        backup_path=backup_path,
        identity_file=identity_file,
        manifest_path=manifest_path,
    )
    resolved_manifest = Path(verify_res["manifest_path"])
    manifest = json.loads(resolved_manifest.read_text(encoding="utf-8"))
    schema_version = int(manifest["schema_version"])
    if schema_version < 1 or schema_version > EXPECTED_SCHEMA_MAX:
        raise BackupError(
            f"Incompatible schema_version {schema_version}; supported range is 1..{EXPECTED_SCHEMA_MAX}."
        )

    tmp_dir = Path(tempfile.mkdtemp(prefix="nexus_restore_", dir="/tmp"))
    pgpass_file: Path | None = None
    try:
        os.chmod(tmp_dir, 0o700)
        plain_path = tmp_dir / "restore.pgdump"
        _decrypt_with_age(backup_path, plain_path, identity_file)
        pg_env, pgpass_file = _create_pgpass_env(target, tmp_dir)

        existing_tables = _run_cmd(
            ["psql", "-h", target.host, "-p", str(target.port), "-U", target.user, "-d", target.dbname, "-At",
             "-c", "SELECT COUNT(*) FROM pg_tables WHERE schemaname = 'public';"],
            env=pg_env,
        ).strip()
        if int(existing_tables or "0") > 0 and not force_clean:
            raise BackupError(
                f"Target database '{target.dbname}' is not empty ({existing_tables} tables); pass --force-clean explicitly to overwrite."
            )

        restore_cmd = [
            "pg_restore",
            "-h",
            target.host,
            "-p",
            str(target.port),
            "-U",
            target.user,
            "-d",
            target.dbname,
            "--no-owner",
            "--no-privileges",
            "--exit-on-error",
        ]
        if force_clean and int(existing_tables or "0") > 0:
            restore_cmd.extend(["--clean", "--if-exists"])
        restore_cmd.append(str(plain_path))
        _run_cmd(restore_cmd, env=pg_env)

        restored_schema, _, restored_counts = _query_pg_metadata(target, pg_env)
        if restored_schema != schema_version:
            raise BackupError(f"Restored schema_version {restored_schema} != manifest {schema_version}")
        expected_counts = manifest.get("table_row_counts", {})
        if expected_counts and restored_counts != expected_counts:
            raise BackupError(f"Restored row-count mismatch: expected {expected_counts}, got {restored_counts}")

        if config_dest is not None and manifest.get("config_bundle_filename"):
            cfg_age = backup_path.parent / manifest["config_bundle_filename"]
            cfg_tar = tmp_dir / "config.tar.gz"
            _decrypt_with_age(cfg_age, cfg_tar, identity_file)
            config_dest.mkdir(parents=True, exist_ok=True)
            with tarfile.open(cfg_tar, "r:gz") as tar:
                tar.extractall(config_dest, filter="data")

        elapsed = round(time.perf_counter() - started, 3)
        report = {
            "restored": True,
            "backup_id": manifest["backup_id"],
            "target_db": target.dbname,
            "schema_version": restored_schema,
            "table_row_counts": restored_counts,
            "duration_seconds": elapsed,
        }
        log_event("INFO", "restore.completed", **report)
        return report
    finally:
        if pgpass_file and pgpass_file.exists():
            pgpass_file.unlink(missing_ok=True)
        shutil.rmtree(tmp_dir, ignore_errors=True)


class MetricsState:
    """Thread-safe Prometheus text-exposition state for the scheduled backup daemon."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self.last_run_status = 1
        self.last_success_ts = 0.0
        self.last_attempt_ts = 0.0
        self.last_duration = 0.0
        self.last_encrypted_bytes = 0
        self.offsite_status = -1
        self.success_runs = 0
        self.failure_runs = 0
        self.retained_snapshots = 0

    def seed_from_disk(self, backup_dir: Path) -> None:
        manifests = list_manifests(backup_dir)
        with self._lock:
            self.retained_snapshots = len(manifests)
            if manifests:
                newest = manifests[0]
                self.last_encrypted_bytes = int(newest.get("encrypted_size_bytes", 0))
                try:
                    ts = datetime.fromisoformat(str(newest["created_at_utc"])).timestamp()
                    self.last_success_ts = ts
                    self.last_attempt_ts = ts
                except Exception:
                    pass
                rep = newest.get("replication_status")
                self.offsite_status = 1 if rep == "replicated" else (0 if rep == "failed" else -1)

    def record_success(self, manifest: dict[str, Any]) -> None:
        now = time.time()
        rep = manifest.get("replication_status")
        with self._lock:
            self.last_run_status = 1
            self.last_success_ts = now
            self.last_attempt_ts = now
            self.last_duration = float(manifest.get("duration_seconds", 0.0))
            self.last_encrypted_bytes = int(manifest.get("encrypted_size_bytes", 0))
            self.offsite_status = 1 if rep == "replicated" else (0 if rep == "failed" else -1)
            self.success_runs += 1
            self.retained_snapshots = int(manifest.get("retained_snapshots", self.retained_snapshots))

    def record_failure(self, offsite_failed: bool = False) -> None:
        now = time.time()
        with self._lock:
            self.last_run_status = 0
            self.last_attempt_ts = now
            if offsite_failed:
                self.offsite_status = 0
            self.failure_runs += 1

    def render_prometheus(self) -> str:
        with self._lock:
            lines = [
                "# HELP nexus_backup_last_run_status 1 if last backup succeeded, 0 if failed",
                "# TYPE nexus_backup_last_run_status gauge",
                f"nexus_backup_last_run_status {self.last_run_status}",
                "# HELP nexus_backup_last_success_timestamp_seconds Unix timestamp of last verified backup",
                "# TYPE nexus_backup_last_success_timestamp_seconds gauge",
                f"nexus_backup_last_success_timestamp_seconds {self.last_success_ts:.3f}",
                "# HELP nexus_backup_last_attempt_timestamp_seconds Unix timestamp of last backup attempt",
                "# TYPE nexus_backup_last_attempt_timestamp_seconds gauge",
                f"nexus_backup_last_attempt_timestamp_seconds {self.last_attempt_ts:.3f}",
                "# HELP nexus_backup_last_duration_seconds Duration of last successful backup in seconds",
                "# TYPE nexus_backup_last_duration_seconds gauge",
                f"nexus_backup_last_duration_seconds {self.last_duration:.3f}",
                "# HELP nexus_backup_last_encrypted_bytes Encrypted backup archive size in bytes",
                "# TYPE nexus_backup_last_encrypted_bytes gauge",
                f"nexus_backup_last_encrypted_bytes {self.last_encrypted_bytes}",
                "# HELP nexus_backup_offsite_replication_status 1 replicated, 0 failed, -1 unconfigured",
                "# TYPE nexus_backup_offsite_replication_status gauge",
                f"nexus_backup_offsite_replication_status {self.offsite_status}",
                "# HELP nexus_backup_runs_total Cumulative backup runs by outcome",
                "# TYPE nexus_backup_runs_total counter",
                f'nexus_backup_runs_total{{outcome="success"}} {self.success_runs}',
                f'nexus_backup_runs_total{{outcome="failure"}} {self.failure_runs}',
                "# HELP nexus_backup_failures_total Total failed backup runs",
                "# TYPE nexus_backup_failures_total counter",
                f"nexus_backup_failures_total {self.failure_runs}",
                "# HELP nexus_backup_retained_snapshots Currently retained local verified backup snapshots",
                "# TYPE nexus_backup_retained_snapshots gauge",
                f"nexus_backup_retained_snapshots {self.retained_snapshots}",
                "",
            ]
            return "\n".join(lines)


def run_daemon(args: argparse.Namespace) -> int:
    backup_dir = Path(args.backup_dir)
    interval = max(10, int(os.environ.get("NEXUS_BACKUP_INTERVAL_SECONDS", str(args.interval))))
    metrics_port = int(os.environ.get("NEXUS_BACKUP_METRICS_PORT", "9105"))
    run_on_startup = os.environ.get("NEXUS_BACKUP_RUN_ON_STARTUP", "true").lower() == "true"
    state = MetricsState()
    state.seed_from_disk(backup_dir)

    class MetricsHandler(BaseHTTPRequestHandler):
        def log_message(self, fmt: str, *msg_args: Any) -> None:
            return

        def do_GET(self) -> None:
            if self.path == "/health":
                body = json.dumps({"status": "ok", "last_run_status": state.last_run_status}).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                return
            if self.path == "/metrics":
                body = state.render_prometheus().encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "text/plain; version=0.0.4; charset=utf-8")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)
                return
            self.send_response(404)
            self.end_headers()

    httpd = ThreadingHTTPServer(("0.0.0.0", metrics_port), MetricsHandler)
    srv_thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    srv_thread.start()

    stop_event = threading.Event()
    trigger_event = threading.Event()
    if run_on_startup:
        trigger_event.set()

    def _on_stop(signum: int, _frame: Any) -> None:
        log_event("INFO", "backup.daemon.stopping", signal=signum)
        stop_event.set()
        trigger_event.set()

    def _on_trigger(_signum: int, _frame: Any) -> None:
        trigger_event.set()

    signal.signal(signal.SIGTERM, _on_stop)
    signal.signal(signal.SIGINT, _on_stop)
    signal.signal(signal.SIGUSR1, _on_trigger)

    log_event("INFO", "backup.daemon.started", interval_seconds=interval, metrics_port=metrics_port)
    next_due = time.monotonic() + (0 if run_on_startup else interval)

    while not stop_event.is_set():
        wait_sec = max(0.0, next_due - time.monotonic())
        if wait_sec > 0:
            trigger_event.wait(timeout=wait_sec)
        trigger_event.clear()
        if stop_event.is_set():
            break
        try:
            target = PgTarget.from_env(args.db_url)
            manifest = run_backup(
                backup_dir=backup_dir,
                target=target,
                recipient_file=args.recipient_file,
                keep_last=int(os.environ.get("NEXUS_BACKUP_KEEP_LAST", str(args.keep_last))),
                offsite_mode=os.environ.get("NEXUS_BACKUP_OFFSITE_MODE", args.offsite_mode),
                offsite_target=os.environ.get("NEXUS_BACKUP_OFFSITE_TARGET", args.offsite_target),
                rclone_conf=Path(os.environ.get("NEXUS_BACKUP_RCLONE_CONFIG", "/run/secrets/backup_rclone_conf")),
                retries=int(os.environ.get("NEXUS_BACKUP_RETRIES", "3")),
            )
            state.record_success(manifest)
        except Exception as exc:
            msg = str(exc)
            state.record_failure(offsite_failed=("replication" in msg.lower() or "rclone" in msg.lower()))
            log_event("ERROR", "backup.failed", error=msg)
        next_due = time.monotonic() + interval

    httpd.shutdown()
    httpd.server_close()
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="NEXUS-AI Encrypted PostgreSQL Backup & DR CLI")
    sub = parser.add_subparsers(dest="command", required=True)

    common = argparse.ArgumentParser(add_help=False)
    common.add_argument("--backup-dir", default=os.environ.get("NEXUS_BACKUP_DIR", "/backups"))
    common.add_argument("--db-url", default=None)

    p_bak = sub.add_parser("backup", parents=[common], help="Run one encrypted backup")
    p_bak.add_argument("--recipient-file", default=None)
    p_bak.add_argument("--keep-last", type=int, default=int(os.environ.get("NEXUS_BACKUP_KEEP_LAST", "14")))
    p_bak.add_argument("--offsite-mode", default=os.environ.get("NEXUS_BACKUP_OFFSITE_MODE", "none"))
    p_bak.add_argument("--offsite-target", default=os.environ.get("NEXUS_BACKUP_OFFSITE_TARGET", ""))
    p_bak.add_argument("--rclone-config", default=os.environ.get("NEXUS_BACKUP_RCLONE_CONFIG", "/run/secrets/backup_rclone_conf"))
    p_bak.add_argument("--retries", type=int, default=int(os.environ.get("NEXUS_BACKUP_RETRIES", "3")))

    p_daemon = sub.add_parser("daemon", parents=[common], help="Run scheduled backup daemon + metrics endpoint")
    p_daemon.add_argument("--recipient-file", default=None)
    p_daemon.add_argument("--interval", type=int, default=86400)
    p_daemon.add_argument("--keep-last", type=int, default=14)
    p_daemon.add_argument("--offsite-mode", default="none")
    p_daemon.add_argument("--offsite-target", default="")

    p_list = sub.add_parser("list", parents=[common], help="List verified backup manifests")

    p_ver = sub.add_parser("verify", help="Verify checksums, age decryption, and pg_restore TOC")
    p_ver.add_argument("--backup", required=True)
    p_ver.add_argument("--identity-file", required=True)
    p_ver.add_argument("--manifest", default=None)

    p_res = sub.add_parser("restore", parents=[common], help="Verify and restore encrypted backup to target PG DB")
    p_res.add_argument("--backup", required=True)
    p_res.add_argument("--identity-file", required=True)
    p_res.add_argument("--manifest", default=None)
    p_res.add_argument("--force-clean", action="store_true")
    p_res.add_argument("--config-dest", default=None)

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        if args.command == "daemon":
            return run_daemon(args)
        if args.command == "backup":
            target = PgTarget.from_env(args.db_url)
            manifest = run_backup(
                backup_dir=Path(args.backup_dir),
                target=target,
                recipient_file=args.recipient_file,
                keep_last=args.keep_last,
                offsite_mode=args.offsite_mode,
                offsite_target=args.offsite_target,
                rclone_conf=Path(args.rclone_config),
                retries=args.retries,
            )
            print(json.dumps(manifest, indent=2, sort_keys=True))
            return 0
        if args.command == "list":
            print(json.dumps(list_manifests(Path(args.backup_dir)), indent=2, sort_keys=True))
            return 0
        if args.command == "verify":
            res = verify_encrypted_backup(
                backup_path=Path(args.backup),
                identity_file=Path(args.identity_file),
                manifest_path=Path(args.manifest) if args.manifest else None,
            )
            print(json.dumps(res, indent=2, sort_keys=True))
            return 0
        if args.command == "restore":
            target = PgTarget.from_env(args.db_url)
            res = restore_encrypted_backup(
                backup_path=Path(args.backup),
                identity_file=Path(args.identity_file),
                target=target,
                manifest_path=Path(args.manifest) if args.manifest else None,
                force_clean=args.force_clean,
                config_dest=Path(args.config_dest) if args.config_dest else None,
            )
            print(json.dumps(res, indent=2, sort_keys=True))
            return 0
    except BackupError as exc:
        log_event("ERROR", f"{args.command}.error", error=str(exc))
        print(f"ERROR: {scrub_text(str(exc))}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
