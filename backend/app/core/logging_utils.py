"""Structured application and security-audit logging with correlation ID propagation."""

from __future__ import annotations

import contextvars
import json
import logging
import re
from datetime import UTC, datetime
from typing import Any

from app.core.config import settings

_REQUEST_ID_CTX: contextvars.ContextVar[str] = contextvars.ContextVar(
    "nexus_request_id", default="-"
)
_SAFE_REQUEST_ID_RE = re.compile(r"^[A-Za-z0-9._-]{1,64}$")

_SENSITIVE_KEY_TOKENS = (
    "password",
    "passwd",
    "secret",
    "token",
    "authorization",
    "cookie",
    "jwt",
    "api_key",
    "db_url",
    "database_url",
    "redis_url",
    "credentials",
    "webhook",
    "private_key",
)

_URL_CREDS_RE = re.compile(
    r"((?:postgresql|postgres|redis|rediss|http|https)://[^:\s/@\"']*?:)"
    r"([^@\s\"']+)(@)",
    re.IGNORECASE,
)
_BEARER_TOKEN_RE = re.compile(r"(Bearer\s+)[A-Za-z0-9._~+/=-]{8,}", re.IGNORECASE)
_JWT_TOKEN_RE = re.compile(
    r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b"
)
_KV_SECRET_RE = re.compile(
    r"(\b(?:password|passwd|secret|client_secret|smtp_password|token|access_token|refresh_token|jwt|api_key|authorization|credentials|private_key)\b\s*[:=]\s*)"
    r"(\"[^\"]*\"|'[^']*'|[^\s,;\"']+)",
    re.IGNORECASE,
)
_QUERY_SECRET_RE = re.compile(
    r"([?&](?:token|access_token|api_key|secret|password|auth)=)([^&\s\"']+)",
    re.IGNORECASE,
)
_WEBHOOK_SECRET_RE = re.compile(
    r"(https://(?:hooks\.slack\.com/services|discord(?:app)?\.com/api/webhooks)/)[A-Za-z0-9._/-]+",
    re.IGNORECASE,
)


def scrub_sensitive_text(text: str) -> str:
    """Redact credentials, JWTs, Bearer headers, webhook URLs, and connection-string passwords."""
    redacted = _URL_CREDS_RE.sub(r"\1***\3", text)
    redacted = _WEBHOOK_SECRET_RE.sub(r"\1[REDACTED]", redacted)
    redacted = _BEARER_TOKEN_RE.sub(r"\1[REDACTED]", redacted)
    redacted = _JWT_TOKEN_RE.sub("[REDACTED_JWT]", redacted)
    redacted = _QUERY_SECRET_RE.sub(r"\1[REDACTED]", redacted)
    redacted = _KV_SECRET_RE.sub(r"\1[REDACTED]", redacted)
    return redacted


def get_request_id() -> str:
    """Return the active request correlation ID for the current execution context."""
    return _REQUEST_ID_CTX.get()


def set_request_id(request_id: str) -> contextvars.Token[str]:
    """Bind a correlation ID into contextvars for downstream logs and error handlers."""
    return _REQUEST_ID_CTX.set(request_id)


def reset_request_id(token: contextvars.Token[str]) -> None:
    """Restore previous correlation ID contextvar token after request completion."""
    _REQUEST_ID_CTX.reset(token)


def sanitize_incoming_request_id(raw: str | None) -> str | None:
    """Accept safe client correlation IDs only; reject whitespace, newlines, or excessive length."""
    if raw is None:
        return None
    cleaned = raw.strip()
    if _SAFE_REQUEST_ID_RE.fullmatch(cleaned):
        return cleaned
    return None


def _scrub_metadata(data: dict[str, Any] | None) -> dict[str, Any]:
    """Ensure sensitive credential/token keys and embedded secret strings are never logged."""
    if not data:
        return {}
    clean: dict[str, Any] = {}
    for key, value in data.items():
        lower_k = key.lower()
        if any(tok in lower_k for tok in _SENSITIVE_KEY_TOKENS):
            clean[key] = "[REDACTED]"
        elif isinstance(value, str):
            clean[key] = scrub_sensitive_text(value)
        elif isinstance(value, (int, float, bool)) or value is None:
            clean[key] = value
        else:
            clean[key] = scrub_sensitive_text(str(value)[:160])
    return clean


def _safe_service_context() -> tuple[str, str]:
    try:
        return settings.service_name, settings.environment
    except RuntimeError:
        return "nexus-ai-backend", "unknown"


class JsonStructuredFormatter(logging.Formatter):
    """Render application, HTTP access, and security-audit records as single-line JSON."""

    def format(self, record: logging.LogRecord) -> str:
        service_name, env_name = _safe_service_context()
        base: dict[str, Any] = {
            "timestamp": datetime.now(UTC).isoformat(),
            "level": record.levelname,
            "service": service_name,
            "environment": env_name,
            "logger": record.name,
            "request_id": getattr(record, "request_id", None) or get_request_id(),
            "message": scrub_sensitive_text(record.getMessage()),
        }
        access_payload = getattr(record, "access_payload", None)
        audit_payload = getattr(record, "audit_payload", None)
        if isinstance(access_payload, dict):
            base["log_channel"] = "http_access"
            base.update(access_payload)
        elif isinstance(audit_payload, dict):
            base["log_channel"] = "security_audit"
            base.update(audit_payload)
        else:
            base["log_channel"] = "application"
            error_category = getattr(record, "error_category", None)
            if error_category:
                base["error_category"] = error_category

        if record.exc_info and record.exc_info[0] is not None:
            base["exception_type"] = record.exc_info[0].__name__
            base["traceback"] = scrub_sensitive_text(self.formatException(record.exc_info))

        return json.dumps(base, ensure_ascii=True, separators=(",", ":"))


class CorrelationTextFormatter(logging.Formatter):
    """Readable single-line formatter preserving correlation IDs for optional text logging."""

    def format(self, record: logging.LogRecord) -> str:
        req_id = getattr(record, "request_id", None) or get_request_id()
        service_name, env_name = _safe_service_context()
        base = (
            f"{datetime.now(UTC).isoformat()} {record.levelname} "
            f"[{service_name}:{env_name}] [{record.name}] [{req_id}] "
            f"{scrub_sensitive_text(record.getMessage())}"
        )
        access_payload = getattr(record, "access_payload", None)
        audit_payload = getattr(record, "audit_payload", None)
        if isinstance(access_payload, dict):
            base = f"{base} {json.dumps(access_payload, ensure_ascii=True, separators=(',', ':'))}"
        elif isinstance(audit_payload, dict):
            base = f"{base} {json.dumps(audit_payload, ensure_ascii=True, separators=(',', ':'))}"
        if record.exc_info and record.exc_info[0] is not None:
            base = f"{base}\n{scrub_sensitive_text(self.formatException(record.exc_info))}"
        return base


def configure_logging() -> None:
    """Configure dedicated application, HTTP access, DB, and security-audit loggers."""
    level_name = settings.log_level
    level = getattr(logging, level_name, logging.INFO)
    formatter: logging.Formatter = (
        JsonStructuredFormatter()
        if settings.log_format == "json"
        else CorrelationTextFormatter()
    )

    for logger_name in ("nexus.app", "nexus.access", "nexus.db", "nexus.rate_limit", "nexus.security.audit"):
        log = logging.getLogger(logger_name)
        log.setLevel(level)
        if not log.handlers:
            handler = logging.StreamHandler()
            handler.setFormatter(formatter)
            log.addHandler(handler)
        else:
            for existing_handler in log.handlers:
                existing_handler.setFormatter(formatter)


app_logger = logging.getLogger("nexus.app")
access_logger = logging.getLogger("nexus.access")
audit_logger = logging.getLogger("nexus.security.audit")


def emit_http_access_log(
    *,
    request_id: str,
    method: str,
    route: str,
    status_code: int,
    duration_ms: float,
    error_category: str,
) -> None:
    """Emit structured HTTP request completion log with bounded labels and zero payload leakage."""
    log_level = (
        logging.ERROR
        if status_code >= 500
        else logging.WARNING
        if status_code >= 400
        else logging.INFO
    )
    payload = {
        "method": method,
        "route": route,
        "status_code": status_code,
        "duration_ms": round(max(0.0, duration_ms), 2),
        "error_category": error_category,
    }
    access_logger.log(
        log_level,
        f"{method} {route} -> {status_code} ({payload['duration_ms']:.2f}ms)",
        extra={"access_payload": payload, "request_id": request_id},
    )


def emit_security_audit_event(
    *,
    event_type: str,
    outcome: str,
    actor_id: str | None = None,
    actor_role: str | None = None,
    workspace_id: str | None = None,
    target_id: str | None = None,
    details: dict[str, Any] | None = None,
) -> None:
    """Emit a structured JSON security audit log record without sensitive payloads or credentials."""
    payload: dict[str, Any] = {
        "event_type": event_type,
        "outcome": outcome,
        "request_id": get_request_id(),
        "actor_id": actor_id or "anonymous",
        "actor_role": actor_role or "anonymous",
    }
    if workspace_id is not None:
        payload["workspace_id"] = workspace_id
    if target_id is not None:
        payload["target_id"] = target_id
    scrubbed = _scrub_metadata(details)
    if scrubbed:
        payload["details"] = scrubbed

    log_level = logging.WARNING if outcome in {"failure", "denied"} else logging.INFO
    audit_logger.log(
        log_level,
        f"security_audit:{event_type}:{outcome}",
        extra={"audit_payload": payload, "request_id": payload["request_id"]},
    )
