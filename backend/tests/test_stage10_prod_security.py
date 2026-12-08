"""Stage 10B.2C Production Security Configuration, CORS, Error Handling, and Audit Logging Tests."""

from __future__ import annotations

import json
import logging
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from app.core.logging_utils import JsonStructuredFormatter
from app.main import create_app

TEST_SECRET = "stage10b2c-prod-security-signing-key-32!!"
ADMIN_EMAIL = "sec-ops@nexus.test"
ADMIN_PASS = "SecOpsStrong!2026"
TRUSTED_ORIGIN = "https://command.nexus.internal"


def _setup_prod_env(monkeypatch: pytest.MonkeyPatch, db_file: Path) -> None:
    monkeypatch.setenv("NEXUS_ENV", "production")
    monkeypatch.setenv("NEXUS_DB_PATH", str(db_file))
    monkeypatch.setenv("NEXUS_AUTH_SECRET", TEST_SECRET)
    monkeypatch.setenv("NEXUS_CORS_ORIGINS", TRUSTED_ORIGIN)
    monkeypatch.setenv("NEXUS_BOOTSTRAP_ADMIN_EMAIL", ADMIN_EMAIL)
    monkeypatch.setenv("NEXUS_BOOTSTRAP_ADMIN_PASSWORD", ADMIN_PASS)


def _login(client: TestClient, email: str, password: str) -> str:
    res = client.post("/api/v1/auth/login", json={"email": email, "password": password})
    assert res.status_code == 200
    return str(res.json()["access_token"])


def test_production_startup_requires_explicit_non_wildcard_cors_and_valid_settings(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    db_file = tmp_path / "cors_fail.db"
    monkeypatch.setenv("NEXUS_ENV", "production")
    monkeypatch.setenv("NEXUS_DB_PATH", str(db_file))
    monkeypatch.setenv("NEXUS_AUTH_SECRET", TEST_SECRET)
    monkeypatch.delenv("NEXUS_CORS_ORIGINS", raising=False)

    with pytest.raises(RuntimeError, match="NEXUS_CORS_ORIGINS"):
        with TestClient(create_app()):
            pass

    monkeypatch.setenv("NEXUS_CORS_ORIGINS", "*")
    with pytest.raises(RuntimeError, match="wildcard"):
        with TestClient(create_app()):
            pass

    monkeypatch.setenv("NEXUS_CORS_ORIGINS", TRUSTED_ORIGIN)
    monkeypatch.setenv("NEXUS_CORS_ALLOW_METHODS", "*")
    with pytest.raises(RuntimeError, match="wildcard"):
        with TestClient(create_app()):
            pass

    monkeypatch.setenv("NEXUS_CORS_ALLOW_METHODS", "GET,POST,OPTIONS")
    monkeypatch.setenv("NEXUS_CORS_ALLOW_HEADERS", "*")
    with pytest.raises(RuntimeError, match="wildcard"):
        with TestClient(create_app()):
            pass

    monkeypatch.setenv("NEXUS_CORS_ALLOW_HEADERS", "Authorization,Content-Type")
    monkeypatch.setenv("NEXUS_LOG_LEVEL", "INVALID_LEVEL")
    with pytest.raises(RuntimeError, match="NEXUS_LOG_LEVEL"):
        with TestClient(create_app()):
            pass


def test_cors_allowed_disallowed_origins_and_exposed_headers(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _setup_prod_env(monkeypatch, tmp_path / "cors_runtime.db")

    with TestClient(create_app()) as client:
        # Allowed origin gets exact ACAO, ACAC=true, restricted methods/headers, and exposed RL/Request-ID headers
        ok_preflight = client.options(
            "/api/v1/auth/login",
            headers={
                "Origin": TRUSTED_ORIGIN,
                "Access-Control-Request-Method": "POST",
                "Access-Control-Request-Headers": "Authorization,Content-Type,X-Request-ID",
            },
        )
        assert ok_preflight.status_code == 200
        assert ok_preflight.headers.get("access-control-allow-origin") == TRUSTED_ORIGIN
        assert ok_preflight.headers.get("access-control-allow-credentials") == "true"
        assert "TRACE" not in (ok_preflight.headers.get("access-control-allow-methods") or "")

        # Credentialed authenticated GET from trusted origin exposes X-Request-ID and rate headers
        tok = _login(client, ADMIN_EMAIL, ADMIN_PASS)
        ok_get = client.get(
            "/api/v1/workspaces",
            headers={"Origin": TRUSTED_ORIGIN, "Authorization": f"Bearer {tok}"},
        )
        assert ok_get.status_code == 200
        assert ok_get.headers.get("access-control-allow-origin") == TRUSTED_ORIGIN
        assert ok_get.headers.get("access-control-allow-credentials") == "true"
        exposed = (ok_get.headers.get("access-control-expose-headers") or "").lower()
        assert "x-request-id" in exposed
        assert "retry-after" in exposed

        # Untrusted origin NEVER receives Access-Control-Allow-Origin on preflight or API calls
        bad_preflight = client.options(
            "/api/v1/workspaces",
            headers={
                "Origin": "https://evil-attacker.example",
                "Access-Control-Request-Method": "GET",
            },
        )
        assert bad_preflight.headers.get("access-control-allow-origin") is None

        bad_get = client.get(
            "/api/v1/workspaces",
            headers={"Origin": "https://evil-attacker.example", "Authorization": f"Bearer {tok}"},
        )
        assert bad_get.headers.get("access-control-allow-origin") is None


def test_openapi_docs_disabled_in_prod_by_default_and_overridable(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _setup_prod_env(monkeypatch, tmp_path / "docs_prod.db")
    monkeypatch.delenv("NEXUS_ENABLE_API_DOCS", raising=False)

    with TestClient(create_app()) as client:
        for path in ("/docs", "/redoc", "/openapi.json"):
            res = client.get(path)
            assert res.status_code == 404

    # Explicit internal override re-enables documentation endpoints intentionally
    monkeypatch.setenv("NEXUS_ENABLE_API_DOCS", "true")
    with TestClient(create_app()) as client_override:
        assert client_override.get("/docs").status_code == 200
        assert client_override.get("/redoc").status_code == 200
        assert client_override.get("/openapi.json").status_code == 200


def test_sanitized_global_error_handling_and_correlation_ids(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    _setup_prod_env(monkeypatch, tmp_path / "errors.db")
    caplog.set_level(logging.ERROR, logger="nexus.app")

    app = create_app()

    # Register an internal-fault test route inside this isolated TestClient instance only
    @app.get("/api/v1/_test-internal-crash")
    def _boom() -> dict[str, str]:
        raise RuntimeError(
            "SQLite internal /Users/secret/path SELECT password_hash FROM users WHERE token='secret-jwt'"
        )

    with TestClient(app, raise_server_exceptions=False) as client:
        # 1. Unexpected exception returns generic HTTP 500 with correlation ID and zero leak
        crash_res = client.get(
            "/api/v1/_test-internal-crash",
            headers={"X-Request-ID": "trace-prod-crash-01", "Origin": TRUSTED_ORIGIN},
        )
        assert crash_res.status_code == 500
        assert crash_res.headers.get("X-Request-ID") == "trace-prod-crash-01"
        assert crash_res.headers.get("access-control-allow-origin") == TRUSTED_ORIGIN
        crash_body = crash_res.json()
        assert crash_body == {
            "detail": "An unexpected internal error occurred.",
            "error_code": "INTERNAL_SERVER_ERROR",
            "request_id": "trace-prod-crash-01",
        }
        assert "Traceback" not in crash_res.text
        assert "/Users/" not in crash_res.text
        assert "password_hash" not in crash_res.text
        assert "SELECT" not in crash_res.text

        # Server-side logger recorded the exception WITH matching correlation ID
        assert any(
            getattr(rec, "request_id", None) == "trace-prod-crash-01"
            and "Unhandled exception" in rec.getMessage()
            for rec in caplog.records
        )

        # 2. Malformed incoming X-Request-ID is replaced cleanly; valid 422 omits secret password input
        bad_login_schema = client.post(
            "/api/v1/auth/login",
            headers={"X-Request-ID": "bad\nheader <script>"},
            json={"email": "not-an-email", "password": "MyUltraSecretPassword!99"},
        )
        assert bad_login_schema.status_code == 422
        gen_req_id = bad_login_schema.headers.get("X-Request-ID", "")
        assert gen_req_id.startswith("req-")
        val_body = bad_login_schema.json()
        assert val_body["error_code"] == "VALIDATION_ERROR"
        assert val_body["request_id"] == gen_req_id
        assert "MyUltraSecretPassword" not in bad_login_schema.text


def test_structured_security_audit_logs_and_no_secret_leakage(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    _setup_prod_env(monkeypatch, tmp_path / "audit_logs.db")
    monkeypatch.setenv("NEXUS_RATE_LIMIT_LOGIN_MAX", "3")
    caplog.set_level(logging.INFO, logger="nexus.security.audit")

    with TestClient(create_app()) as client:
        # 1. Failed login -> auth.login.failure audit event
        assert (
            client.post(
                "/api/v1/auth/login",
                headers={"X-Request-ID": "audit-req-1"},
                json={"email": ADMIN_EMAIL, "password": "BadPassword!1"},
            ).status_code
            == 401
        )

        # 2. Successful login -> auth.login.success audit event
        admin_tok = _login(client, ADMIN_EMAIL, ADMIN_PASS)
        admin_h = {"Authorization": f"Bearer {admin_tok}", "X-Request-ID": "audit-req-2"}

        # 3. User create, membership assign, lifecycle update, password reset, self change, logout
        u_res = client.post(
            "/api/v1/auth/users",
            headers=admin_h,
            json={
                "email": "viewer-aud@nexus.test",
                "display_name": "Viewer Audit",
                "password": "ViewerAudit!2026",
                "role": "VIEWER",
            },
        )
        assert u_res.status_code == 201
        uid = u_res.json()["id"]

        assert (
            client.put(
                f"/api/v1/auth/workspaces/ws-enterprise-mesh/members/{uid}",
                headers=admin_h,
                json={"role": "VIEWER"},
            ).status_code
            == 200
        )

        v_tok = _login(client, "viewer-aud@nexus.test", "ViewerAudit!2026")
        v_h = {"Authorization": f"Bearer {v_tok}", "X-Request-ID": "audit-req-viewer"}

        # 4. Authorization failure (VIEWER attempting workspace write + ADMIN endpoint)
        assert (
            client.post(
                "/api/v1/workspaces/ws-enterprise-mesh/shadowleak/scan",
                headers=v_h,
            ).status_code
            == 403
        )
        assert client.get("/api/v1/auth/users", headers=v_h).status_code == 403

        # 5. Workspace mutations logged
        assert client.post("/api/v1/workspaces/ws-enterprise-mesh/analyze", headers=admin_h).status_code == 200
        assert (
            client.post(
                "/api/v1/workspaces/ws-enterprise-mesh/nodes/support-agent/quarantine",
                headers=admin_h,
                json={"isolated": True, "reason": "Audit test"},
            ).status_code
            == 200
        )
        assert client.post("/api/v1/workspaces/ws-enterprise-mesh/shadowleak/scan", headers=admin_h).status_code == 200
        assert client.post("/api/v1/workspaces/ws-enterprise-mesh/whatif/run", headers=admin_h, json={}).status_code == 200
        assert client.delete("/api/v1/workspaces/ws-enterprise-mesh/whatif/active", headers=admin_h).status_code == 200

        # 6. Account lifecycle + password reset + self change + logout
        assert (
            client.patch(
                f"/api/v1/auth/users/{uid}",
                headers=admin_h,
                json={"is_active": False},
            ).status_code
            == 200
        )
        assert (
            client.post(
                f"/api/v1/auth/users/{uid}/reset-password",
                headers=admin_h,
                json={"new_password": "ResetAuditPass!2026"},
            ).status_code
            == 200
        )
        assert client.post("/api/v1/auth/logout", headers=admin_h).status_code == 200

        # 7. Rate limit rejection (4th login attempt from same client IP hits 429; 3 hits already used above)
        assert (
            client.post(
                "/api/v1/auth/login",
                json={"email": ADMIN_EMAIL, "password": ADMIN_PASS},
            ).status_code
            == 429
        )

    # Validate structured JSON formatting and required fields on captured security audit records
    formatter = JsonStructuredFormatter()
    audit_events: list[dict[str, object]] = []
    for rec in caplog.records:
        if rec.name == "nexus.security.audit":
            parsed = json.loads(formatter.format(rec))
            assert parsed["log_channel"] == "security_audit"
            assert "timestamp" in parsed and "event_type" in parsed
            assert "request_id" in parsed and "outcome" in parsed and "actor_id" in parsed
            audit_events.append(parsed)

    event_types = {str(e["event_type"]) for e in audit_events}
    for expected_evt in (
        "auth.login.failure",
        "auth.login.success",
        "auth.user.created",
        "auth.membership.assigned",
        "authz.workspace_write.denied",
        "authz.admin.denied",
        "workspace.analyze",
        "workspace.node_quarantine",
        "workspace.shadowleak_scan",
        "workspace.whatif_run",
        "workspace.whatif_cleared",
        "auth.user.lifecycle_updated",
        "auth.password.admin_reset",
        "auth.logout",
        "rate_limit.rejected",
    ):
        assert expected_evt in event_types, f"Missing expected audit event: {expected_evt}"

    serialized_all = json.dumps(audit_events)
    for forbidden in (ADMIN_PASS, "BadPassword!1", "ViewerAudit!2026", "ResetAuditPass!2026", ADMIN_EMAIL, "viewer-aud@nexus.test", admin_tok, v_tok):
        assert forbidden not in serialized_all
