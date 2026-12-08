"""Stage 10D.8 regression tests for bootstrap role guard and transient DB 503 handling."""

from __future__ import annotations

from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from app.db.auth_repository import UserRepository
from app.db.database import DatabaseUnavailableError, connection_scope, init_db
from app.main import create_app
from app.models.auth import CreateUserRequest
from app.services.auth_service import (
    AuthorizationError,
    bootstrap_admin_from_env,
    create_user_account,
)


def test_bootstrap_admin_from_env_rejects_non_admin_and_inactive_existing_accounts(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """bootstrap_admin_from_env must refuse granting workspace ownership to non-ADMIN or inactive users."""
    db_file = tmp_path / "bootstrap_guard.db"
    init_db(db_file)

    with connection_scope(db_file) as conn:
        viewer = create_user_account(
            conn,
            CreateUserRequest(
                email="viewer-user@nexus.test",
                display_name="Viewer User",
                password="ViewerUserPass!2026",
                role="VIEWER",
            ),
        )
        assert viewer.role == "VIEWER"

        inactive_admin = create_user_account(
            conn,
            CreateUserRequest(
                email="disabled-admin@nexus.test",
                display_name="Disabled Admin",
                password="DisabledAdminPass!2026",
                role="ADMIN",
            ),
        )
        UserRepository.update_user_status_and_role(conn, inactive_admin.id, is_active=False)

    monkeypatch.setenv("NEXUS_BOOTSTRAP_ADMIN_EMAIL", "viewer-user@nexus.test")
    monkeypatch.setenv("NEXUS_BOOTSTRAP_ADMIN_PASSWORD", "BootstrapAttempt!2026")
    with connection_scope(db_file) as conn:
        with pytest.raises(AuthorizationError):
            bootstrap_admin_from_env(conn)

    monkeypatch.setenv("NEXUS_BOOTSTRAP_ADMIN_EMAIL", "disabled-admin@nexus.test")
    with connection_scope(db_file) as conn:
        with pytest.raises(AuthorizationError):
            bootstrap_admin_from_env(conn)


def test_database_unavailable_maps_to_sanitized_503_instead_of_500(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Transient PostgreSQL pool/connection loss returns 503 Service Unavailable with Retry-After."""
    db_file = tmp_path / "db_503.db"
    monkeypatch.setenv("NEXUS_ENV", "production")
    monkeypatch.setenv("NEXUS_DB_PATH", str(db_file))
    monkeypatch.setenv("NEXUS_AUTH_SECRET", "stage10d8-test-secret-at-least-32-chars!")
    monkeypatch.setenv("NEXUS_CORS_ORIGINS", "https://nexus.internal.example")
    init_db(db_file)

    app = create_app()

    @app.get("/_test/db-unavailable")
    def _raise_db_unavailable() -> None:
        raise DatabaseUnavailableError("postgresql://nexus:leak-guard@pg:5432/app down")

    with TestClient(app, raise_server_exceptions=False) as client:
        resp = client.get("/_test/db-unavailable")
        assert resp.status_code == 503
        assert resp.headers.get("Retry-After") == "2"
        payload = resp.json()
        assert payload["error_code"] == "DATABASE_UNAVAILABLE"
        assert "leak-guard" not in resp.text
