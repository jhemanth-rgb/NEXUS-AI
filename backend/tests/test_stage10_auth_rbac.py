"""Stage 10B.1 Authentication, Argon2id Hashing, Session Revocation, and Workspace RBAC Tests."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from pathlib import Path

import jwt
import pytest
from fastapi.testclient import TestClient

from app.core.config import WORKSPACE_SEED_CATALOG, settings
from app.db.auth_repository import UserRepository
from app.db.bootstrap import main as bootstrap_cli_main
from app.db.database import connection_scope
from app.db.repositories import WorkspaceRepository
from app.db.seed import initialize_and_seed_database
from app.main import create_app

TEST_SECRET = "stage10-rbac-super-secret-signing-key-32bytes+"
ADMIN_EMAIL = "sec-admin@nexus.test"
ADMIN_PASS = "AdminStrong!2026"
OWNER_EMAIL = "mesh-owner@nexus.test"
OWNER_PASS = "OwnerStrong!2026"
VIEWER_EMAIL = "finops-viewer@nexus.test"
VIEWER_PASS = "ViewerStrong!2026"


def _configure_auth_env(monkeypatch: pytest.MonkeyPatch, db_file: Path) -> None:
    monkeypatch.setenv("NEXUS_ENV", "production")
    monkeypatch.setenv("NEXUS_DB_PATH", str(db_file))
    monkeypatch.setenv("NEXUS_AUTH_SECRET", TEST_SECRET)
    monkeypatch.setenv("NEXUS_CORS_ORIGINS", "https://nexus.internal.example")
    monkeypatch.setenv("NEXUS_BOOTSTRAP_ADMIN_EMAIL", ADMIN_EMAIL)
    monkeypatch.setenv("NEXUS_BOOTSTRAP_ADMIN_PASSWORD", ADMIN_PASS)


def _login(client: TestClient, email: str, password: str) -> str:
    res = client.post("/api/v1/auth/login", json={"email": email, "password": password})
    assert res.status_code == 200
    body = res.json()
    assert "password_hash" not in body["user"]
    return str(body["access_token"])


def test_production_mode_fails_closed_without_auth_secret(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.delenv("NEXUS_AUTH_SECRET", raising=False)
    monkeypatch.setenv("NEXUS_ENV", "production")
    monkeypatch.setenv("NEXUS_DB_PATH", str(tmp_path / "fail_closed.db"))
    with pytest.raises(RuntimeError, match="NEXUS_AUTH_SECRET"):
        with TestClient(create_app()):
            pass


def test_explicit_dev_mode_generates_ephemeral_secret_and_still_enforces_auth(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.delenv("NEXUS_AUTH_SECRET", raising=False)
    monkeypatch.setenv("NEXUS_ENV", "development")
    monkeypatch.setenv("NEXUS_DB_PATH", str(tmp_path / "dev_mode.db"))
    monkeypatch.delenv("NEXUS_BOOTSTRAP_ADMIN_EMAIL", raising=False)
    monkeypatch.delenv("NEXUS_BOOTSTRAP_ADMIN_PASSWORD", raising=False)

    settings._ephemeral_dev_secret = None
    with TestClient(create_app()) as client:
        assert client.get("/api/v1/health").status_code == 200
        # Zero default publicly accessible admin account and zero auth bypass in dev mode
        assert client.get("/api/v1/workspaces").status_code == 401
        assert (
            client.post(
                "/api/v1/auth/login",
                json={"email": "admin@nexus.local", "password": "admin"},
            ).status_code
            == 401
        )


def test_authentication_lifecycle_hash_logout_and_invalid_tokens(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    db_file = tmp_path / "auth_lifecycle.db"
    _configure_auth_env(monkeypatch, db_file)

    with TestClient(create_app()) as client:
        # 1. Missing auth rejected with 401 across endpoints
        for method, url in [
            ("GET", "/api/v1/auth/me"),
            ("GET", "/api/v1/workspaces"),
            ("GET", "/api/v1/workspaces/ws-enterprise-mesh/overview"),
            ("GET", "/api/v1/architectures/sample"),
            ("POST", "/api/v1/workspaces/ws-enterprise-mesh/shadowleak/scan"),
            ("POST", "/api/v1/workspaces/ws-enterprise-mesh/whatif/run"),
            ("POST", "/api/v1/workspaces/ws-enterprise-mesh/nodes/support-agent/quarantine"),
        ]:
            res = client.request(method, url)
            assert res.status_code == 401, f"Expected 401 for unauthenticated {method} {url}"

        # 2. Invalid credentials rejected with 401
        bad_login = client.post(
            "/api/v1/auth/login",
            json={"email": ADMIN_EMAIL, "password": "WrongPassword!999"},
        )
        assert bad_login.status_code == 401

        # 3. Successful login returns JWT + Argon2id hash stored in SQLite
        token = _login(client, ADMIN_EMAIL, ADMIN_PASS)
        me_res = client.get("/api/v1/auth/me", headers={"Authorization": f"Bearer {token}"})
        assert me_res.status_code == 200
        me = me_res.json()
        assert me["email"] == ADMIN_EMAIL
        assert me["role"] == "ADMIN"
        assert set(me["workspace_roles"].keys()) == {s.id for s in WORKSPACE_SEED_CATALOG}

        with connection_scope(db_file) as conn:
            stored = UserRepository.get_by_email(conn, ADMIN_EMAIL)
            assert stored is not None
            assert stored.password_hash.startswith("$argon2id$")

        # 4. Tampered & expired JWT tokens rejected with 401
        assert (
            client.get(
                "/api/v1/auth/me",
                headers={"Authorization": "Bearer invalid.jwt.token"},
            ).status_code
            == 401
        )
        expired_jwt = jwt.encode(
            {
                "sub": me["id"],
                "jti": me["session_jti"],
                "exp": int((datetime.now(UTC) - timedelta(minutes=5)).timestamp()),
            },
            TEST_SECRET,
            algorithm="HS256",
        )
        assert (
            client.get(
                "/api/v1/auth/me",
                headers={"Authorization": f"Bearer {expired_jwt}"},
            ).status_code
            == 401
        )

        # 5. Logout invalidates token server-side immediately
        logout_res = client.post(
            "/api/v1/auth/logout",
            headers={"Authorization": f"Bearer {token}"},
        )
        assert logout_res.status_code == 200
        assert logout_res.json()["logged_out"] is True
        assert (
            client.get(
                "/api/v1/auth/me",
                headers={"Authorization": f"Bearer {token}"},
            ).status_code
            == 401
        )


def test_rbac_admin_owner_viewer_and_cross_workspace_isolation(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    db_file = tmp_path / "rbac_matrix.db"
    _configure_auth_env(monkeypatch, db_file)

    with TestClient(create_app()) as client:
        admin_token = _login(client, ADMIN_EMAIL, ADMIN_PASS)
        admin_h = {"Authorization": f"Bearer {admin_token}"}

        # Create OWNER (for ws-enterprise-mesh only) and VIEWER (for ws-finops-swarm only)
        owner_res = client.post(
            "/api/v1/auth/users",
            headers=admin_h,
            json={
                "email": OWNER_EMAIL,
                "display_name": "Mesh Owner",
                "password": OWNER_PASS,
                "role": "OWNER",
            },
        )
        assert owner_res.status_code == 201
        owner_id = owner_res.json()["id"]

        viewer_res = client.post(
            "/api/v1/auth/users",
            headers=admin_h,
            json={
                "email": VIEWER_EMAIL,
                "display_name": "FinOps Viewer",
                "password": VIEWER_PASS,
                "role": "VIEWER",
            },
        )
        assert viewer_res.status_code == 201
        viewer_id = viewer_res.json()["id"]

        assert (
            client.put(
                f"/api/v1/auth/workspaces/ws-enterprise-mesh/members/{owner_id}",
                headers=admin_h,
                json={"role": "OWNER"},
            ).status_code
            == 200
        )
        assert (
            client.put(
                f"/api/v1/auth/workspaces/ws-finops-swarm/members/{viewer_id}",
                headers=admin_h,
                json={"role": "VIEWER"},
            ).status_code
            == 200
        )

        # Public/non-admin user creation blocked (registration disabled)
        owner_token = _login(client, OWNER_EMAIL, OWNER_PASS)
        viewer_token = _login(client, VIEWER_EMAIL, VIEWER_PASS)
        owner_h = {"Authorization": f"Bearer {owner_token}"}
        viewer_h = {"Authorization": f"Bearer {viewer_token}"}

        assert (
            client.post(
                "/api/v1/auth/users",
                headers=owner_h,
                json={
                    "email": "rogue@nexus.test",
                    "display_name": "Rogue",
                    "password": "StrongPass!2026",
                    "role": "ADMIN",
                },
            ).status_code
            == 403
        )
        assert client.get("/api/v1/auth/users", headers=viewer_h).status_code == 403

        # Workspace list scoped by membership
        assert len(client.get("/api/v1/workspaces", headers=admin_h).json()["workspaces"]) == 3
        owner_ws = client.get("/api/v1/workspaces", headers=owner_h).json()["workspaces"]
        viewer_ws = client.get("/api/v1/workspaces", headers=viewer_h).json()["workspaces"]
        assert [w["id"] for w in owner_ws] == ["ws-enterprise-mesh"]
        assert [w["id"] for w in viewer_ws] == ["ws-finops-swarm"]

        # Cross-workspace URL probing strictly denied (403)
        for ws_forbidden in ("ws-finops-swarm", "ws-support-rag", "ws-nonexistent"):
            assert client.get(f"/api/v1/workspaces/{ws_forbidden}/overview", headers=owner_h).status_code == 403
            assert (
                client.post(f"/api/v1/workspaces/{ws_forbidden}/shadowleak/scan", headers=owner_h).status_code
                == 403
            )

        assert client.get("/api/v1/workspaces/ws-enterprise-mesh/overview", headers=viewer_h).status_code == 403

        # OWNER can read AND perform analytical/mutating operations on assigned workspace
        assert client.get("/api/v1/workspaces/ws-enterprise-mesh/overview", headers=owner_h).status_code == 200
        q_res = client.post(
            "/api/v1/workspaces/ws-enterprise-mesh/nodes/support-agent/quarantine",
            headers=owner_h,
            json={"isolated": True, "reason": "Owner isolation check"},
        )
        assert q_res.status_code == 200
        assert q_res.json()["quarantined_node_ids"] == ["support-agent"]
        assert (
            client.post(
                "/api/v1/workspaces/ws-enterprise-mesh/nodes/support-agent/quarantine",
                headers=owner_h,
                json={"isolated": False, "reason": "Release"},
            ).status_code
            == 200
        )
        assert (
            client.post("/api/v1/workspaces/ws-enterprise-mesh/shadowleak/scan", headers=owner_h).status_code
            == 200
        )
        sim_res = client.post(
            "/api/v1/workspaces/ws-enterprise-mesh/whatif/run",
            headers=owner_h,
            json={},
        )
        assert sim_res.status_code == 200
        assert (
            client.delete("/api/v1/workspaces/ws-enterprise-mesh/whatif/active", headers=owner_h).status_code
            == 200
        )

        # VIEWER can read assigned workspace (200) but gets 403 on ALL state-changing operations
        assert client.get("/api/v1/workspaces/ws-finops-swarm/overview", headers=viewer_h).status_code == 200
        assert client.get("/api/v1/workspaces/ws-finops-swarm/shadowleak", headers=viewer_h).status_code == 200
        assert client.get("/api/v1/workspaces/ws-finops-swarm/whatif/scenarios", headers=viewer_h).status_code == 200

        finops_inc = client.get(
            "/api/v1/workspaces/ws-finops-swarm/incidents", headers=viewer_h
        ).json()["incidents"][0]["id"]

        for method, url, payload in [
            ("POST", "/api/v1/workspaces/ws-finops-swarm/analyze", None),
            ("POST", "/api/v1/workspaces/ws-finops-swarm/nodes/erp-connector/quarantine", {"isolated": True, "reason": "Denied"}),
            ("PATCH", "/api/v1/workspaces/ws-finops-swarm/defense-layers/tool-permissions", {"policy_note": "Denied"}),
            ("POST", "/api/v1/workspaces/ws-finops-swarm/telemetry/events", {"category": "prompt_injection", "blocked": True}),
            ("PATCH", f"/api/v1/workspaces/ws-finops-swarm/incidents/{finops_inc}", {"status": "MITIGATED"}),
            ("POST", "/api/v1/workspaces/ws-finops-swarm/shadowleak/scan", None),
            ("POST", "/api/v1/workspaces/ws-finops-swarm/whatif/run", {}),
            ("DELETE", "/api/v1/workspaces/ws-finops-swarm/whatif/active", None),
        ]:
            denied = client.request(method, url, headers=viewer_h, json=payload)
            assert denied.status_code == 403, f"Expected 403 for VIEWER {method} {url}"

        # ADMIN preserves unrestricted access across all workspaces
        assert (
            client.post("/api/v1/workspaces/ws-support-rag/shadowleak/scan", headers=admin_h).status_code
            == 200
        )


def test_existing_seeded_workspaces_preserved_across_auth_migration_and_bootstrap(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    db_file = tmp_path / "seeded_preserved.db"
    initialize_and_seed_database(db_file)

    with connection_scope(db_file) as conn:
        before_names = {w.id: w.architecture.model_dump() for w in WorkspaceRepository.list_workspaces(conn)}
        assert set(before_names.keys()) == {s.id for s in WORKSPACE_SEED_CATALOG}

    monkeypatch.setenv("NEXUS_BOOTSTRAP_ADMIN_EMAIL", ADMIN_EMAIL)
    monkeypatch.setenv("NEXUS_BOOTSTRAP_ADMIN_PASSWORD", ADMIN_PASS)
    exit_code = bootstrap_cli_main(["--db", str(db_file)])
    assert exit_code == 0

    with connection_scope(db_file) as conn:
        after_names = {w.id: w.architecture.model_dump() for w in WorkspaceRepository.list_workspaces(conn)}
        assert before_names == after_names
        admin = UserRepository.get_by_email(conn, ADMIN_EMAIL)
        assert admin is not None and admin.role == "ADMIN"
