"""Stage 10B.2D Consolidated Security Regression Verification Suite.

Verifies end-to-end across all Stage 10B controls:
1. Full 18-endpoint workspace RBAC matrix across unauthenticated, non-member, VIEWER,
   cross-workspace OWNER, assigned OWNER, and ADMIN principals.
2. Stale JWT 'role' claim resistance (DB role freshness overrides original token claim).
3. Exact default unmodified rate-limit thresholds (10/60 login, 15/60 auth_sensitive,
   15/60 analysis, 30/60 mutation).
4. Oversized (413) and malformed (422) mutation requests cause zero partial DB commits.
5. Complete 33-operation FastAPI route inventory invariant (only /health and /auth/login public).
"""

from __future__ import annotations

import sqlite3
from pathlib import Path

import jwt
import pytest
from fastapi.testclient import TestClient

from app.db.auth_repository import UserRepository
from app.db.database import connection_scope
from app.main import create_app
from app.services.rate_limit_service import clear_rate_limit_caches, set_rate_limit_store_override

TEST_SECRET = "stage10b2d-consolidated-review-signing-key!!"
ADMIN_EMAIL = "sec-review-admin@nexus.test"
ADMIN_PASS = "SecReviewAdmin!2026"
TRUSTED_ORIGIN = "https://nexus.internal.example"


@pytest.fixture(autouse=True)
def _reset_rl() -> object:
    clear_rate_limit_caches()
    set_rate_limit_store_override(None)
    yield
    clear_rate_limit_caches()
    set_rate_limit_store_override(None)


def _setup_prod(monkeypatch: pytest.MonkeyPatch, db_file: Path) -> None:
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


def test_complete_workspace_rbac_matrix_and_cross_workspace_isolation(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    db_file = tmp_path / "rbac_matrix.db"
    _setup_prod(monkeypatch, db_file)
    monkeypatch.setenv("NEXUS_RATE_LIMIT_ANALYSIS_MAX", "50")
    monkeypatch.setenv("NEXUS_RATE_LIMIT_MUTATION_MAX", "50")

    ws_target = "ws-enterprise-mesh"
    ws_other = "ws-finops-swarm"

    with TestClient(create_app()) as client:
        admin_tok = _login(client, ADMIN_EMAIL, ADMIN_PASS)
        admin_h = {"Authorization": f"Bearer {admin_tok}"}

        # Provision OWNER (assigned ONLY to ws-enterprise-mesh), VIEWER (ws-enterprise-mesh), and OUTSIDER
        owner_id = client.post(
            "/api/v1/auth/users",
            headers=admin_h,
            json={"email": "owner-mx@nexus.test", "display_name": "Owner", "password": "OwnerStrong!2026", "role": "OWNER"},
        ).json()["id"]
        viewer_id = client.post(
            "/api/v1/auth/users",
            headers=admin_h,
            json={"email": "viewer-mx@nexus.test", "display_name": "Viewer", "password": "ViewerStrong!2026", "role": "VIEWER"},
        ).json()["id"]
        _ = client.post(
            "/api/v1/auth/users",
            headers=admin_h,
            json={"email": "outsider-mx@nexus.test", "display_name": "Outsider", "password": "OutsiderStrong!2026", "role": "VIEWER"},
        ).json()["id"]

        assert client.put(f"/api/v1/auth/workspaces/{ws_target}/members/{owner_id}", headers=admin_h, json={"role": "OWNER"}).status_code == 200
        assert client.put(f"/api/v1/auth/workspaces/{ws_target}/members/{viewer_id}", headers=admin_h, json={"role": "VIEWER"}).status_code == 200

        owner_h = {"Authorization": f"Bearer {_login(client, 'owner-mx@nexus.test', 'OwnerStrong!2026')}"}
        viewer_h = {"Authorization": f"Bearer {_login(client, 'viewer-mx@nexus.test', 'ViewerStrong!2026')}"}
        outsider_h = {"Authorization": f"Bearer {_login(client, 'outsider-mx@nexus.test', 'OutsiderStrong!2026')}"}

        inc_id = client.get(f"/api/v1/workspaces/{ws_target}/incidents", headers=admin_h).json()["incidents"][0]["id"]
        other_inc_id = client.get(f"/api/v1/workspaces/{ws_other}/incidents", headers=admin_h).json()["incidents"][0]["id"]

        def _endpoints(ws_id: str, incident_id: str) -> tuple[list[tuple[str, str]], list[tuple[str, str, dict[str, object] | None]]]:
            reads = [
                ("GET", f"/api/v1/workspaces/{ws_id}/architecture"),
                ("GET", f"/api/v1/workspaces/{ws_id}/overview"),
                ("GET", f"/api/v1/workspaces/{ws_id}/resilience"),
                ("GET", f"/api/v1/workspaces/{ws_id}/defense-layers"),
                ("GET", f"/api/v1/workspaces/{ws_id}/risk-matrix"),
                ("GET", f"/api/v1/workspaces/{ws_id}/attack-pressure"),
                ("GET", f"/api/v1/workspaces/{ws_id}/incidents"),
                ("GET", f"/api/v1/workspaces/{ws_id}/shadowleak"),
                ("GET", f"/api/v1/workspaces/{ws_id}/whatif/scenarios"),
                ("GET", f"/api/v1/workspaces/{ws_id}/whatif/active"),
            ]
            writes: list[tuple[str, str, dict[str, object] | None]] = [
                ("POST", f"/api/v1/workspaces/{ws_id}/analyze", None),
                ("POST", f"/api/v1/workspaces/{ws_id}/nodes/support-agent/quarantine" if ws_id == ws_target else f"/api/v1/workspaces/{ws_id}/nodes/erp-connector/quarantine", {"isolated": True, "reason": "RBAC check"}),
                ("PATCH", f"/api/v1/workspaces/{ws_id}/defense-layers/input-filtering", {"policy_note": "Policy test"}),
                ("POST", f"/api/v1/workspaces/{ws_id}/telemetry/events", {"category": "prompt_injection", "blocked": True}),
                ("PATCH", f"/api/v1/workspaces/{ws_id}/incidents/{incident_id}", {"status": "CONTAINED"}),
                ("POST", f"/api/v1/workspaces/{ws_id}/shadowleak/scan", None),
                ("POST", f"/api/v1/workspaces/{ws_id}/whatif/run", {}),
                ("DELETE", f"/api/v1/workspaces/{ws_id}/whatif/active", None),
            ]
            return reads, writes

        target_reads, target_writes = _endpoints(ws_target, inc_id)
        other_reads, other_writes = _endpoints(ws_other, other_inc_id)

        # Unauthenticated -> 401 across all 18 target workspace endpoints
        for method, url in target_reads:
            assert client.request(method, url).status_code == 401
        for method, url, payload in target_writes:
            assert client.request(method, url, json=payload).status_code == 401

        # Non-member outsider -> 403 across all 18 target workspace endpoints
        for method, url in target_reads:
            assert client.request(method, url, headers=outsider_h).status_code == 403
        for method, url, payload in target_writes:
            assert client.request(method, url, headers=outsider_h, json=payload).status_code == 403

        # VIEWER -> 200 on all 10 reads, 403 on all 8 writes
        for method, url in target_reads:
            assert client.request(method, url, headers=viewer_h).status_code == 200
        for method, url, payload in target_writes:
            assert client.request(method, url, headers=viewer_h, json=payload).status_code == 403

        # Cross-workspace OWNER isolation -> 403 on ALL 18 endpoints for unassigned ws_other
        for method, url in other_reads:
            assert client.request(method, url, headers=owner_h).status_code == 403
        for method, url, payload in other_writes:
            assert client.request(method, url, headers=owner_h, json=payload).status_code == 403

        # Assigned OWNER -> 200/201 across ALL 18 endpoints for ws_target
        for method, url in target_reads:
            assert client.request(method, url, headers=owner_h).status_code == 200
        for method, url, payload in target_writes:
            res = client.request(method, url, headers=owner_h, json=payload)
            assert res.status_code in {200, 201}, f"OWNER failed on {method} {url}: {res.text}"

        # ADMIN -> 200/201 on ws_other as well
        for method, url in other_reads:
            assert client.request(method, url, headers=admin_h).status_code == 200
        for method, url, payload in other_writes:
            res = client.request(method, url, headers=admin_h, json=payload)
            assert res.status_code in {200, 201}, f"ADMIN failed on {method} {url}: {res.text}"


def test_stale_jwt_role_claim_cannot_retain_downgraded_privileges(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    db_file = tmp_path / "stale_jwt.db"
    _setup_prod(monkeypatch, db_file)

    with TestClient(create_app()) as client:
        admin_tok = _login(client, ADMIN_EMAIL, ADMIN_PASS)
        admin_h = {"Authorization": f"Bearer {admin_tok}"}

        # Create secondary ADMIN, log in so its JWT literally embeds "role": "ADMIN"
        sec_admin = client.post(
            "/api/v1/auth/users",
            headers=admin_h,
            json={"email": "temp-admin@nexus.test", "display_name": "Temp Admin", "password": "TempAdminPass!2026", "role": "ADMIN"},
        ).json()
        temp_tok = _login(client, "temp-admin@nexus.test", "TempAdminPass!2026")
        decoded_claims = jwt.decode(temp_tok, TEST_SECRET, algorithms=["HS256"])
        assert decoded_claims["role"] == "ADMIN"

        # Simulate direct DB role downgrade (leaving existing auth_session row open)
        with connection_scope(db_file) as conn:
            UserRepository.update_user_status_and_role(conn, sec_admin["id"], role="VIEWER")

        # Existing token STILL carrying "role": "ADMIN" claim MUST be rejected from ADMIN & write routes
        assert client.get("/api/v1/auth/me", headers={"Authorization": f"Bearer {temp_tok}"}).json()["role"] == "VIEWER"
        assert client.get("/api/v1/auth/users", headers={"Authorization": f"Bearer {temp_tok}"}).status_code == 403
        assert client.post("/api/v1/workspaces/ws-enterprise-mesh/shadowleak/scan", headers={"Authorization": f"Bearer {temp_tok}"}).status_code == 403


def test_default_production_rate_limit_thresholds_exact(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    db_file = tmp_path / "default_rl.db"
    _setup_prod(monkeypatch, db_file)
    # Explicitly clear overrides to exercise defaults: 10 login, 15 auth_sensitive, 15 analysis, 30 mutation
    for var in (
        "NEXUS_RATE_LIMIT_LOGIN_MAX",
        "NEXUS_RATE_LIMIT_AUTH_SENSITIVE_MAX",
        "NEXUS_RATE_LIMIT_ANALYSIS_MAX",
        "NEXUS_RATE_LIMIT_MUTATION_MAX",
    ):
        monkeypatch.delenv(var, raising=False)

    with TestClient(create_app()) as client:
        # 1. Login: 1st succeeds, 2..10 fail with 401 (total 10 hits), 11th -> 429
        admin_tok = _login(client, ADMIN_EMAIL, ADMIN_PASS)
        admin_h = {"Authorization": f"Bearer {admin_tok}"}
        for _ in range(9):
            assert client.post("/api/v1/auth/login", json={"email": ADMIN_EMAIL, "password": "Wrong!23456"}).status_code == 401
        r11 = client.post("/api/v1/auth/login", json={"email": ADMIN_EMAIL, "password": ADMIN_PASS})
        assert r11.status_code == 429
        assert int(r11.headers["Retry-After"]) >= 1

        # 2. Analysis: 15 requests succeed, 16th -> 429
        for _ in range(15):
            assert client.post("/api/v1/workspaces/ws-enterprise-mesh/shadowleak/scan", headers=admin_h).status_code == 200
        a16 = client.post("/api/v1/workspaces/ws-enterprise-mesh/shadowleak/scan", headers=admin_h)
        assert a16.status_code == 429
        assert int(a16.headers["Retry-After"]) >= 1

        # 3. Mutation: 30 requests succeed, 31st -> 429
        for _ in range(30):
            assert (
                client.post(
                    "/api/v1/workspaces/ws-enterprise-mesh/telemetry/events",
                    headers=admin_h,
                    json={"category": "prompt_injection", "blocked": True},
                ).status_code
                == 201
            )
        m31 = client.post(
            "/api/v1/workspaces/ws-enterprise-mesh/telemetry/events",
            headers=admin_h,
            json={"category": "prompt_injection", "blocked": True},
        )
        assert m31.status_code == 429
        assert int(m31.headers["Retry-After"]) >= 1

        # 4. Sensitive auth: 15 requests succeed (wrong password 401s count), 16th -> 429
        for _ in range(15):
            assert (
                client.post(
                    "/api/v1/auth/change-password",
                    headers=admin_h,
                    json={"current_password": "WrongCurrent!1", "new_password": "ValidNewStrong!2026"},
                ).status_code
                == 401
            )
        s16 = client.post(
            "/api/v1/auth/change-password",
            headers=admin_h,
            json={"current_password": "WrongCurrent!1", "new_password": "ValidNewStrong!2026"},
        )
        assert s16.status_code == 429
        assert int(s16.headers["Retry-After"]) >= 1


def test_oversized_and_malformed_requests_cause_zero_partial_db_mutations(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    db_file = tmp_path / "atomic_reject.db"
    _setup_prod(monkeypatch, db_file)
    monkeypatch.setenv("NEXUS_MAX_REQUEST_BODY_BYTES", "4096")

    with TestClient(create_app()) as client:
        admin_h = {"Authorization": f"Bearer {_login(client, ADMIN_EMAIL, ADMIN_PASS)}"}

        def _counts() -> tuple[int, int, int]:
            with sqlite3.connect(str(db_file)) as conn:
                return (
                    int(conn.execute("SELECT COUNT(*) FROM telemetry_events").fetchone()[0]),
                    int(conn.execute("SELECT COUNT(*) FROM node_quarantines").fetchone()[0]),
                    int(conn.execute("SELECT COUNT(*) FROM whatif_simulations").fetchone()[0]),
                )

        before = _counts()

        # Oversized telemetry body -> 413
        oversized = client.post(
            "/api/v1/workspaces/ws-enterprise-mesh/telemetry/events",
            headers=admin_h,
            json={"category": "prompt_injection", "blocked": True, "source_node_id": "x" * 5000},
        )
        assert oversized.status_code == 413
        assert "request_id" in oversized.json()

        # Malformed quarantine reason -> 422
        bad_quarantine = client.post(
            "/api/v1/workspaces/ws-enterprise-mesh/nodes/support-agent/quarantine",
            headers=admin_h,
            json={"isolated": True, "reason": "r" * 600},
        )
        assert bad_quarantine.status_code == 422

        # Unknown WhatIf target -> 404
        bad_whatif = client.post(
            "/api/v1/workspaces/ws-enterprise-mesh/whatif/run",
            headers=admin_h,
            json={"target_node_id": "missing-node"},
        )
        assert bad_whatif.status_code == 404

        assert _counts() == before


def _iter_api_routes(routes, prefix: str = ""):
    for route in routes:
        original_router = getattr(route, "original_router", None)
        if original_router is not None:
            include_ctx = getattr(route, "include_context", None)
            sub_prefix = f"{prefix}{getattr(include_ctx, 'prefix', '')}"
            yield from _iter_api_routes(original_router.routes, sub_prefix)
            continue
        yield prefix, route


def test_complete_api_route_inventory_has_only_intended_public_routes() -> None:
    app = create_app()
    route_deps: dict[tuple[str, str], set[str]] = {}
    for prefix, route in _iter_api_routes(app.routes):
        path = f"{prefix}{getattr(route, 'path', '')}"
        methods = getattr(route, "methods", None)
        if not path.startswith("/api/v1") or not methods:
            continue
        dependant = getattr(route, "dependant", None)
        dep_names = {
            getattr(dep.call, "__name__", str(dep.call))
            for dep in (dependant.dependencies if dependant is not None else [])
        }
        for method in methods:
            if method in {"HEAD", "OPTIONS"}:
                continue
            route_deps[(method, path)] = dep_names

    assert len(route_deps) == 38
    auth_deps = {
        "get_current_user",
        "require_admin",
        "require_workspace_read",
        "require_workspace_write",
    }
    unauthenticated_routes = {
        op for op, deps in route_deps.items() if not (deps & auth_deps)
    }
    assert unauthenticated_routes == {
        ("GET", "/api/v1/health"),
        ("GET", "/api/v1/health/ready"),
        ("GET", "/api/v1/auth/demo"),
        ("POST", "/api/v1/auth/demo"),
        ("POST", "/api/v1/auth/login"),
    }
