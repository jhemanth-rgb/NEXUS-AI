"""Stage 11 Public Read-Only Recruiter Demo Mode Backend Tests.

Verifies feature flags (default-disabled), stateless short-lived DEMO tokens,
per-request feature enforcement, workspace isolation, strict read-only RBAC,
non-persisting WhatIf preview, IP-aware rate limiting, diagnostics/metrics
protection, and intact ADMIN/OWNER/VIEWER behavior without touching
backend/data/nexus.db or benchmark/results.json.
"""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from pathlib import Path

import jwt
import pytest
from fastapi.testclient import TestClient

from app.core.config import DEMO_WORKSPACE_IDS, WORKSPACE_SEED_CATALOG, settings
from app.db.database import connection_scope
from app.main import create_app
from app.services.rate_limit_service import clear_rate_limit_caches, set_rate_limit_store_override

TEST_SECRET = "stage11-demo-test-signing-key-at-least-32bytes+"
ADMIN_EMAIL = "demo-admin@nexus.test"
ADMIN_PASS = "DemoAdminStrong!2026"
OWNER_EMAIL = "demo-owner@nexus.test"
OWNER_PASS = "DemoOwnerStrong!2026"
VIEWER_EMAIL = "demo-viewer@nexus.test"
VIEWER_PASS = "DemoViewerStrong!2026"


@pytest.fixture(autouse=True)
def _reset_caches() -> object:
    clear_rate_limit_caches()
    set_rate_limit_store_override(None)
    yield
    clear_rate_limit_caches()
    set_rate_limit_store_override(None)


def _setup_env(
    monkeypatch: pytest.MonkeyPatch,
    db_file: Path,
    *,
    demo_enabled: bool = False,
) -> None:
    monkeypatch.setenv("NEXUS_ENV", "production")
    monkeypatch.setenv("NEXUS_DB_PATH", str(db_file))
    monkeypatch.setenv("NEXUS_AUTH_SECRET", TEST_SECRET)
    monkeypatch.setenv("NEXUS_CORS_ORIGINS", "https://nexus.internal.example")
    monkeypatch.setenv("NEXUS_BOOTSTRAP_ADMIN_EMAIL", ADMIN_EMAIL)
    monkeypatch.setenv("NEXUS_BOOTSTRAP_ADMIN_PASSWORD", ADMIN_PASS)
    if demo_enabled:
        monkeypatch.setenv("NEXUS_DEMO_ENABLED", "true")
    else:
        monkeypatch.delenv("NEXUS_DEMO_ENABLED", raising=False)


def _login(client: TestClient, email: str, password: str) -> str:
    res = client.post("/api/v1/auth/login", json={"email": email, "password": password})
    assert res.status_code == 200, res.text
    return str(res.json()["access_token"])


def test_demo_mode_disabled_by_default(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """When NEXUS_DEMO_ENABLED is unset, demo endpoints are disabled and ws-demo-* are not seeded."""
    db_file = tmp_path / "demo_disabled.db"
    _setup_env(monkeypatch, db_file, demo_enabled=False)

    assert settings.demo_enabled is False
    with TestClient(create_app()) as client:
        status_res = client.get("/api/v1/auth/demo")
        assert status_res.status_code == 200
        assert status_res.json()["enabled"] is False
        assert status_res.json()["workspace_ids"] == []

        issue_res = client.post("/api/v1/auth/demo")
        assert issue_res.status_code == 403

        # Standard workspaces only seeded; ws-demo-* absent
        admin_tok = _login(client, ADMIN_EMAIL, ADMIN_PASS)
        ws_res = client.get(
            "/api/v1/workspaces",
            headers={"Authorization": f"Bearer {admin_tok}"},
        )
        assert ws_res.status_code == 200
        ids = {w["id"] for w in ws_res.json()["workspaces"]}
        assert ids == {s.id for s in WORKSPACE_SEED_CATALOG}
        assert not (ids & DEMO_WORKSPACE_IDS)


def test_demo_token_stateless_validation_expiry_and_toggle_revocation(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Demo tokens leave users/auth_sessions clean, expire, and fail immediately when toggled off."""
    db_file = tmp_path / "demo_tokens.db"
    _setup_env(monkeypatch, db_file, demo_enabled=True)
    monkeypatch.setenv("NEXUS_DEMO_TOKEN_TTL_MINUTES", "5")

    with TestClient(create_app()) as client:
        status_res = client.get("/api/v1/auth/demo")
        assert status_res.status_code == 200
        assert status_res.json()["enabled"] is True
        assert set(status_res.json()["workspace_ids"]) == DEMO_WORKSPACE_IDS
        assert status_res.json()["token_ttl_minutes"] == 5

        demo_res = client.post("/api/v1/auth/demo")
        assert demo_res.status_code == 200
        body = demo_res.json()
        assert body["expires_in_seconds"] == 300
        assert body["user"]["role"] == "DEMO"
        assert body["user"]["id"] == "demo-principal"
        assert set(body["user"]["workspace_roles"].keys()) == DEMO_WORKSPACE_IDS
        assert all(v == "VIEWER" for v in body["user"]["workspace_roles"].values())
        demo_tok = body["access_token"]

        # Verify stateless: no demo user row and no demo session row created in SQLite.
        with connection_scope(db_file) as conn:
            u_cnt = conn.execute(
                "SELECT COUNT(*) AS cnt FROM users WHERE role = 'DEMO' OR id = 'demo-principal'"
            ).fetchone()["cnt"]
            s_cnt = conn.execute(
                "SELECT COUNT(*) AS cnt FROM auth_sessions WHERE jti LIKE 'demo-%'"
            ).fetchone()["cnt"]
            assert u_cnt == 0
            assert s_cnt == 0

        # Active demo token works on /auth/me
        me_res = client.get("/api/v1/auth/me", headers={"Authorization": f"Bearer {demo_tok}"})
        assert me_res.status_code == 200
        assert me_res.json()["role"] == "DEMO"

        # Disabling NEXUS_DEMO_ENABLED immediately invalidates existing demo tokens!
        monkeypatch.setenv("NEXUS_DEMO_ENABLED", "false")
        revoked_res = client.get("/api/v1/auth/me", headers={"Authorization": f"Bearer {demo_tok}"})
        assert revoked_res.status_code == 401
        ws_revoked = client.get(
            "/api/v1/workspaces/ws-demo-enterprise-mesh/overview",
            headers={"Authorization": f"Bearer {demo_tok}"},
        )
        assert ws_revoked.status_code == 401
        monkeypatch.setenv("NEXUS_DEMO_ENABLED", "true")

        # Expired demo token is rejected cleanly.
        now_dt = datetime.now(UTC)
        expired_demo = jwt.encode(
            {
                "sub": "demo-principal",
                "jti": "demo-expired",
                "role": "DEMO",
                "token_use": "demo",
                "iat": int((now_dt - timedelta(minutes=20)).timestamp()),
                "exp": int((now_dt - timedelta(minutes=1)).timestamp()),
            },
            TEST_SECRET,
            algorithm="HS256",
            headers={"kid": settings.auth_key_id},
        )
        assert (
            client.get(
                "/api/v1/auth/me",
                headers={"Authorization": f"Bearer {expired_demo}"},
            ).status_code
            == 401
        )

        # Hybrid/forged demo claims (e.g. missing token_use='demo') rejected.
        forged_demo = jwt.encode(
            {
                "sub": "demo-principal",
                "jti": "demo-forged",
                "role": "DEMO",
                "iat": int(now_dt.timestamp()),
                "exp": int((now_dt + timedelta(minutes=5)).timestamp()),
            },
            TEST_SECRET,
            algorithm="HS256",
            headers={"kid": settings.auth_key_id},
        )
        assert (
            client.get(
                "/api/v1/auth/me",
                headers={"Authorization": f"Bearer {forged_demo}"},
            ).status_code
            == 401
        )


def test_demo_isolation_read_only_rbac_and_non_persisting_whatif_preview(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Demo principals see only ws-demo-*, cannot mutate state, and preview WhatIf without persistence."""
    db_file = tmp_path / "demo_isolation.db"
    _setup_env(monkeypatch, db_file, demo_enabled=True)

    with TestClient(create_app()) as client:
        demo_tok = client.post("/api/v1/auth/demo").json()["access_token"]
        demo_hdr = {"Authorization": f"Bearer {demo_tok}"}

        # 1. Workspace list strictly contains ws-demo-* only
        ws_list = client.get("/api/v1/workspaces", headers=demo_hdr)
        assert ws_list.status_code == 200
        returned_ids = {w["id"] for w in ws_list.json()["workspaces"]}
        assert returned_ids == DEMO_WORKSPACE_IDS

        # 2. All read endpoints succeed on ws-demo-enterprise-mesh & telemetry is pre-seeded
        overview_res = client.get(
            "/api/v1/workspaces/ws-demo-enterprise-mesh/overview?range=24H",
            headers=demo_hdr,
        )
        assert overview_res.status_code == 200
        ov = overview_res.json()
        assert ov["workspace_id"] == "ws-demo-enterprise-mesh"
        assert ov["attack_pressure"]["totals"]["total_events"] >= 8
        assert ov["shadowleak"]["flagged_count"] >= 1
        assert ov["active_simulation"] is None
        assert client.get("/api/v1/research/benchmarks", headers=demo_hdr).status_code == 200
        assert client.get("/api/v1/architectures/sample", headers=demo_hdr).status_code == 200

        # 3. Real workspaces are completely forbidden (403)
        for real_ws in ("ws-enterprise-mesh", "ws-finops-swarm", "ws-support-rag"):
            assert (
                client.get(
                    f"/api/v1/workspaces/{real_ws}/overview",
                    headers=demo_hdr,
                ).status_code
                == 403
            )
            assert (
                client.post(
                    f"/api/v1/workspaces/{real_ws}/whatif/preview",
                    json={"scenario_id": None, "target_node_id": None},
                    headers=demo_hdr,
                ).status_code
                == 403
            )

        # 4. All state-mutating, password-change, and admin endpoints return 403
        mutations: list[tuple[str, str, dict | None]] = [
            ("POST", "/api/v1/workspaces/ws-demo-enterprise-mesh/analyze", None),
            (
                "POST",
                "/api/v1/workspaces/ws-demo-enterprise-mesh/nodes/support-agent/quarantine",
                {"isolated": True, "reason": "demo probe"},
            ),
            (
                "PATCH",
                "/api/v1/workspaces/ws-demo-enterprise-mesh/defense-layers/input-filtering",
                {"policy_note": "demo hijack attempt"},
            ),
            (
                "POST",
                "/api/v1/workspaces/ws-demo-enterprise-mesh/telemetry/events",
                {"category": "prompt_injection", "blocked": True, "containment_ms": 10.0},
            ),
            ("POST", "/api/v1/workspaces/ws-demo-enterprise-mesh/shadowleak/scan", None),
            (
                "POST",
                "/api/v1/workspaces/ws-demo-enterprise-mesh/whatif/run",
                {"scenario_id": None, "target_node_id": None},
            ),
            ("DELETE", "/api/v1/workspaces/ws-demo-enterprise-mesh/whatif/active", None),
            (
                "POST",
                "/api/v1/auth/change-password",
                {"current_password": "Password123!", "new_password": "NewPassword123!"},
            ),
            ("GET", "/api/v1/auth/users", None),
            (
                "POST",
                "/api/v1/auth/users",
                {
                    "email": "hack@nexus.test",
                    "display_name": "Hack",
                    "password": "StrongPass!2026",
                    "role": "VIEWER",
                },
            ),
            (
                "PATCH",
                "/api/v1/workspaces/ws-demo-enterprise-mesh/incidents/INC-DEMO-01",
                {"status": "MITIGATED"},
            ),
            ("PATCH", "/api/v1/auth/users/usr-target", {"is_active": False}),
            (
                "POST",
                "/api/v1/auth/users/usr-target/reset-password",
                {"new_password": "StrongPass!2026"},
            ),
            (
                "PUT",
                "/api/v1/auth/workspaces/ws-demo-enterprise-mesh/members/demo-principal",
                {"role": "OWNER"},
            ),
            (
                "DELETE",
                "/api/v1/auth/workspaces/ws-demo-enterprise-mesh/members/demo-principal",
                None,
            ),
        ]
        for method, path, body in mutations:
            resp = client.request(method, path, json=body, headers=demo_hdr)
            assert resp.status_code == 403, f"Expected 403 on {method} {path}, got {resp.status_code}"

        # 5. Stateless WhatIf preview works across all 3 ws-demo-* workspaces & writes ZERO rows
        for demo_ws in sorted(DEMO_WORKSPACE_IDS):
            preview = client.post(
                f"/api/v1/workspaces/{demo_ws}/whatif/preview",
                json={},
                headers=demo_hdr,
            )
            assert preview.status_code == 200, preview.text
            pdata = preview.json()
            assert pdata["provenance"] == "SIMULATED"
            assert pdata["simulation_id"].startswith("preview-")
            assert len(pdata["cascade_impacts"]) > 0
            assert len(pdata["ranked_mitigations"]) > 0

        preview = client.post(
            "/api/v1/workspaces/ws-demo-enterprise-mesh/whatif/preview",
            json={"scenario_id": "ws-demo-enterprise-mesh-sim-escalation"},
            headers=demo_hdr,
        )
        assert preview.status_code == 200, preview.text
        assert preview.json()["scenario"]["code"] == "WHATIF-TP-02"

        with connection_scope(db_file) as conn:
            sim_rows = conn.execute(
                "SELECT COUNT(*) AS cnt FROM whatif_simulations WHERE workspace_id = 'ws-demo-enterprise-mesh'"
            ).fetchone()["cnt"]
            whatif_inc_rows = conn.execute(
                "SELECT COUNT(*) AS cnt FROM incidents WHERE workspace_id = 'ws-demo-enterprise-mesh' AND source_type = 'whatif'"
            ).fetchone()["cnt"]
            assert sim_rows == 0
            assert whatif_inc_rows == 0

        active_res = client.get(
            "/api/v1/workspaces/ws-demo-enterprise-mesh/whatif/active",
            headers=demo_hdr,
        )
        assert active_res.status_code == 200
        assert active_res.json()["active"] is False

        # Demo logout cleans up cleanly without errors
        assert client.post("/api/v1/auth/logout", headers=demo_hdr).status_code == 200


def test_metrics_and_readiness_diagnostics_protected_in_demo_mode(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Demo sessions cannot scrape /metrics or internal readiness; unauthenticated readiness redacts internals."""
    db_file = tmp_path / "demo_diag.db"
    _setup_env(monkeypatch, db_file, demo_enabled=True)

    with TestClient(create_app()) as client:
        demo_tok = client.post("/api/v1/auth/demo").json()["access_token"]
        demo_hdr = {"Authorization": f"Bearer {demo_tok}"}
        admin_tok = _login(client, ADMIN_EMAIL, ADMIN_PASS)
        admin_hdr = {"Authorization": f"Bearer {admin_tok}"}

        # Demo tokens blocked from /metrics and /health/ready diagnostics
        assert client.get("/metrics", headers=demo_hdr).status_code == 403
        assert client.get("/api/v1/health/ready", headers=demo_hdr).status_code == 403

        # Public unauthenticated /metrics blocked when demo is enabled; readiness redacts schema details
        assert client.get("/metrics").status_code == 401
        anon_ready = client.get("/api/v1/health/ready")
        assert anon_ready.status_code == 200
        assert anon_ready.json() == {"status": "ready"}
        assert "schema_version" not in anon_ready.text

        # Normal ADMIN retains full readiness and metrics observability
        admin_ready = client.get("/api/v1/health/ready", headers=admin_hdr)
        assert admin_ready.status_code == 200
        assert admin_ready.json()["schema_version"] == 3
        assert client.get("/metrics", headers=admin_hdr).status_code == 200


def test_ip_aware_demo_rate_limiting_and_normal_user_rbac_intact(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Distinct demo client IPs have independent analysis quotas; normal ADMIN/OWNER/VIEWER unaffected."""
    db_file = tmp_path / "demo_rl.db"
    _setup_env(monkeypatch, db_file, demo_enabled=True)
    monkeypatch.setenv("NEXUS_RATE_LIMIT_ANALYSIS_MAX", "2")
    monkeypatch.setenv("NEXUS_TRUSTED_PROXIES", "127.0.0.1/32")

    with TestClient(create_app(), client=("127.0.0.1", 50000)) as client:
        # Provision standard OWNER & VIEWER via ADMIN
        admin_tok = _login(client, ADMIN_EMAIL, ADMIN_PASS)
        admin_hdr = {"Authorization": f"Bearer {admin_tok}"}

        # Admin cannot persist role='DEMO'
        bad_user = client.post(
            "/api/v1/auth/users",
            json={
                "email": "fake-demo@nexus.test",
                "display_name": "Fake Demo",
                "password": "StrongPass!2026",
                "role": "DEMO",
            },
            headers=admin_hdr,
        )
        assert bad_user.status_code == 422

        owner_id = client.post(
            "/api/v1/auth/users",
            json={
                "email": OWNER_EMAIL,
                "display_name": "Owner",
                "password": OWNER_PASS,
                "role": "OWNER",
            },
            headers=admin_hdr,
        ).json()["id"]
        viewer_id = client.post(
            "/api/v1/auth/users",
            json={
                "email": VIEWER_EMAIL,
                "display_name": "Viewer",
                "password": VIEWER_PASS,
                "role": "VIEWER",
            },
            headers=admin_hdr,
        ).json()["id"]

        assert (
            client.put(
                f"/api/v1/auth/workspaces/ws-enterprise-mesh/members/{owner_id}",
                json={"role": "OWNER"},
                headers=admin_hdr,
            ).status_code
            == 200
        )
        assert (
            client.put(
                f"/api/v1/auth/workspaces/ws-enterprise-mesh/members/{viewer_id}",
                json={"role": "VIEWER"},
                headers=admin_hdr,
            ).status_code
            == 200
        )

        # Demo Visitor IP A hits analysis quota (2 calls allowed, 3rd returns 429)
        demo_tok = client.post(
            "/api/v1/auth/demo",
            headers={"X-Forwarded-For": "198.51.100.10"},
        ).json()["access_token"]
        demo_ip_a = {"Authorization": f"Bearer {demo_tok}", "X-Forwarded-For": "198.51.100.10"}
        demo_ip_b = {"Authorization": f"Bearer {demo_tok}", "X-Forwarded-For": "198.51.100.20"}

        for _ in range(2):
            assert (
                client.post(
                    "/api/v1/workspaces/ws-demo-enterprise-mesh/whatif/preview",
                    json={},
                    headers=demo_ip_a,
                ).status_code
                == 200
            )
        assert (
            client.post(
                "/api/v1/workspaces/ws-demo-enterprise-mesh/whatif/preview",
                json={},
                headers=demo_ip_a,
            ).status_code
            == 429
        )

        # Distinct Demo Visitor IP B still gets full independent analysis quota
        assert (
            client.post(
                "/api/v1/workspaces/ws-demo-enterprise-mesh/whatif/preview",
                json={},
                headers=demo_ip_b,
            ).status_code
            == 200
        )

        # Normal OWNER and VIEWER remain unaffected by Demo IP A exhaustion
        owner_tok = _login(client, OWNER_EMAIL, OWNER_PASS)
        viewer_tok = _login(client, VIEWER_EMAIL, VIEWER_PASS)
        assert (
            client.post(
                "/api/v1/workspaces/ws-enterprise-mesh/whatif/run",
                json={},
                headers={"Authorization": f"Bearer {owner_tok}", "X-Forwarded-For": "198.51.100.10"},
            ).status_code
            == 200
        )
        assert (
            client.get(
                "/api/v1/workspaces/ws-enterprise-mesh/overview",
                headers={"Authorization": f"Bearer {viewer_tok}"},
            ).status_code
            == 200
        )
        assert (
            client.post(
                "/api/v1/workspaces/ws-enterprise-mesh/whatif/run",
                json={},
                headers={"Authorization": f"Bearer {viewer_tok}"},
            ).status_code
            == 403
        )


def test_untrusted_xff_header_cannot_bypass_demo_rate_limit(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Spoofed X-Forwarded-For from an untrusted peer cannot reset DEMO rate limits."""
    db_file = tmp_path / "demo_rl_untrusted_xff.db"
    _setup_env(monkeypatch, db_file, demo_enabled=True)
    monkeypatch.setenv("NEXUS_RATE_LIMIT_ANALYSIS_MAX", "2")
    monkeypatch.delenv("NEXUS_TRUSTED_PROXIES", raising=False)

    with TestClient(create_app(), client=("198.51.100.99", 50000)) as client:
        demo_tok = client.post("/api/v1/auth/demo").json()["access_token"]
        for idx in range(2):
            assert (
                client.post(
                    "/api/v1/workspaces/ws-demo-enterprise-mesh/whatif/preview",
                    json={},
                    headers={
                        "Authorization": f"Bearer {demo_tok}",
                        "X-Forwarded-For": f"203.0.113.{idx + 1}",
                    },
                ).status_code
                == 200
            )
        blocked = client.post(
            "/api/v1/workspaces/ws-demo-enterprise-mesh/whatif/preview",
            json={},
            headers={
                "Authorization": f"Bearer {demo_tok}",
                "X-Forwarded-For": "203.0.113.200",
            },
        )
        assert blocked.status_code == 429
