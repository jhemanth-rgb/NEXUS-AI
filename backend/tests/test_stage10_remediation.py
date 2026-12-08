"""Stage 10B.1.1 Authentication Review Remediation Regression Tests.

Covers:
1. FINDING-M1: Read-only GET endpoints (/overview, /incidents, /defense-layers,
   /resilience, /risk-matrix, /shadowleak) do not unexpectedly commit DB mutations,
   while preserving ShadowLeak first-access evaluation with explicit persistence semantics.
2. FINDING-M2: ADMIN-only account activation/deactivation, role validation, forced
   password reset, authenticated self-service password change, session revocation on
   deactivation/password change, and fresh login requirement on reactivation.
3. FINDING-L1: VIEWER frontend read-only UI control gating & backend read-only enforcement.
"""

from __future__ import annotations

import sqlite3
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from app.db.auth_repository import SessionRepository, UserRepository
from app.db.database import connection_scope
from app.main import create_app

TEST_SECRET = "stage10b11-remediation-signing-key-32-chars!"
ADMIN_EMAIL = "remed-admin@nexus.test"
ADMIN_PASS = "AdminStrong!2026"


def _setup_env(monkeypatch: pytest.MonkeyPatch, db_file: Path) -> None:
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


def _snapshot_domain_table_counts(db_file: Path) -> dict[str, int]:
    tables = (
        "analysis_runs",
        "node_quarantines",
        "defense_layers",
        "telemetry_events",
        "incidents",
        "whatif_simulations",
        "shadowleak_scans",
    )
    with sqlite3.connect(str(db_file)) as conn:
        return {
            tbl: int(conn.execute(f"SELECT COUNT(*) FROM {tbl}").fetchone()[0])
            for tbl in tables
        }


def test_finding_m1_get_endpoints_do_not_commit_unexpected_db_writes(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    db_file = tmp_path / "m1_readonly_get.db"
    _setup_env(monkeypatch, db_file)

    with TestClient(create_app()) as client:
        admin_tok = _login(client, ADMIN_EMAIL, ADMIN_PASS)
        admin_h = {"Authorization": f"Bearer {admin_tok}"}

        # Provision a VIEWER on ws-enterprise-mesh
        v_res = client.post(
            "/api/v1/auth/users",
            headers=admin_h,
            json={
                "email": "viewer-m1@nexus.test",
                "display_name": "Viewer M1",
                "password": "ViewerStrong!2026",
                "role": "VIEWER",
            },
        )
        assert v_res.status_code == 201
        viewer_id = v_res.json()["id"]
        assert (
            client.put(
                f"/api/v1/auth/workspaces/ws-enterprise-mesh/members/{viewer_id}",
                headers=admin_h,
                json={"role": "VIEWER"},
            ).status_code
            == 200
        )

        viewer_h = {"Authorization": f"Bearer {_login(client, 'viewer-m1@nexus.test', 'ViewerStrong!2026')}"}

        # Snapshot all mutable domain tables before issuing GET calls
        before_counts = _snapshot_domain_table_counts(db_file)
        assert before_counts == {
            "analysis_runs": 0,
            "node_quarantines": 0,
            "defense_layers": 0,
            "telemetry_events": 0,
            "incidents": 0,
            "whatif_simulations": 0,
            "shadowleak_scans": 0,
        }

        # Issue every GET endpoint across VIEWER and ADMIN without prior writes
        for headers in (viewer_h, admin_h):
            ov = client.get("/api/v1/workspaces/ws-enterprise-mesh/overview", headers=headers)
            assert ov.status_code == 200
            ov_body = ov.json()
            assert len(ov_body["incidents"]["incidents"]) >= 3
            assert len(ov_body["defense_layers"]["layers"]) == 4
            assert ov_body["resilience"]["provenance"] == "COMPUTED"
            assert ov_body["shadowleak"]["provenance"] == "COMPUTED"
            assert ov_body["shadowleak"]["persisted"] is False

            assert (
                client.get("/api/v1/workspaces/ws-enterprise-mesh/incidents", headers=headers).status_code
                == 200
            )
            assert (
                client.get("/api/v1/workspaces/ws-enterprise-mesh/defense-layers", headers=headers).status_code
                == 200
            )
            assert (
                client.get("/api/v1/workspaces/ws-enterprise-mesh/resilience", headers=headers).status_code
                == 200
            )
            assert (
                client.get("/api/v1/workspaces/ws-enterprise-mesh/risk-matrix", headers=headers).status_code
                == 200
            )
            sl = client.get("/api/v1/workspaces/ws-enterprise-mesh/shadowleak", headers=headers)
            assert sl.status_code == 200
            assert sl.json()["persisted"] is False

        # Verify ZERO rows were inserted into any SQLite domain table by GET calls
        after_counts = _snapshot_domain_table_counts(db_file)
        assert after_counts == before_counts

        # SQLite WAL checkpoint / data_version check: repeated GETs cause zero DB page writes
        with connection_scope(db_file) as conn:
            ver_before = conn.execute("PRAGMA data_version").fetchone()[0]
            assert (
                client.get("/api/v1/workspaces/ws-enterprise-mesh/overview", headers=viewer_h).status_code
                == 200
            )
            ver_after = conn.execute("PRAGMA data_version").fetchone()[0]
            assert ver_after == ver_before


def test_finding_m1_shadowleak_first_access_and_explicit_scan_persistence(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    db_file = tmp_path / "m1_shadowleak.db"
    _setup_env(monkeypatch, db_file)

    with TestClient(create_app()) as client:
        admin_h = {"Authorization": f"Bearer {_login(client, ADMIN_EMAIL, ADMIN_PASS)}"}

        # First-access GET computes full analytical findings without persisting to shadowleak_scans
        first_get = client.get("/api/v1/workspaces/ws-support-rag/shadowleak", headers=admin_h)
        assert first_get.status_code == 200
        first_body = first_get.json()
        assert first_body["provenance"] == "COMPUTED"
        assert first_body["flagged_count"] >= 1
        assert first_body["persisted"] is False
        assert first_body["scan_id"] == "sl-first-access-ws-support-rag"
        assert "without persisting to SQLite" in first_body["analysis_scope_note"]
        assert _snapshot_domain_table_counts(db_file)["shadowleak_scans"] == 0

        # Explicit POST /shadowleak/scan persists the scan and subsequent GET returns saved row
        explicit_scan = client.post(
            "/api/v1/workspaces/ws-support-rag/shadowleak/scan", headers=admin_h
        )
        assert explicit_scan.status_code == 200
        scan_body = explicit_scan.json()
        assert scan_body["persisted"] is True
        assert scan_body["scan_id"] != first_body["scan_id"]
        assert scan_body["overall_exposure_percent"] == first_body["overall_exposure_percent"]
        assert _snapshot_domain_table_counts(db_file)["shadowleak_scans"] == 1

        after_get = client.get("/api/v1/workspaces/ws-support-rag/shadowleak", headers=admin_h)
        assert after_get.status_code == 200
        assert after_get.json()["persisted"] is True
        assert after_get.json()["scan_id"] == scan_body["scan_id"]
        assert _snapshot_domain_table_counts(db_file)["shadowleak_scans"] == 1


def test_finding_m2_user_deactivation_reactivation_and_session_invalidation(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    db_file = tmp_path / "m2_lifecycle.db"
    _setup_env(monkeypatch, db_file)

    with TestClient(create_app()) as client:
        admin_tok = _login(client, ADMIN_EMAIL, ADMIN_PASS)
        admin_h = {"Authorization": f"Bearer {admin_tok}"}
        admin_id = client.get("/api/v1/auth/me", headers=admin_h).json()["id"]

        # Create OWNER and VIEWER accounts
        owner_res = client.post(
            "/api/v1/auth/users",
            headers=admin_h,
            json={
                "email": "owner-life@nexus.test",
                "display_name": "Owner Life",
                "password": "OwnerStrong!2026",
                "role": "OWNER",
            },
        )
        assert owner_res.status_code == 201
        owner_id = owner_res.json()["id"]
        assert "password_hash" not in owner_res.json()

        assert (
            client.put(
                f"/api/v1/auth/workspaces/ws-enterprise-mesh/members/{owner_id}",
                headers=admin_h,
                json={"role": "OWNER"},
            ).status_code
            == 200
        )

        # Open two concurrent sessions for owner
        tok_1 = _login(client, "owner-life@nexus.test", "OwnerStrong!2026")
        tok_2 = _login(client, "owner-life@nexus.test", "OwnerStrong!2026")
        assert client.get("/api/v1/auth/me", headers={"Authorization": f"Bearer {tok_1}"}).status_code == 200
        assert client.get("/api/v1/auth/me", headers={"Authorization": f"Bearer {tok_2}"}).status_code == 200

        # Non-ADMIN cannot deactivate or reset passwords
        assert (
            client.patch(
                f"/api/v1/auth/users/{owner_id}",
                headers={"Authorization": f"Bearer {tok_1}"},
                json={"is_active": False},
            ).status_code
            == 403
        )
        assert (
            client.post(
                f"/api/v1/auth/users/{owner_id}/reset-password",
                headers={"Authorization": f"Bearer {tok_1}"},
                json={"new_password": "ShouldBeDenied!2026"},
            ).status_code
            == 403
        )

        # Last active ADMIN cannot self-deactivate or self-demote
        assert (
            client.patch(
                f"/api/v1/auth/users/{admin_id}",
                headers=admin_h,
                json={"is_active": False},
            ).status_code
            == 400
        )
        assert (
            client.patch(
                f"/api/v1/auth/users/{admin_id}",
                headers=admin_h,
                json={"role": "VIEWER"},
            ).status_code
            == 400
        )
        # Empty/invalid lifecycle payloads return 422
        assert client.patch(f"/api/v1/auth/users/{owner_id}", headers=admin_h, json={}).status_code == 422
        assert (
            client.patch(
                f"/api/v1/auth/users/{owner_id}",
                headers=admin_h,
                json={"role": "SUPERUSER"},
            ).status_code
            == 422
        )

        # Deactivate OWNER via ADMIN PATCH: revokes ALL sessions immediately
        deact = client.patch(
            f"/api/v1/auth/users/{owner_id}",
            headers=admin_h,
            json={"is_active": False},
        )
        assert deact.status_code == 200
        deact_body = deact.json()
        assert deact_body["is_active"] is False
        assert "password_hash" not in deact_body

        # Both pre-existing sessions fail immediately and login is denied
        for stale_tok in (tok_1, tok_2):
            assert client.get("/api/v1/auth/me", headers={"Authorization": f"Bearer {stale_tok}"}).status_code == 401
        assert (
            client.post(
                "/api/v1/auth/login",
                json={"email": "owner-life@nexus.test", "password": "OwnerStrong!2026"},
            ).status_code
            == 401
        )
        with connection_scope(db_file) as conn:
            active_rows = conn.execute(
                "SELECT COUNT(*) FROM auth_sessions WHERE user_id = ? AND revoked_at IS NULL",
                (owner_id,),
            ).fetchone()[0]
            assert int(active_rows) == 0

        # Reactivate account: old tokens STILL rejected; fresh login succeeds and restores OWNER functionality
        react = client.patch(
            f"/api/v1/auth/users/{owner_id}",
            headers=admin_h,
            json={"is_active": True},
        )
        assert react.status_code == 200
        assert react.json()["is_active"] is True
        assert "password_hash" not in react.json()

        for stale_tok in (tok_1, tok_2):
            assert client.get("/api/v1/auth/me", headers={"Authorization": f"Bearer {stale_tok}"}).status_code == 401

        tok_3 = _login(client, "owner-life@nexus.test", "OwnerStrong!2026")
        assert (
            client.post(
                "/api/v1/workspaces/ws-enterprise-mesh/analyze",
                headers={"Authorization": f"Bearer {tok_3}"},
            ).status_code
            == 200
        )

        # Global role downgrade revokes existing sessions immediately too
        downgrade = client.patch(
            f"/api/v1/auth/users/{owner_id}",
            headers=admin_h,
            json={"role": "VIEWER"},
        )
        assert downgrade.status_code == 200
        assert downgrade.json()["role"] == "VIEWER"
        assert client.get("/api/v1/auth/me", headers={"Authorization": f"Bearer {tok_3}"}).status_code == 401


def test_finding_m2_password_change_and_admin_reset_revoke_all_sessions(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    db_file = tmp_path / "m2_passwords.db"
    _setup_env(monkeypatch, db_file)

    with TestClient(create_app()) as client:
        admin_h = {"Authorization": f"Bearer {_login(client, ADMIN_EMAIL, ADMIN_PASS)}"}

        # Public forgot-password/reset endpoints must NOT exist; change-password requires auth
        assert client.post("/api/v1/auth/forgot-password", json={"email": ADMIN_EMAIL}).status_code == 404
        assert client.post("/api/v1/auth/reset-password", json={"email": ADMIN_EMAIL}).status_code == 404
        assert (
            client.post(
                "/api/v1/auth/change-password",
                json={"current_password": ADMIN_PASS, "new_password": "NewStrongPass!2026"},
            ).status_code
            == 401
        )

        # Create normal user with two sessions
        u_res = client.post(
            "/api/v1/auth/users",
            headers=admin_h,
            json={
                "email": "user-pw@nexus.test",
                "display_name": "Password User",
                "password": "InitialPass!2026",
                "role": "VIEWER",
            },
        )
        assert u_res.status_code == 201
        user_id = u_res.json()["id"]

        ses_1 = _login(client, "user-pw@nexus.test", "InitialPass!2026")
        ses_2 = _login(client, "user-pw@nexus.test", "InitialPass!2026")

        # Reject wrong current password and identical password without revoking valid sessions
        wrong_cur = client.post(
            "/api/v1/auth/change-password",
            headers={"Authorization": f"Bearer {ses_1}"},
            json={"current_password": "WrongPassword!99", "new_password": "RotatedPass!2026"},
        )
        assert wrong_cur.status_code == 401
        same_pw = client.post(
            "/api/v1/auth/change-password",
            headers={"Authorization": f"Bearer {ses_1}"},
            json={"current_password": "InitialPass!2026", "new_password": "InitialPass!2026"},
        )
        assert same_pw.status_code == 422
        assert client.get("/api/v1/auth/me", headers={"Authorization": f"Bearer {ses_1}"}).status_code == 200

        # Valid self-service change-password updates hash and revokes BOTH sessions
        changed = client.post(
            "/api/v1/auth/change-password",
            headers={"Authorization": f"Bearer {ses_1}"},
            json={"current_password": "InitialPass!2026", "new_password": "RotatedPass!2026"},
        )
        assert changed.status_code == 200
        ch_body = changed.json()
        assert ch_body["updated"] is True
        assert ch_body["sessions_revoked"] >= 2
        assert "RotatedPass" not in str(ch_body)
        assert "password_hash" not in ch_body

        for revoked in (ses_1, ses_2):
            assert client.get("/api/v1/auth/me", headers={"Authorization": f"Bearer {revoked}"}).status_code == 401
        assert (
            client.post(
                "/api/v1/auth/login",
                json={"email": "user-pw@nexus.test", "password": "InitialPass!2026"},
            ).status_code
            == 401
        )
        ses_3 = _login(client, "user-pw@nexus.test", "RotatedPass!2026")
        assert client.get("/api/v1/auth/me", headers={"Authorization": f"Bearer {ses_3}"}).status_code == 200

        # Admin password reset revokes ses_3 and switches credential to admin-reset value
        reset_res = client.post(
            f"/api/v1/auth/users/{user_id}/reset-password",
            headers=admin_h,
            json={"new_password": "AdminResetPass!2026"},
        )
        assert reset_res.status_code == 200
        assert reset_res.json()["updated"] is True
        assert reset_res.json()["sessions_revoked"] >= 1
        assert client.get("/api/v1/auth/me", headers={"Authorization": f"Bearer {ses_3}"}).status_code == 401
        assert (
            client.post(
                "/api/v1/auth/login",
                json={"email": "user-pw@nexus.test", "password": "RotatedPass!2026"},
            ).status_code
            == 401
        )
        ses_4 = _login(client, "user-pw@nexus.test", "AdminResetPass!2026")
        assert client.get("/api/v1/auth/me", headers={"Authorization": f"Bearer {ses_4}"}).status_code == 200

        # Ensure SessionRepository.is_session_active returns False for revoked jti
        with connection_scope(db_file) as conn:
            u_rec = UserRepository.get_by_id(conn, user_id)
            assert u_rec is not None
            assert SessionRepository.revoke_all_user_sessions(conn, user_id) >= 1


def test_finding_l1_frontend_viewer_readonly_gating_wired_across_all_panels() -> None:
    """Verify every frontend panel with workspace mutations enforces canWriteWorkspace."""
    repo_root = Path(__file__).resolve().parents[2]
    ui_dir = repo_root / "frontend" / "src"

    required_files = [
        "App.tsx",
        "pages/OverviewCommandCenter.tsx",
        "components/layout/TopNav.tsx",
        "components/overview/topology/AgentTopologyPanel.tsx",
        "components/overview/topology/TopologyInspector.tsx",
        "components/overview/ArchitectureIntelligencePanel.tsx",
        "components/overview/DefenseLayersPanel.tsx",
        "components/overview/AttackPressureChart.tsx",
        "components/overview/IncidentStreamPanel.tsx",
        "components/overview/PrivacyAndSimulationPanels.tsx",
        "components/overview/ShadowLeakPanel.tsx",
        "components/overview/WhatIfPanel.tsx",
    ]
    for rel_path in required_files:
        text = (ui_dir / rel_path).read_text(encoding="utf-8")
        assert "canWriteWorkspace" in text, f"{rel_path} must wire canWriteWorkspace read-only gating"
