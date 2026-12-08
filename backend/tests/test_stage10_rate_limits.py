"""Stage 10B.2B API Rate Limiting and Abuse Protection Tests."""

from __future__ import annotations

import logging
import time
from pathlib import Path
from types import SimpleNamespace

import pytest
from fastapi.testclient import TestClient

from app.main import create_app
from app.services.rate_limit_service import (
    RateLimitBackendUnavailable,
    RedisRateLimitStore,
    SqliteRateLimitStore,
    clear_rate_limit_caches,
    resolve_client_ip,
    set_rate_limit_store_override,
)
from app.services.sample_loader import load_sample_architecture

TEST_SECRET = "stage10b2b-rate-limit-signing-key-32-chars!"
ADMIN_EMAIL = "rl-admin@nexus.test"
ADMIN_PASS = "AdminRateLimit!2026"
OWNER_A_EMAIL = "owner-a@nexus.test"
OWNER_A_PASS = "OwnerAStrong!2026"
OWNER_B_EMAIL = "owner-b@nexus.test"
OWNER_B_PASS = "OwnerBStrong!2026"


@pytest.fixture(autouse=True)
def _clean_rl_overrides() -> object:
    clear_rate_limit_caches()
    set_rate_limit_store_override(None)
    yield
    clear_rate_limit_caches()
    set_rate_limit_store_override(None)


def _setup_env(monkeypatch: pytest.MonkeyPatch, db_file: Path, *, env: str = "production") -> None:
    monkeypatch.setenv("NEXUS_ENV", env)
    monkeypatch.setenv("NEXUS_DB_PATH", str(db_file))
    monkeypatch.setenv("NEXUS_AUTH_SECRET", TEST_SECRET)
    monkeypatch.setenv("NEXUS_CORS_ORIGINS", "https://nexus.internal.example")
    monkeypatch.setenv("NEXUS_BOOTSTRAP_ADMIN_EMAIL", ADMIN_EMAIL)
    monkeypatch.setenv("NEXUS_BOOTSTRAP_ADMIN_PASSWORD", ADMIN_PASS)


def _login_headers(client: TestClient, email: str, password: str) -> dict[str, str]:
    res = client.post("/api/v1/auth/login", json={"email": email, "password": password})
    assert res.status_code == 200
    return {"Authorization": f"Bearer {res.json()['access_token']}"}


def _seed_two_owners(client: TestClient, admin_h: dict[str, str]) -> tuple[dict[str, str], dict[str, str]]:
    for email, name, pw in (
        (OWNER_A_EMAIL, "Owner A", OWNER_A_PASS),
        (OWNER_B_EMAIL, "Owner B", OWNER_B_PASS),
    ):
        u_res = client.post(
            "/api/v1/auth/users",
            headers=admin_h,
            json={"email": email, "display_name": name, "password": pw, "role": "OWNER"},
        )
        assert u_res.status_code == 201
        uid = u_res.json()["id"]
        assert (
            client.put(
                f"/api/v1/auth/workspaces/ws-enterprise-mesh/members/{uid}",
                headers=admin_h,
                json={"role": "OWNER"},
            ).status_code
            == 200
        )
    return _login_headers(client, OWNER_A_EMAIL, OWNER_A_PASS), _login_headers(
        client, OWNER_B_EMAIL, OWNER_B_PASS
    )


def test_production_mode_rejects_unprotected_rate_limit_configs(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    db_file = tmp_path / "rl_prod_cfg.db"
    _setup_env(monkeypatch, db_file, env="production")

    monkeypatch.setenv("NEXUS_RATE_LIMIT_ENABLED", "false")
    with pytest.raises(RuntimeError, match="NEXUS_RATE_LIMIT_ENABLED"):
        with TestClient(create_app()):
            pass

    monkeypatch.setenv("NEXUS_RATE_LIMIT_ENABLED", "true")
    monkeypatch.setenv("NEXUS_RATE_LIMIT_BACKEND", "memory")
    with pytest.raises(RuntimeError, match="memory"):
        with TestClient(create_app()):
            pass

    monkeypatch.setenv("NEXUS_RATE_LIMIT_BACKEND", "sqlite")
    monkeypatch.setenv("NEXUS_RATE_LIMIT_FAIL_CLOSED", "false")
    with pytest.raises(RuntimeError, match="FAIL_CLOSED"):
        with TestClient(create_app()):
            pass

    monkeypatch.setenv("NEXUS_RATE_LIMIT_FAIL_CLOSED", "true")
    monkeypatch.setenv("NEXUS_RATE_LIMIT_BACKEND", "redis")
    monkeypatch.delenv("NEXUS_REDIS_URL", raising=False)
    with pytest.raises(RuntimeError, match="NEXUS_REDIS_URL"):
        with TestClient(create_app()):
            pass

    monkeypatch.setenv("NEXUS_RATE_LIMIT_BACKEND", "sqlite")
    monkeypatch.setenv("NEXUS_TRUSTED_PROXIES", "not-a-cidr")
    with pytest.raises(RuntimeError, match="NEXUS_TRUSTED_PROXIES"):
        with TestClient(create_app()):
            pass


def test_login_rate_limit_forwarded_header_spoof_and_log_safety(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    db_file = tmp_path / "rl_login.db"
    _setup_env(monkeypatch, db_file)
    monkeypatch.setenv("NEXUS_RATE_LIMIT_LOGIN_MAX", "3")
    monkeypatch.setenv("NEXUS_RATE_LIMIT_LOGIN_WINDOW_SECONDS", "60")
    caplog.set_level(logging.WARNING, logger="nexus.rate_limit")

    with TestClient(create_app()) as client:
        # Three failed attempts from same peer IP (attempting to spoof X-Forwarded-For on each request)
        for idx in range(3):
            res = client.post(
                "/api/v1/auth/login",
                headers={"X-Forwarded-For": f"203.0.113.{10 + idx}"},
                json={"email": ADMIN_EMAIL, "password": "WrongPassword!999"},
            )
            assert res.status_code == 401
            assert res.headers.get("X-RateLimit-Limit") == "3"
            assert res.headers.get("X-RateLimit-Remaining") == str(2 - idx)

        # 4th request (even with valid credentials & new spoofed XFF) is blocked with 429 + Retry-After
        blocked = client.post(
            "/api/v1/auth/login",
            headers={"X-Forwarded-For": "198.51.100.77"},
            json={"email": ADMIN_EMAIL, "password": ADMIN_PASS},
        )
        assert blocked.status_code == 429
        assert int(blocked.headers["Retry-After"]) >= 1
        assert blocked.headers.get("X-RateLimit-Remaining") == "0"

        # Logs never leak email addresses, passwords, or tokens
        log_text = caplog.text
        assert ADMIN_EMAIL not in log_text
        assert "WrongPassword" not in log_text
        assert ADMIN_PASS not in log_text

        # After window expires, legitimate login works immediately (no permanent lockout)
        future_store = SqliteRateLimitStore()
        res_later = future_store.hit(
            "auth_login:ip:testclient", limit=3, window_seconds=60, now=time.time() + 120.0
        )
        assert res_later.allowed is True
        assert res_later.remaining == 2


def test_trusted_proxy_ip_resolution_normalization(monkeypatch: pytest.MonkeyPatch) -> None:
    # Untrusted peer ignores X-Forwarded-For completely
    monkeypatch.delenv("NEXUS_TRUSTED_PROXIES", raising=False)
    req_untrusted = SimpleNamespace(
        client=SimpleNamespace(host="198.51.100.5"),
        headers={"x-forwarded-for": "1.2.3.4"},
    )
    assert resolve_client_ip(req_untrusted) == "198.51.100.5"  # type: ignore[arg-type]

    # Trusted proxy strips right-to-left trusted hops and normalizes canonical IPv6
    monkeypatch.setenv("NEXUS_TRUSTED_PROXIES", "127.0.0.1,10.0.0.0/8")
    req_trusted = SimpleNamespace(
        client=SimpleNamespace(host="127.0.0.1"),
        headers={"x-forwarded-for": "8.8.8.8, 2001:0db8:0000:0000:0000:0000:0000:0001, 10.1.2.3"},
    )
    assert resolve_client_ip(req_trusted) == "2001:db8::1"  # type: ignore[arg-type]


def test_analysis_and_mutation_limits_are_per_user_and_enforce_429(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    db_file = tmp_path / "rl_analysis_mutation.db"
    _setup_env(monkeypatch, db_file)
    monkeypatch.setenv("NEXUS_RATE_LIMIT_ANALYSIS_MAX", "2")
    monkeypatch.setenv("NEXUS_RATE_LIMIT_ANALYSIS_WINDOW_SECONDS", "60")
    monkeypatch.setenv("NEXUS_RATE_LIMIT_MUTATION_MAX", "2")
    monkeypatch.setenv("NEXUS_RATE_LIMIT_MUTATION_WINDOW_SECONDS", "60")
    monkeypatch.setenv("NEXUS_RATE_LIMIT_AUTH_SENSITIVE_MAX", "4")

    sample_json = load_sample_architecture().model_dump()

    with TestClient(create_app()) as client:
        admin_h = _login_headers(client, ADMIN_EMAIL, ADMIN_PASS)
        owner_a_h, owner_b_h = _seed_two_owners(client, admin_h)

        # Owner A uses 2 analysis requests across different analysis endpoints, 3rd returns 429
        assert client.post("/api/v1/architectures/analyze", headers=owner_a_h, json=sample_json).status_code == 200
        assert client.post("/api/v1/workspaces/ws-enterprise-mesh/shadowleak/scan", headers=owner_a_h).status_code == 200
        blocked_analysis = client.post("/api/v1/workspaces/ws-enterprise-mesh/whatif/run", headers=owner_a_h, json={})
        assert blocked_analysis.status_code == 429
        assert int(blocked_analysis.headers["Retry-After"]) >= 1

        # Owner B's analysis quota is completely independent and still succeeds
        assert client.post("/api/v1/workspaces/ws-enterprise-mesh/whatif/run", headers=owner_b_h, json={}).status_code == 200

        # Owner A uses 2 mutation requests, 3rd returns 429; Owner B still succeeds; GET remains available
        assert (
            client.post(
                "/api/v1/workspaces/ws-enterprise-mesh/telemetry/events",
                headers=owner_a_h,
                json={"category": "prompt_injection", "blocked": True},
            ).status_code
            == 201
        )
        assert (
            client.patch(
                "/api/v1/workspaces/ws-enterprise-mesh/defense-layers/input-filtering",
                headers=owner_a_h,
                json={"policy_note": "Strict guardrail active."},
            ).status_code
            == 200
        )
        blocked_mut = client.post(
            "/api/v1/workspaces/ws-enterprise-mesh/nodes/support-agent/quarantine",
            headers=owner_a_h,
            json={"isolated": True, "reason": "Rate limit check"},
        )
        assert blocked_mut.status_code == 429
        assert int(blocked_mut.headers["Retry-After"]) >= 1

        assert (
            client.post(
                "/api/v1/workspaces/ws-enterprise-mesh/telemetry/events",
                headers=owner_b_h,
                json={"category": "prompt_injection", "blocked": True},
            ).status_code
            == 201
        )
        assert client.get("/api/v1/workspaces/ws-enterprise-mesh/overview", headers=owner_a_h).status_code == 200

        # Sensitive auth limit (already consumed 4 admin auth writes above in _seed_two_owners -> next admin sensitive write hits 429)
        blocked_auth = client.post(
            "/api/v1/auth/users",
            headers=admin_h,
            json={
                "email": "extra@nexus.test",
                "display_name": "Extra",
                "password": "ExtraStrong!2026",
                "role": "VIEWER",
            },
        )
        assert blocked_auth.status_code == 429
        assert int(blocked_auth.headers["Retry-After"]) >= 1


def test_shared_sqlite_across_app_instances_redis_store_and_fail_closed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    db_file = tmp_path / "rl_shared_workers.db"
    _setup_env(monkeypatch, db_file)
    monkeypatch.setenv("NEXUS_RATE_LIMIT_LOGIN_MAX", "2")
    monkeypatch.setenv("NEXUS_RATE_LIMIT_LOGIN_WINDOW_SECONDS", "60")

    # Worker / app instance 1 consumes 2 login hits
    with TestClient(create_app()) as worker_1:
        assert (
            worker_1.post(
                "/api/v1/auth/login",
                json={"email": ADMIN_EMAIL, "password": "BadPassword1!"},
            ).status_code
            == 401
        )
        assert (
            worker_1.post(
                "/api/v1/auth/login",
                json={"email": ADMIN_EMAIL, "password": "BadPassword2!"},
            ).status_code
            == 401
        )

    # Distinct worker / app instance 2 sharing the same SQLite database hits 429 immediately
    with TestClient(create_app()) as worker_2:
        res_w2 = worker_2.post(
            "/api/v1/auth/login",
            json={"email": ADMIN_EMAIL, "password": ADMIN_PASS},
        )
        assert res_w2.status_code == 429
        assert int(res_w2.headers["Retry-After"]) >= 1

        # Simulate storage backend outage -> fail-closed HTTP 503 (never silent bypass in prod)
        class _BrokenStore:
            def hit(self, bucket_key: str, *, limit: int, window_seconds: int, now: float) -> object:
                raise RateLimitBackendUnavailable("simulated store outage")

        set_rate_limit_store_override(_BrokenStore())  # type: ignore[arg-type]
        outage_res = worker_2.post(
            "/api/v1/auth/login",
            json={"email": ADMIN_EMAIL, "password": ADMIN_PASS},
        )
        assert outage_res.status_code == 503
        assert outage_res.headers.get("Retry-After") == "5"
        set_rate_limit_store_override(None)

    # Verify RedisRateLimitStore Lua script evaluation logic cleanly
    class _FakeRedisClient:
        def __init__(self) -> None:
            self.counts: dict[str, int] = {}

        def eval(self, script: str, numkeys: int, key: str, window_ms: int) -> list[int]:
            assert numkeys == 1 and "INCR" in script
            self.counts[key] = self.counts.get(key, 0) + 1
            return [self.counts[key], int(window_ms)]

    redis_store = RedisRateLimitStore(_FakeRedisClient())
    d1 = redis_store.hit("analysis:user:u1", limit=1, window_seconds=30, now=1000.0)
    d2 = redis_store.hit("analysis:user:u1", limit=1, window_seconds=30, now=1001.0)
    assert d1.allowed is True and d1.remaining == 0
    assert d2.allowed is False and d2.retry_after_seconds == 30


def test_development_mode_memory_backend_and_explicit_disable(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    db_file = tmp_path / "rl_dev.db"
    _setup_env(monkeypatch, db_file, env="development")
    monkeypatch.setenv("NEXUS_RATE_LIMIT_BACKEND", "memory")
    monkeypatch.setenv("NEXUS_RATE_LIMIT_LOGIN_MAX", "2")
    monkeypatch.setenv("NEXUS_RATE_LIMIT_LOGIN_WINDOW_SECONDS", "60")

    with TestClient(create_app()) as client:
        for _ in range(2):
            assert (
                client.post(
                    "/api/v1/auth/login",
                    json={"email": ADMIN_EMAIL, "password": "BadPassword!123"},
                ).status_code
                == 401
            )
        assert (
            client.post(
                "/api/v1/auth/login",
                json={"email": ADMIN_EMAIL, "password": ADMIN_PASS},
            ).status_code
            == 429
        )

        # In explicit development mode only, NEXUS_RATE_LIMIT_ENABLED=false disables blocking
        monkeypatch.setenv("NEXUS_RATE_LIMIT_ENABLED", "false")
        assert _login_headers(client, ADMIN_EMAIL, ADMIN_PASS)
