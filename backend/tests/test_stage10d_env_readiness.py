"""Stage 10D.2 Environment Validation, JWT Key Rotation & Readiness Probe Tests.

All tests execute strictly in isolation using ``tmp_path`` and mocked Redis clients
without mutating ``backend/data/nexus.db``.
"""

from __future__ import annotations

import logging
import sqlite3
from datetime import UTC, datetime, timedelta
from pathlib import Path

import jwt
import pytest
from fastapi.testclient import TestClient

from app.core.config import Settings, settings
from app.db.auth_repository import SessionRepository, UserRepository
from app.db.database import connection_scope, init_db
from app.main import create_app
from app.services.auth_service import (
    AuthenticationError,
    authenticate_user,
    hash_password,
    revoke_session,
    validate_access_token,
)
from app.services.rate_limit_service import (
    RedisRateLimitStore,
    clear_rate_limit_caches,
    set_rate_limit_store_override,
)

KEY_V1 = "stage10d2-old-signing-key-at-least-32-chars!"
KEY_V2 = "stage10d2-new-signing-key-at-least-32-chars!"
ADMIN_EMAIL = "stage10d2-admin@nexus.test"
ADMIN_PASS = "Stage10D2Admin!2026"
TRUSTED_ORIGIN = "https://nexus.internal.example"


@pytest.fixture(autouse=True)
def _reset_rl() -> object:
    clear_rate_limit_caches()
    set_rate_limit_store_override(None)
    yield
    clear_rate_limit_caches()
    set_rate_limit_store_override(None)


def _set_valid_prod_env(monkeypatch: pytest.MonkeyPatch, db_file: Path) -> None:
    monkeypatch.setenv("NEXUS_ENV", "production")
    monkeypatch.setenv("NEXUS_DB_PATH", str(db_file))
    monkeypatch.setenv("NEXUS_AUTH_SECRET", KEY_V2)
    monkeypatch.setenv("NEXUS_AUTH_KEY_ID", "k2")
    monkeypatch.setenv("NEXUS_CORS_ORIGINS", TRUSTED_ORIGIN)
    monkeypatch.setenv("NEXUS_BOOTSTRAP_ADMIN_EMAIL", ADMIN_EMAIL)
    monkeypatch.setenv("NEXUS_BOOTSTRAP_ADMIN_PASSWORD", ADMIN_PASS)


def test_production_config_validation_rejects_missing_or_invalid_settings(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Missing production secrets or invalid config values fail loudly without silent fallbacks."""
    db_file = tmp_path / "cfg_check.db"
    _set_valid_prod_env(monkeypatch, db_file)

    # 1. Invalid NEXUS_ENV typo rejected
    monkeypatch.setenv("NEXUS_ENV", "prod")
    with pytest.raises(RuntimeError, match="NEXUS_ENV"):
        Settings().validate_runtime_config()

    monkeypatch.setenv("NEXUS_ENV", "production")

    # 2. Missing or short NEXUS_AUTH_SECRET rejected
    monkeypatch.delenv("NEXUS_AUTH_SECRET", raising=False)
    with pytest.raises(RuntimeError, match="NEXUS_AUTH_SECRET"):
        Settings().validate_runtime_config()

    monkeypatch.setenv("NEXUS_AUTH_SECRET", "too-short")
    with pytest.raises(RuntimeError, match="32 characters"):
        Settings().validate_runtime_config()
    monkeypatch.setenv("NEXUS_AUTH_SECRET", KEY_V2)

    # 3. Short previous rotation secret rejected in production without exposing secret value
    monkeypatch.setenv("NEXUS_AUTH_PREVIOUS_SECRETS", "k1:short-prev-secret")
    with pytest.raises(RuntimeError, match="NEXUS_AUTH_PREVIOUS_SECRETS") as exc_info:
        Settings().validate_runtime_config()
    assert "short-prev-secret" not in str(exc_info.value)
    monkeypatch.delenv("NEXUS_AUTH_PREVIOUS_SECRETS", raising=False)

    # 4. Production :memory: DB and empty NEXUS_DB_PATH rejected
    monkeypatch.setenv("NEXUS_DB_PATH", ":memory:")
    with pytest.raises(RuntimeError, match=":memory:"):
        Settings().validate_runtime_config()

    monkeypatch.setenv("NEXUS_DB_PATH", "   ")
    with pytest.raises(RuntimeError, match="NEXUS_DB_PATH"):
        Settings().validate_runtime_config()
    monkeypatch.setenv("NEXUS_DB_PATH", str(db_file))

    # 5. Invalid TTL and incomplete bootstrap env rejected
    monkeypatch.setenv("NEXUS_ACCESS_TOKEN_TTL_MINUTES", "abc")
    with pytest.raises(RuntimeError, match="NEXUS_ACCESS_TOKEN_TTL_MINUTES"):
        Settings().validate_runtime_config()
    monkeypatch.setenv("NEXUS_ACCESS_TOKEN_TTL_MINUTES", "30")

    monkeypatch.delenv("NEXUS_BOOTSTRAP_ADMIN_PASSWORD", raising=False)
    with pytest.raises(RuntimeError, match="must both be set together"):
        Settings().validate_runtime_config()
    monkeypatch.setenv("NEXUS_BOOTSTRAP_ADMIN_PASSWORD", ADMIN_PASS)

    # 6. Invalid Redis URL scheme rejected safely without leaking password
    monkeypatch.setenv("NEXUS_RATE_LIMIT_BACKEND", "redis")
    monkeypatch.setenv("NEXUS_REDIS_URL", "http://:super-secret-redis-pw@redis.internal:6379/0")
    with pytest.raises(RuntimeError, match="NEXUS_REDIS_URL") as redis_exc:
        Settings().validate_runtime_config()
    assert "super-secret-redis-pw" not in str(redis_exc.value)


def test_development_defaults_remain_usable_with_sqlite(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Development mode works cleanly out of the box with ephemeral secrets and local SQLite."""
    db_file = tmp_path / "dev_defaults.db"
    monkeypatch.setenv("NEXUS_ENV", "development")
    monkeypatch.setenv("NEXUS_DB_PATH", str(db_file))
    for var in (
        "NEXUS_AUTH_SECRET",
        "NEXUS_AUTH_KEY_ID",
        "NEXUS_AUTH_PREVIOUS_SECRETS",
        "NEXUS_CORS_ORIGINS",
        "NEXUS_BOOTSTRAP_ADMIN_EMAIL",
        "NEXUS_BOOTSTRAP_ADMIN_PASSWORD",
    ):
        monkeypatch.delenv(var, raising=False)

    with TestClient(create_app()) as client:
        assert client.get("/api/v1/health").status_code == 200
        ready = client.get("/api/v1/health/ready")
        assert ready.status_code == 200
        assert ready.json()["status"] == "ready"
        assert ready.json()["database"] == "ok"


def test_jwt_key_rotation_kid_signing_previous_verification_and_revocation(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Verify current `kid` signing, previous-key verification, unknown `kid` rejection, and revocation."""
    db_file = tmp_path / "jwt_rotation.db"
    _set_valid_prod_env(monkeypatch, db_file)
    init_db(db_file)

    with connection_scope(db_file) as conn:
        user = UserRepository.create_user(
            conn, "rotate-user@nexus.test", "Rotate User", hash_password("RotatePass!123"), "ADMIN"
        )

        # Phase 1: issue token under KEY_V1 (kid='k1') AND simulate legacy token without `kid`.
        monkeypatch.setenv("NEXUS_AUTH_SECRET", KEY_V1)
        monkeypatch.setenv("NEXUS_AUTH_KEY_ID", "k1")
        monkeypatch.delenv("NEXUS_AUTH_PREVIOUS_SECRETS", raising=False)
        token_resp_v1 = authenticate_user(conn, "rotate-user@nexus.test", "RotatePass!123")
        token_v1 = token_resp_v1.access_token
        assert jwt.get_unverified_header(token_v1)["kid"] == "k1"

        legacy_jti = "ses-legacy-nokid"
        now_dt = datetime.now(UTC)
        SessionRepository.create_session(
            conn,
            legacy_jti,
            user.id,
            now_dt.isoformat(),
            (now_dt + timedelta(minutes=30)).isoformat(),
        )
        legacy_token_no_kid = jwt.encode(
            {"sub": user.id, "jti": legacy_jti, "iat": int(now_dt.timestamp()), "exp": int((now_dt + timedelta(minutes=30)).timestamp())},
            KEY_V1,
            algorithm="HS256",
        )

        # Phase 2: Rotate current signing key to KEY_V2 (kid='k2') and keep k1:KEY_V1 in PREVIOUS.
        monkeypatch.setenv("NEXUS_AUTH_SECRET", KEY_V2)
        monkeypatch.setenv("NEXUS_AUTH_KEY_ID", "k2")
        monkeypatch.setenv("NEXUS_AUTH_PREVIOUS_SECRETS", f"k1:{KEY_V1}")

        token_resp_v2 = authenticate_user(conn, "rotate-user@nexus.test", "RotatePass!123")
        token_v2 = token_resp_v2.access_token
        assert jwt.get_unverified_header(token_v2)["kid"] == "k2"

        # Tokens signed with current k2, previous k1, and legacy kid-less v1 all validate cleanly.
        assert validate_access_token(conn, token_v2).id == user.id
        assert validate_access_token(conn, token_v1).id == user.id
        assert validate_access_token(conn, legacy_token_no_kid).id == user.id

        # Unknown `kid` is rejected immediately even if signed with a valid secret.
        bad_kid_token = jwt.encode(
            {"sub": user.id, "jti": token_resp_v2.user.session_jti, "exp": int((now_dt + timedelta(minutes=30)).timestamp())},
            KEY_V2,
            algorithm="HS256",
            headers={"kid": "unknown-kid-99"},
        )
        with pytest.raises(AuthenticationError, match="unrecognized signing key"):
            validate_access_token(conn, bad_kid_token)

        # Signature mismatch under known `kid` rejected.
        forged_token = jwt.encode(
            {"sub": user.id, "jti": token_resp_v2.user.session_jti, "exp": int((now_dt + timedelta(minutes=30)).timestamp())},
            "wrong-signing-key-not-in-keyring-32bytes!!",
            algorithm="HS256",
            headers={"kid": "k2"},
        )
        with pytest.raises(AuthenticationError, match="invalid or expired"):
            validate_access_token(conn, forged_token)

        # Server-side session revocation invalidates rotated/previous token immediately.
        revoke_session(conn, token_resp_v1.user.session_jti)
        with pytest.raises(AuthenticationError, match="logged out"):
            validate_access_token(conn, token_v1)

        # Phase 3: Retire k1 -> old k1 tokens & legacy tokens fail cleanly while k2 continues.
        monkeypatch.delenv("NEXUS_AUTH_PREVIOUS_SECRETS", raising=False)
        with pytest.raises(AuthenticationError):
            validate_access_token(conn, legacy_token_no_kid)
        assert validate_access_token(conn, token_v2).id == user.id


def test_readiness_endpoint_db_schema_redis_and_secret_safety(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    """Verify /api/v1/health/ready handles DB, schema, Redis ready/unready states without leaks."""
    db_file = tmp_path / "readiness.db"
    _set_valid_prod_env(monkeypatch, db_file)

    with caplog.at_level(logging.INFO):
        with TestClient(create_app()) as client:
            # 1. SQLite healthy + schema v3 -> 200 ready
            res = client.get("/api/v1/health/ready")
            assert res.status_code == 200
            body = res.json()
            assert body == {
                "status": "ready",
                "database": "ok",
                "schema_version": 3,
                "rate_limit_backend": "sqlite",
                "redis": "not_configured",
                "detail": None,
            }

            # 2. Unsupported schema version -> 503 unready (sanitized)
            with connection_scope(db_file) as c:
                c.execute("PRAGMA user_version = 99;")
            res_bad_schema = client.get("/api/v1/health/ready")
            assert res_bad_schema.status_code == 503
            bad_body = res_bad_schema.json()
            assert bad_body["status"] == "unready"
            assert bad_body["database"] == "schema_incompatible"
            assert str(tmp_path) not in res_bad_schema.text
            assert KEY_V2 not in res_bad_schema.text

            with connection_scope(db_file) as c:
                c.execute("PRAGMA user_version = 3;")

            # 3. Missing DB file -> 503 unready without creating or auto-migrating DB
            db_file.unlink()
            res_missing = client.get("/api/v1/health/ready")
            assert res_missing.status_code == 503
            assert res_missing.json()["database"] == "unavailable"
            assert not db_file.exists()

    # Recreate valid DB cleanly for Redis readiness tests
    init_db(db_file)

    class _MockRedisClient:
        def __init__(self, healthy: bool) -> None:
            self._healthy = healthy

        def ping(self) -> bool:
            if not self._healthy:
                raise ConnectionError("redis connection refused secret://redis:secret@host")
            return True

        def eval(self, *args: object, **kwargs: object) -> list[int]:
            return [1, 60000]

    monkeypatch.setenv("NEXUS_RATE_LIMIT_BACKEND", "redis")
    monkeypatch.setenv("NEXUS_REDIS_URL", "redis://:redis-pw-secret@redis.internal:6379/0")

    with TestClient(create_app()) as client:
        # 4. Redis reachable -> 200 ready
        set_rate_limit_store_override(RedisRateLimitStore(_MockRedisClient(healthy=True)))
        res_redis_ok = client.get("/api/v1/health/ready")
        assert res_redis_ok.status_code == 200
        assert res_redis_ok.json()["redis"] == "ok"

        # 5. Redis unavailable -> 503 unready, zero credentials leaked
        set_rate_limit_store_override(RedisRateLimitStore(_MockRedisClient(healthy=False)))
        res_redis_down = client.get("/api/v1/health/ready")
        assert res_redis_down.status_code == 503
        assert res_redis_down.json()["status"] == "unready"
        assert res_redis_down.json()["redis"] == "unavailable"
        assert "redis-pw-secret" not in res_redis_down.text
        assert "redis-pw-secret" not in caplog.text
        assert KEY_V2 not in caplog.text
