"""Authentication, Argon2id password hashing, JWT sessions, and bootstrap ownership."""

from __future__ import annotations

import sqlite3
import uuid
from datetime import UTC, datetime, timedelta

import jwt
from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError, VerifyMismatchError

from app.core.config import DEMO_WORKSPACE_IDS, WORKSPACE_SEED_CATALOG, settings
from app.db.auth_repository import (
    SessionRepository,
    UserRecord,
    UserRepository,
    WorkspaceMembershipRepository,
)
from app.db.database import DbConnection, DuplicateRecordError, immediate_transaction
from app.db.repositories import WorkspaceRepository
from app.models.auth import (
    AdminResetPasswordRequest,
    AdminUpdateUserRequest,
    AuthenticatedUser,
    ChangePasswordRequest,
    CreateUserRequest,
    PasswordUpdateResponse,
    TokenResponse,
    UserRole,
    UserSummaryResponse,
    WorkspaceMembershipRole,
)

_PASSWORD_HASHER = PasswordHasher()
DEMO_PRINCIPAL_ID = "demo-principal"
DEMO_PRINCIPAL_EMAIL = "demo@nexus-ai.sandbox"
DEMO_PRINCIPAL_NAME = "Public Demo Evaluator"


class AuthenticationError(Exception):
    """Raised when credentials or session tokens fail authentication checks."""


class AuthorizationError(Exception):
    """Raised when an authenticated principal lacks required role or workspace access."""


def _build_demo_authenticated_user(session_jti: str = "") -> AuthenticatedUser:
    """Build the fixed read-only DEMO principal isolated exclusively to ws-demo-* workspaces."""
    demo_roles: dict[str, WorkspaceMembershipRole] = {
        ws_id: "VIEWER" for ws_id in sorted(DEMO_WORKSPACE_IDS)
    }
    return AuthenticatedUser(
        id=DEMO_PRINCIPAL_ID,
        email=DEMO_PRINCIPAL_EMAIL,
        display_name=DEMO_PRINCIPAL_NAME,
        role="DEMO",
        is_active=True,
        workspace_roles=demo_roles,
        session_jti=session_jti,
    )


def hash_password(plain_password: str) -> str:
    """Hash a plaintext password using Argon2id."""
    if len(plain_password) < 10:
        raise ValueError("Password must be at least 10 characters long.")
    return _PASSWORD_HASHER.hash(plain_password)


def verify_password(plain_password: str, password_hash: str) -> bool:
    """Verify a plaintext password against a stored Argon2id hash."""
    try:
        return bool(_PASSWORD_HASHER.verify(password_hash, plain_password))
    except (VerifyMismatchError, InvalidHashError, VerificationError):
        return False


def _to_authenticated_user(
    conn: DbConnection,
    user: UserRecord,
    session_jti: str = "",
) -> AuthenticatedUser:
    roles = WorkspaceMembershipRepository.get_user_workspace_roles(conn, user.id)
    return AuthenticatedUser(
        id=user.id,
        email=user.email,
        display_name=user.display_name,
        role=user.role,
        is_active=user.is_active,
        workspace_roles=roles,
        session_jti=session_jti,
    )


def authenticate_user(
    conn: DbConnection,
    email: str,
    password: str,
) -> TokenResponse:
    """Verify credentials and issue a short-lived revocable JWT access token."""
    user = UserRepository.get_by_email(conn, email)
    if user is None or not user.is_active or not verify_password(password, user.password_hash):
        raise AuthenticationError("Invalid email or password.")

    secret = settings.get_auth_secret()
    kid = settings.auth_key_id
    now_dt = datetime.now(UTC)
    ttl_seconds = settings.access_token_ttl_minutes * 60
    exp_dt = now_dt + timedelta(seconds=ttl_seconds)
    jti = f"ses-{uuid.uuid4().hex}"

    SessionRepository.create_session(
        conn=conn,
        jti=jti,
        user_id=user.id,
        issued_at=now_dt.isoformat(),
        expires_at=exp_dt.isoformat(),
    )

    payload = {
        "sub": user.id,
        "jti": jti,
        "role": user.role,
        "iat": int(now_dt.timestamp()),
        "exp": int(exp_dt.timestamp()),
    }
    token = jwt.encode(payload, secret, algorithm="HS256", headers={"kid": kid})
    return TokenResponse(
        access_token=token,
        expires_in_seconds=ttl_seconds,
        user=_to_authenticated_user(conn, user, session_jti=jti),
    )


def issue_demo_token() -> TokenResponse:
    """Mint a short-lived, stateless HS256 JWT scoped strictly read-only to DEMO_WORKSPACE_IDS."""
    if not settings.demo_enabled:
        raise AuthenticationError("Public demo mode is disabled.")

    secret = settings.get_auth_secret()
    kid = settings.auth_key_id
    now_dt = datetime.now(UTC)
    ttl_seconds = settings.demo_token_ttl_minutes * 60
    exp_dt = now_dt + timedelta(seconds=ttl_seconds)
    jti = f"demo-{uuid.uuid4().hex}"

    payload = {
        "sub": DEMO_PRINCIPAL_ID,
        "jti": jti,
        "role": "DEMO",
        "token_use": "demo",
        "iat": int(now_dt.timestamp()),
        "exp": int(exp_dt.timestamp()),
    }
    token = jwt.encode(payload, secret, algorithm="HS256", headers={"kid": kid})
    return TokenResponse(
        access_token=token,
        expires_in_seconds=ttl_seconds,
        user=_build_demo_authenticated_user(session_jti=jti),
    )


def _decode_verified_jwt_payload(token: str) -> dict[str, object]:
    """Decode and verify HS256 JWT signature, kid, and required claims without DB access."""
    if not token:
        raise AuthenticationError("Authentication credentials were not provided.")

    try:
        header = jwt.get_unverified_header(token)
        keyring, ordered_secrets = settings.get_auth_verification_keyring()
    except (jwt.PyJWTError, RuntimeError) as exc:
        raise AuthenticationError("Authentication token is invalid or expired.") from exc

    raw_kid = header.get("kid")
    if raw_kid is not None:
        if not isinstance(raw_kid, str) or raw_kid not in keyring:
            raise AuthenticationError("Authentication token references an unrecognized signing key.")
        try:
            return jwt.decode(
                token,
                keyring[raw_kid],
                algorithms=["HS256"],
                options={"require": ["sub", "jti", "exp"]},
            )
        except jwt.PyJWTError as exc:
            raise AuthenticationError("Authentication token is invalid or expired.") from exc

    for candidate_secret in ordered_secrets:
        try:
            return jwt.decode(
                token,
                candidate_secret,
                algorithms=["HS256"],
                options={"require": ["sub", "jti", "exp"]},
            )
        except jwt.PyJWTError:
            continue
    raise AuthenticationError("Authentication token is invalid or expired.")


def validate_stateless_demo_token(token: str) -> AuthenticatedUser | None:
    """Validate signature and feature flag if token is a DEMO token; return None for normal tokens."""
    payload = _decode_verified_jwt_payload(token)
    if payload.get("role") != "DEMO" and payload.get("token_use") != "demo":
        return None
    user_id = str(payload.get("sub") or "")
    jti = str(payload.get("jti") or "")
    if (
        payload.get("role") != "DEMO"
        or payload.get("token_use") != "demo"
        or user_id != DEMO_PRINCIPAL_ID
        or not jti.startswith("demo-")
    ):
        raise AuthenticationError("Authentication token is invalid or expired.")
    if not settings.demo_enabled:
        raise AuthenticationError("Public demo mode is disabled.")
    return _build_demo_authenticated_user(session_jti=jti)


def validate_access_token(conn: DbConnection, token: str) -> AuthenticatedUser:
    """Decode JWT signature/expiration (supporting kid-based key rotation) and confirm session state."""
    demo_user = validate_stateless_demo_token(token)
    if demo_user is not None:
        return demo_user

    payload = _decode_verified_jwt_payload(token)
    user_id = str(payload.get("sub") or "")
    jti = str(payload.get("jti") or "")
    now_iso = datetime.now(UTC).isoformat()

    if not user_id or not jti or not SessionRepository.is_session_active(conn, jti, user_id, now_iso):
        raise AuthenticationError("Session has expired or been logged out.")

    user = UserRepository.get_by_id(conn, user_id)
    if user is None or not user.is_active or user.role == "DEMO":
        raise AuthenticationError("User account is inactive or no longer exists.")

    return _to_authenticated_user(conn, user, session_jti=jti)


def revoke_session(conn: DbConnection, jti: str) -> None:
    """Invalidate the active session token immediately on logout."""
    if jti:
        SessionRepository.revoke_session(conn, jti)


def create_user_account(
    conn: DbConnection,
    request: CreateUserRequest,
) -> UserSummaryResponse:
    """Provision a user account (ADMIN-only via API or bootstrap CLI)."""
    if request.role == "DEMO":
        raise ValueError("Cannot provision persistent accounts with the synthetic DEMO role.")
    pw_hash = hash_password(request.password)
    with immediate_transaction(conn, lock_scope="global:auth_admin"):
        existing = UserRepository.get_by_email(conn, request.email)
        if existing is not None:
            raise ValueError(f"User with email '{request.email}' already exists.")

        try:
            record = UserRepository.create_user(
                conn=conn,
                email=request.email,
                display_name=request.display_name,
                password_hash=pw_hash,
                role=request.role,
            )
        except (DuplicateRecordError, sqlite3.IntegrityError) as exc:
            err_msg = str(exc).lower()
            constraint = getattr(exc, "constraint_name", None)
            if (
                constraint == "users_email_key"
                or "unique constraint failed: users.email" in err_msg
                or isinstance(exc, DuplicateRecordError)
            ):
                raise ValueError(f"User with email '{request.email}' already exists.") from exc
            raise
    return UserSummaryResponse(
        id=record.id,
        email=record.email,
        display_name=record.display_name,
        role=record.role,
        is_active=record.is_active,
        workspace_roles={},
        created_at=record.created_at,
    )


def list_user_accounts(conn: DbConnection) -> list[UserSummaryResponse]:
    """List all provisioned users with their workspace RBAC assignments."""
    users = UserRepository.list_users(conn)
    return [
        UserSummaryResponse(
            id=u.id,
            email=u.email,
            display_name=u.display_name,
            role=u.role,
            is_active=u.is_active,
            workspace_roles=WorkspaceMembershipRepository.get_user_workspace_roles(conn, u.id),
            created_at=u.created_at,
        )
        for u in users
    ]


def update_user_lifecycle(
    conn: DbConnection,
    target_user_id: str,
    request: AdminUpdateUserRequest,
    *,
    actor_user_id: str,
) -> UserSummaryResponse:
    """Update a user's active flag or global role and revoke sessions on privilege/activation transitions."""
    with immediate_transaction(conn, lock_scope="global:auth_admin"):
        target = UserRepository.get_by_id(conn, target_user_id, for_update=True)
        if target is None:
            raise ValueError(f"User '{target_user_id}' was not found.")

        next_active = target.is_active if request.is_active is None else request.is_active
        next_role = target.role if request.role is None else request.role
        if next_role == "DEMO":
            raise ValueError("Cannot assign the synthetic DEMO role to persistent accounts.")

        if target_user_id == actor_user_id and (not next_active or next_role != "ADMIN"):
            raise ValueError(
                "Administrators cannot deactivate or demote their own active account."
            )

        if target.role == "ADMIN" and target.is_active and (not next_active or next_role != "ADMIN"):
            if UserRepository.count_admins(conn) <= 1:
                raise ValueError("Cannot deactivate or demote the last active administrator.")

        updated = UserRepository.update_user_status_and_role(
            conn=conn,
            user_id=target_user_id,
            role=request.role,
            is_active=request.is_active,
        )
        if updated is None:
            raise ValueError(f"User '{target_user_id}' was not found.")

        # Revoke all existing sessions on deactivation, reactivation (forces fresh login),
        # or global role change so no prior session survives account transitions.
        if (
            not next_active
            or (not target.is_active and next_active)
            or next_role != target.role
        ):
            SessionRepository.revoke_all_user_sessions(conn, target_user_id)

        workspace_roles = WorkspaceMembershipRepository.get_user_workspace_roles(conn, updated.id)

    return UserSummaryResponse(
        id=updated.id,
        email=updated.email,
        display_name=updated.display_name,
        role=updated.role,
        is_active=updated.is_active,
        workspace_roles=workspace_roles,
        created_at=updated.created_at,
    )


def admin_reset_user_password(
    conn: DbConnection,
    target_user_id: str,
    request: AdminResetPasswordRequest,
) -> PasswordUpdateResponse:
    """Reset a user's password (ADMIN-only) and revoke all existing active sessions."""
    with immediate_transaction(conn, lock_scope=f"user:{target_user_id}"):
        target = UserRepository.get_by_id(conn, target_user_id, for_update=True)
        if target is None:
            raise ValueError(f"User '{target_user_id}' was not found.")

        pw_hash = hash_password(request.new_password)
        UserRepository.update_password_hash(conn, target_user_id, pw_hash)
        revoked = SessionRepository.revoke_all_user_sessions(conn, target_user_id)
    return PasswordUpdateResponse(
        updated=True,
        sessions_revoked=revoked,
        message="Password reset completed and all existing sessions revoked.",
    )


def change_own_password(
    conn: DbConnection,
    user: AuthenticatedUser,
    request: ChangePasswordRequest,
) -> PasswordUpdateResponse:
    """Rotate the authenticated caller's password after verifying current credentials and revoke sessions."""
    if user.role == "DEMO":
        raise AuthorizationError("Password changes are disabled in read-only demo mode.")
    with immediate_transaction(conn, lock_scope=f"user:{user.id}"):
        record = UserRepository.get_by_id(conn, user.id, for_update=True)
        if record is None or not record.is_active or not verify_password(
            request.current_password, record.password_hash
        ):
            raise AuthenticationError("Current password is incorrect.")

        pw_hash = hash_password(request.new_password)
        UserRepository.update_password_hash(conn, user.id, pw_hash)
        revoked = SessionRepository.revoke_all_user_sessions(conn, user.id)
    return PasswordUpdateResponse(
        updated=True,
        sessions_revoked=revoked,
        message="Password updated and all existing sessions revoked; please sign in again.",
    )


def assign_workspace_member(
    conn: DbConnection,
    workspace_id: str,
    user_id: str,
    role: WorkspaceMembershipRole,
    actor_id: str,
) -> dict[str, str]:
    """Assign OWNER or VIEWER access on a workspace to a user."""
    if WorkspaceRepository.get_workspace(conn, workspace_id) is None:
        raise ValueError(f"Workspace '{workspace_id}' was not found.")
    if UserRepository.get_by_id(conn, user_id) is None:
        raise ValueError(f"User '{user_id}' was not found.")
    return WorkspaceMembershipRepository.assign_role(conn, workspace_id, user_id, role, actor_id)


def revoke_workspace_member(
    conn: DbConnection,
    workspace_id: str,
    user_id: str,
) -> None:
    """Revoke a user's explicit workspace membership."""
    if WorkspaceRepository.get_workspace(conn, workspace_id) is None:
        raise ValueError(f"Workspace '{workspace_id}' was not found.")
    removed = WorkspaceMembershipRepository.remove_membership(conn, workspace_id, user_id)
    if not removed:
        raise ValueError(
            f"Membership for user '{user_id}' in workspace '{workspace_id}' was not found."
        )


def authorize_workspace_access(
    user: AuthenticatedUser,
    workspace_id: str,
    *,
    require_write: bool = False,
) -> UserRole:
    """Enforce workspace-level RBAC. Raises AuthorizationError on any violation."""
    if user.role == "DEMO":
        if not settings.demo_enabled:
            raise AuthorizationError("Public demo mode is disabled.")
        if workspace_id not in DEMO_WORKSPACE_IDS:
            raise AuthorizationError(
                f"Demo access is restricted to synthetic demo workspaces; workspace '{workspace_id}' is forbidden."
            )
        if require_write:
            raise AuthorizationError(
                f"Public demo sessions are read-only and cannot modify workspace '{workspace_id}'."
            )
        return "VIEWER"

    if user.role == "ADMIN":
        return "ADMIN"

    ws_role = user.workspace_roles.get(workspace_id)
    if ws_role is None:
        raise AuthorizationError(
            f"User does not have access to workspace '{workspace_id}'."
        )
    if require_write and ws_role != "OWNER":
        raise AuthorizationError(
            f"Workspace role '{ws_role}' is read-only and cannot modify workspace '{workspace_id}'."
        )
    return ws_role


def assign_seeded_workspace_ownership(
    conn: DbConnection,
    user_id: str,
    assigned_by: str = "system:bootstrap",
    role: WorkspaceMembershipRole = "OWNER",
) -> list[str]:
    """Explicitly grant membership on existing seeded workspaces without altering architecture data."""
    assigned: list[str] = []
    for spec in WORKSPACE_SEED_CATALOG:
        if WorkspaceRepository.get_workspace(conn, spec.id) is not None:
            WorkspaceMembershipRepository.assign_role(
                conn=conn,
                workspace_id=spec.id,
                user_id=user_id,
                role=role,
                assigned_by=assigned_by,
            )
            assigned.append(spec.id)
    return assigned


def bootstrap_admin_from_env(conn: DbConnection) -> str | None:
    """Idempotently provision an initial ADMIN and assign seeded workspace ownership when configured."""
    email = settings.bootstrap_admin_email
    password = settings.bootstrap_admin_password
    if not email or not password:
        return None

    with immediate_transaction(conn, lock_scope="global:auth_admin"):
        existing = UserRepository.get_by_email(conn, email)
        if existing is None:
            if UserRepository.count_admins(conn) > 0:
                return None
            record = UserRepository.create_user(
                conn=conn,
                email=email,
                display_name=settings.bootstrap_admin_name,
                password_hash=hash_password(password),
                role="ADMIN",
            )
            user_id = record.id
        else:
            if existing.role != "ADMIN" or not existing.is_active:
                raise AuthorizationError(
                    "NEXUS_BOOTSTRAP_ADMIN_EMAIL refers to an existing non-ADMIN or inactive account; "
                    "refusing to assign seeded workspace ownership."
                )
            user_id = existing.id

        assign_seeded_workspace_ownership(conn, user_id=user_id, assigned_by="system:env-bootstrap")
        return user_id
