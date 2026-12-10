"""Authentication, session management, and admin RBAC endpoints."""

from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, status

from app.db.database import DbConnection

from app.api.v1.deps import (
    enforce_auth_sensitive_rate_limit,
    enforce_login_rate_limit,
    get_current_user,
    get_db,
    map_domain_error,
    require_admin,
)
from app.core.config import DEMO_WORKSPACE_IDS, settings
from app.core.logging_utils import emit_security_audit_event
from app.models.auth import (
    AdminResetPasswordRequest,
    AdminUpdateUserRequest,
    AuthenticatedUser,
    ChangePasswordRequest,
    CreateUserRequest,
    DemoStatusResponse,
    LoginRequest,
    LogoutResponse,
    PasswordUpdateResponse,
    TokenResponse,
    UserSummaryResponse,
    UsersListResponse,
    WorkspaceMembershipAssignRequest,
    WorkspaceMembershipResponse,
)
from app.services.auth_service import (
    AuthenticationError,
    AuthorizationError,
    admin_reset_user_password,
    assign_workspace_member,
    authenticate_user,
    change_own_password,
    create_user_account,
    issue_demo_token,
    list_user_accounts,
    revoke_session,
    revoke_workspace_member,
    update_user_lifecycle,
)

router = APIRouter(prefix="/auth", tags=["Authentication & RBAC"])


@router.post(
    "/login",
    response_model=TokenResponse,
    summary="Authenticate user and issue a short-lived session token",
)
def login(
    payload: LoginRequest,
    _: None = Depends(enforce_login_rate_limit),
    conn: DbConnection = Depends(get_db),
) -> TokenResponse:
    try:
        token_res = authenticate_user(conn, payload.email, payload.password)
        emit_security_audit_event(
            event_type="auth.login.success",
            outcome="success",
            actor_id=token_res.user.id,
            actor_role=token_res.user.role,
        )
        return token_res
    except AuthenticationError as exc:
        emit_security_audit_event(
            event_type="auth.login.failure",
            outcome="failure",
        )
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail=str(exc),
            headers={"WWW-Authenticate": "Bearer"},
        ) from exc


@router.get(
    "/demo",
    response_model=DemoStatusResponse,
    summary="Check whether public read-only recruiter demo mode is enabled",
)
def get_demo_status() -> DemoStatusResponse:
    enabled = settings.demo_enabled
    return DemoStatusResponse(
        enabled=enabled,
        workspace_ids=sorted(DEMO_WORKSPACE_IDS) if enabled else [],
        token_ttl_minutes=settings.demo_token_ttl_minutes,
    )


@router.post(
    "/demo",
    response_model=TokenResponse,
    summary="Issue a short-lived, stateless, read-only demo session token",
)
def start_demo_session(
    _: None = Depends(enforce_login_rate_limit),
) -> TokenResponse:
    if not settings.demo_enabled:
        emit_security_audit_event(
            event_type="auth.demo.disabled",
            outcome="denied",
        )
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Public demo mode is disabled.",
        )
    try:
        token_res = issue_demo_token()
    except AuthenticationError as exc:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=str(exc),
        ) from exc
    emit_security_audit_event(
        event_type="auth.demo.issued",
        outcome="success",
        actor_id=token_res.user.id,
        actor_role=token_res.user.role,
    )
    return token_res


@router.post(
    "/logout",
    response_model=LogoutResponse,
    summary="Revoke the active authentication session immediately",
)
def logout(
    current_user: AuthenticatedUser = Depends(get_current_user),
    conn: DbConnection = Depends(get_db),
) -> LogoutResponse:
    if current_user.role == "DEMO":
        emit_security_audit_event(
            event_type="auth.demo.logout",
            outcome="success",
            actor_id=current_user.id,
            actor_role=current_user.role,
        )
        return LogoutResponse(logged_out=True, message="Demo session cleared.")
    revoke_session(conn, current_user.session_jti)
    emit_security_audit_event(
        event_type="auth.logout",
        outcome="success",
        actor_id=current_user.id,
        actor_role=current_user.role,
    )
    return LogoutResponse(logged_out=True, message="Session invalidated.")


@router.get(
    "/me",
    response_model=AuthenticatedUser,
    summary="Return the currently authenticated user and workspace roles",
)
def read_current_user(
    current_user: AuthenticatedUser = Depends(get_current_user),
) -> AuthenticatedUser:
    return current_user


@router.get(
    "/users",
    response_model=UsersListResponse,
    summary="List provisioned user accounts (ADMIN only)",
)
def list_users(
    _: AuthenticatedUser = Depends(require_admin),
    conn: DbConnection = Depends(get_db),
) -> UsersListResponse:
    return UsersListResponse(users=list_user_accounts(conn))


@router.post(
    "/users",
    response_model=UserSummaryResponse,
    status_code=status.HTTP_201_CREATED,
    summary="Create a new user account (ADMIN only; public registration disabled)",
)
def create_user(
    payload: CreateUserRequest,
    admin_user: AuthenticatedUser = Depends(require_admin),
    __: None = Depends(enforce_auth_sensitive_rate_limit),
    conn: DbConnection = Depends(get_db),
) -> UserSummaryResponse:
    try:
        created = create_user_account(conn, payload)
        emit_security_audit_event(
            event_type="auth.user.created",
            outcome="success",
            actor_id=admin_user.id,
            actor_role=admin_user.role,
            target_id=created.id,
            details={"assigned_role": created.role},
        )
        return created
    except ValueError as exc:
        raise map_domain_error(exc) from exc


@router.patch(
    "/users/{user_id}",
    response_model=UserSummaryResponse,
    summary="Activate, deactivate, or update global role of a user account (ADMIN only)",
)
def patch_user_account(
    user_id: str,
    payload: AdminUpdateUserRequest,
    admin_user: AuthenticatedUser = Depends(require_admin),
    _: None = Depends(enforce_auth_sensitive_rate_limit),
    conn: DbConnection = Depends(get_db),
) -> UserSummaryResponse:
    try:
        updated = update_user_lifecycle(
            conn=conn,
            target_user_id=user_id,
            request=payload,
            actor_user_id=admin_user.id,
        )
        emit_security_audit_event(
            event_type="auth.user.lifecycle_updated",
            outcome="success",
            actor_id=admin_user.id,
            actor_role=admin_user.role,
            target_id=updated.id,
            details={"is_active": updated.is_active, "role": updated.role},
        )
        return updated
    except ValueError as exc:
        raise map_domain_error(exc) from exc


@router.post(
    "/users/{user_id}/reset-password",
    response_model=PasswordUpdateResponse,
    summary="Reset a user's password and revoke all existing sessions (ADMIN only)",
)
def reset_user_password(
    user_id: str,
    payload: AdminResetPasswordRequest,
    admin_user: AuthenticatedUser = Depends(require_admin),
    __: None = Depends(enforce_auth_sensitive_rate_limit),
    conn: DbConnection = Depends(get_db),
) -> PasswordUpdateResponse:
    try:
        result = admin_reset_user_password(conn, user_id, payload)
        emit_security_audit_event(
            event_type="auth.password.admin_reset",
            outcome="success",
            actor_id=admin_user.id,
            actor_role=admin_user.role,
            target_id=user_id,
            details={"sessions_revoked": result.sessions_revoked},
        )
        return result
    except ValueError as exc:
        raise map_domain_error(exc) from exc


@router.post(
    "/change-password",
    response_model=PasswordUpdateResponse,
    summary="Change authenticated caller's password and revoke all existing sessions",
)
def change_password(
    payload: ChangePasswordRequest,
    current_user: AuthenticatedUser = Depends(get_current_user),
    _: None = Depends(enforce_auth_sensitive_rate_limit),
    conn: DbConnection = Depends(get_db),
) -> PasswordUpdateResponse:
    if current_user.role == "DEMO":
        emit_security_audit_event(
            event_type="auth.password.demo_denied",
            outcome="denied",
            actor_id=current_user.id,
            actor_role=current_user.role,
        )
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Password changes are disabled in read-only demo mode.",
        )
    try:
        result = change_own_password(conn, current_user, payload)
        emit_security_audit_event(
            event_type="auth.password.changed",
            outcome="success",
            actor_id=current_user.id,
            actor_role=current_user.role,
            target_id=current_user.id,
            details={"sessions_revoked": result.sessions_revoked},
        )
        return result
    except AuthorizationError as exc:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=str(exc),
        ) from exc
    except AuthenticationError as exc:
        emit_security_audit_event(
            event_type="auth.password.change_failed",
            outcome="failure",
            actor_id=current_user.id,
            actor_role=current_user.role,
            target_id=current_user.id,
        )
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail=str(exc),
            headers={"WWW-Authenticate": "Bearer"},
        ) from exc
    except ValueError as exc:
        raise map_domain_error(exc) from exc


@router.put(
    "/workspaces/{workspace_id}/members/{user_id}",
    response_model=WorkspaceMembershipResponse,
    summary="Assign OWNER or VIEWER role for a user on a workspace (ADMIN only)",
)
def assign_workspace_membership(
    workspace_id: str,
    user_id: str,
    payload: WorkspaceMembershipAssignRequest,
    admin_user: AuthenticatedUser = Depends(require_admin),
    _: None = Depends(enforce_auth_sensitive_rate_limit),
    conn: DbConnection = Depends(get_db),
) -> WorkspaceMembershipResponse:
    try:
        record = assign_workspace_member(
            conn=conn,
            workspace_id=workspace_id,
            user_id=user_id,
            role=payload.role,
            actor_id=admin_user.id,
        )
        emit_security_audit_event(
            event_type="auth.membership.assigned",
            outcome="success",
            actor_id=admin_user.id,
            actor_role=admin_user.role,
            workspace_id=workspace_id,
            target_id=user_id,
            details={"workspace_role": payload.role},
        )
    except ValueError as exc:
        raise map_domain_error(exc) from exc
    return WorkspaceMembershipResponse.model_validate(record)


@router.delete(
    "/workspaces/{workspace_id}/members/{user_id}",
    response_model=dict[str, bool],
    summary="Revoke a user's membership on a workspace (ADMIN only)",
)
def delete_workspace_membership(
    workspace_id: str,
    user_id: str,
    admin_user: AuthenticatedUser = Depends(require_admin),
    __: None = Depends(enforce_auth_sensitive_rate_limit),
    conn: DbConnection = Depends(get_db),
) -> dict[str, bool]:
    try:
        revoke_workspace_member(conn, workspace_id, user_id)
        emit_security_audit_event(
            event_type="auth.membership.revoked",
            outcome="success",
            actor_id=admin_user.id,
            actor_role=admin_user.role,
            workspace_id=workspace_id,
            target_id=user_id,
        )
    except ValueError as exc:
        raise map_domain_error(exc) from exc
    return {"removed": True}
