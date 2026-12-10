"""Shared FastAPI dependencies for database sessions, domain errors, auth, RBAC, and rate limits."""

from __future__ import annotations

from collections.abc import Iterator

from fastapi import Depends, HTTPException, Request, Response, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer

from app.core.logging_utils import emit_security_audit_event
from app.db.database import DbConnection, connection_scope
from app.models.auth import AuthenticatedUser
from app.services.auth_service import (
    AuthenticationError,
    AuthorizationError,
    authorize_workspace_access,
    validate_access_token,
    validate_stateless_demo_token,
)
from app.services.rate_limit_service import (
    RateLimitBackendUnavailable,
    RateLimitPolicyName,
    check_rate_limit,
    resolve_client_ip,
)

_BEARER_SCHEME = HTTPBearer(auto_error=False)


def get_db() -> Iterator[DbConnection]:
    """Yield a transactional database connection for the duration of the request."""
    with connection_scope() as conn:
        yield conn


def map_domain_error(exc: ValueError) -> HTTPException:
    """Translate domain ValueError exceptions into appropriate 404 or 400 HTTP errors."""
    msg = str(exc)
    lowered = msg.lower()
    if "not found" in lowered or "does not exist" in lowered or "unknown " in lowered:
        return HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=msg)
    return HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=msg)


def get_current_user(
    credentials: HTTPAuthorizationCredentials | None = Depends(_BEARER_SCHEME),
    conn: DbConnection = Depends(get_db),
) -> AuthenticatedUser:
    """Validate Bearer JWT and server-side session state."""
    if credentials is None or credentials.scheme.lower() != "bearer":
        emit_security_audit_event(
            event_type="auth.token.missing",
            outcome="failure",
        )
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Missing authentication credentials.",
            headers={"WWW-Authenticate": "Bearer"},
        )
    try:
        return validate_access_token(conn, credentials.credentials)
    except AuthenticationError as exc:
        emit_security_audit_event(
            event_type="auth.token.invalid",
            outcome="failure",
        )
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail=str(exc),
            headers={"WWW-Authenticate": "Bearer"},
        ) from exc


def resolve_optional_bearer_user(request: Request) -> AuthenticatedUser | None:
    """Inspect optional Bearer JWT on a Request without opening a DB connection when omitted."""
    auth_header = request.headers.get("authorization")
    if not auth_header:
        return None
    scheme, _, token = auth_header.partition(" ")
    if scheme.lower() != "bearer" or not token.strip():
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid authentication scheme.",
            headers={"WWW-Authenticate": "Bearer"},
        )
    clean_token = token.strip()
    try:
        demo_user = validate_stateless_demo_token(clean_token)
        if demo_user is not None:
            return demo_user
    except AuthenticationError as exc:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail=str(exc),
            headers={"WWW-Authenticate": "Bearer"},
        ) from exc
    with connection_scope() as conn:
        try:
            return validate_access_token(conn, clean_token)
        except AuthenticationError as exc:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail=str(exc),
                headers={"WWW-Authenticate": "Bearer"},
            ) from exc


def require_admin(
    current_user: AuthenticatedUser = Depends(get_current_user),
) -> AuthenticatedUser:
    """Restrict administrative operations strictly to ADMIN accounts."""
    if current_user.role != "ADMIN":
        emit_security_audit_event(
            event_type="authz.admin.denied",
            outcome="denied",
            actor_id=current_user.id,
            actor_role=current_user.role,
        )
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Administrator role is required for this operation.",
        )
    return current_user


def require_workspace_read(
    workspace_id: str,
    current_user: AuthenticatedUser = Depends(get_current_user),
) -> AuthenticatedUser:
    """Verify the authenticated user has read access (ADMIN, OWNER, or VIEWER) on workspace_id."""
    try:
        authorize_workspace_access(current_user, workspace_id, require_write=False)
    except AuthorizationError as exc:
        emit_security_audit_event(
            event_type="authz.workspace_read.denied",
            outcome="denied",
            actor_id=current_user.id,
            actor_role=current_user.role,
            workspace_id=workspace_id,
        )
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=str(exc),
        ) from exc
    return current_user


def require_workspace_write(
    workspace_id: str,
    current_user: AuthenticatedUser = Depends(get_current_user),
) -> AuthenticatedUser:
    """Verify the authenticated user has write access (ADMIN or assigned OWNER) on workspace_id."""
    try:
        authorize_workspace_access(current_user, workspace_id, require_write=True)
    except AuthorizationError as exc:
        emit_security_audit_event(
            event_type="authz.workspace_write.denied",
            outcome="denied",
            actor_id=current_user.id,
            actor_role=current_user.role,
            workspace_id=workspace_id,
        )
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=str(exc),
        ) from exc
    return current_user


def _apply_rate_limit(
    policy_name: RateLimitPolicyName,
    *,
    subject_key: str,
    scope_kind: str,
    request: Request,
    response: Response,
    actor_id: str | None = None,
    actor_role: str | None = None,
) -> None:
    from app.core.metrics import record_rate_limit_decision

    try:
        decision = check_rate_limit(
            policy_name,
            subject_key=subject_key,
            scope_kind=scope_kind,  # type: ignore[arg-type]
        )
    except RateLimitBackendUnavailable as exc:
        record_rate_limit_decision(policy_name, "backend_unavailable")
        emit_security_audit_event(
            event_type="rate_limit.backend_unavailable",
            outcome="denied",
            actor_id=actor_id,
            actor_role=actor_role,
            details={"policy": policy_name, "scope_kind": scope_kind},
        )
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Rate-limiting service temporarily unavailable. Please retry shortly.",
            headers={"Retry-After": "5"},
        ) from exc

    rate_headers = {
        "X-RateLimit-Limit": str(decision.limit),
        "X-RateLimit-Remaining": str(decision.remaining),
        "X-RateLimit-Reset": str(decision.reset_epoch_seconds),
    }
    if not decision.allowed:
        record_rate_limit_decision(policy_name, "rejected")
        rate_headers["Retry-After"] = str(decision.retry_after_seconds)
        emit_security_audit_event(
            event_type="rate_limit.rejected",
            outcome="denied",
            actor_id=actor_id,
            actor_role=actor_role,
            details={
                "policy": policy_name,
                "scope_kind": scope_kind,
                "limit": decision.limit,
                "retry_after_seconds": decision.retry_after_seconds,
            },
        )
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail=f"Rate limit exceeded for '{policy_name}'. Retry in {decision.retry_after_seconds} seconds.",
            headers=rate_headers,
        )
    record_rate_limit_decision(policy_name, "allowed")
    request.state.rate_limit_headers = rate_headers
    for k, v in rate_headers.items():
        response.headers[k] = v


def enforce_login_rate_limit(
    request: Request,
    response: Response,
) -> None:
    """Enforce IP-normalized rate limits on unauthenticated login requests."""
    client_ip = resolve_client_ip(request)
    _apply_rate_limit(
        "auth_login",
        subject_key=client_ip,
        scope_kind="ip",
        request=request,
        response=response,
    )


def enforce_auth_sensitive_rate_limit(
    request: Request,
    response: Response,
    current_user: AuthenticatedUser = Depends(get_current_user),
) -> None:
    """Enforce per-user rate limits on user management and credential change operations."""
    _apply_rate_limit(
        "auth_sensitive",
        subject_key=current_user.id,
        scope_kind="user",
        request=request,
        response=response,
        actor_id=current_user.id,
        actor_role=current_user.role,
    )


def enforce_analysis_rate_limit(
    request: Request,
    response: Response,
    current_user: AuthenticatedUser = Depends(get_current_user),
) -> None:
    """Enforce per-user (or per-IP for DEMO sessions) rate limits on CPU-intensive endpoints."""
    if current_user.role == "DEMO":
        client_ip = resolve_client_ip(request)
        _apply_rate_limit(
            "analysis",
            subject_key=f"demo:{client_ip}",
            scope_kind="ip",
            request=request,
            response=response,
            actor_id=current_user.id,
            actor_role=current_user.role,
        )
        return

    _apply_rate_limit(
        "analysis",
        subject_key=current_user.id,
        scope_kind="user",
        request=request,
        response=response,
        actor_id=current_user.id,
        actor_role=current_user.role,
    )


def enforce_mutation_rate_limit(
    request: Request,
    response: Response,
    current_user: AuthenticatedUser = Depends(get_current_user),
) -> None:
    """Enforce per-user rate limits on operational state-mutating workspace endpoints."""
    _apply_rate_limit(
        "mutation",
        subject_key=current_user.id,
        scope_kind="user",
        request=request,
        response=response,
        actor_id=current_user.id,
        actor_role=current_user.role,
    )
