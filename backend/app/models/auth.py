"""Pydantic schemas for authentication, session management, and workspace RBAC."""

from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, Field, field_validator, model_validator

UserRole = Literal["ADMIN", "OWNER", "VIEWER", "DEMO"]
PersistentUserRole = Literal["ADMIN", "OWNER", "VIEWER"]
WorkspaceMembershipRole = Literal["OWNER", "VIEWER"]


class DemoStatusResponse(BaseModel):
    """Publicly safe feature-flag metadata describing read-only demo availability."""

    enabled: bool
    workspace_ids: list[str] = Field(default_factory=list)
    token_ttl_minutes: int


class AuthenticatedUser(BaseModel):
    """Verified caller identity and workspace role map attached to authenticated requests."""

    id: str
    email: str
    display_name: str
    role: UserRole
    is_active: bool = True
    workspace_roles: dict[str, WorkspaceMembershipRole] = Field(default_factory=dict)
    session_jti: str = ""


class LoginRequest(BaseModel):
    """Email and password credential submission."""

    email: str = Field(..., min_length=3, max_length=254)
    password: str = Field(..., min_length=1, max_length=128)

    @field_validator("email")
    @classmethod
    def normalize_email(cls, value: str) -> str:
        cleaned = value.strip().lower()
        if "@" not in cleaned or "." not in cleaned.split("@", 1)[-1]:
            raise ValueError("Invalid email address format.")
        return cleaned


class TokenResponse(BaseModel):
    """Short-lived JWT bearer token response with user identity summary."""

    access_token: str
    token_type: Literal["bearer"] = "bearer"
    expires_in_seconds: int
    user: AuthenticatedUser


class LogoutResponse(BaseModel):
    """Confirmation of session token invalidation."""

    logged_out: bool
    message: str


class CreateUserRequest(BaseModel):
    """Admin-only user provisioning schema (public registration disabled)."""

    email: str = Field(..., min_length=3, max_length=254)
    display_name: str = Field(..., min_length=1, max_length=120)
    password: str = Field(..., min_length=10, max_length=128)
    role: PersistentUserRole

    @field_validator("password")
    @classmethod
    def validate_password_non_blank(cls, value: str) -> str:
        if not value.strip():
            raise ValueError("Password must not be blank.")
        return value

    @field_validator("email")
    @classmethod
    def normalize_email(cls, value: str) -> str:
        cleaned = value.strip().lower()
        local, _, domain = cleaned.partition("@")
        if not local or "." not in domain:
            raise ValueError("Invalid email address format.")
        return cleaned

    @field_validator("display_name")
    @classmethod
    def clean_name(cls, value: str) -> str:
        stripped = value.strip()
        if not stripped:
            raise ValueError("display_name must not be blank.")
        return stripped


class UserSummaryResponse(BaseModel):
    """Public-safe user representation (never exposes password hashes)."""

    id: str
    email: str
    display_name: str
    role: UserRole
    is_active: bool
    workspace_roles: dict[str, WorkspaceMembershipRole]
    created_at: str


class UsersListResponse(BaseModel):
    """Admin-only list of provisioned users."""

    users: list[UserSummaryResponse]


class AdminUpdateUserRequest(BaseModel):
    """Admin-only account lifecycle update payload (activation state and/or global role)."""

    is_active: bool | None = None
    role: PersistentUserRole | None = None

    @model_validator(mode="after")
    def require_at_least_one_field(self) -> "AdminUpdateUserRequest":
        if self.is_active is None and self.role is None:
            raise ValueError("At least one of 'is_active' or 'role' must be provided.")
        return self


class AdminResetPasswordRequest(BaseModel):
    """Admin-only forced password reset payload."""

    new_password: str = Field(..., min_length=10, max_length=128)

    @field_validator("new_password")
    @classmethod
    def validate_non_blank(cls, value: str) -> str:
        if not value.strip():
            raise ValueError("new_password must not be blank.")
        return value


class ChangePasswordRequest(BaseModel):
    """Authenticated self-service password rotation payload."""

    current_password: str = Field(..., min_length=1, max_length=128)
    new_password: str = Field(..., min_length=10, max_length=128)

    @field_validator("new_password")
    @classmethod
    def validate_non_blank(cls, value: str) -> str:
        if not value.strip():
            raise ValueError("new_password must not be blank.")
        return value

    @model_validator(mode="after")
    def reject_identical_password(self) -> "ChangePasswordRequest":
        if self.new_password == self.current_password:
            raise ValueError("new_password must differ from current_password.")
        return self


class PasswordUpdateResponse(BaseModel):
    """Confirmation of credential rotation and session invalidation."""

    updated: bool
    sessions_revoked: int
    message: str


class WorkspaceMembershipAssignRequest(BaseModel):
    """Admin-only workspace role assignment payload."""

    role: WorkspaceMembershipRole


class WorkspaceMembershipResponse(BaseModel):
    """Workspace assignment confirmation."""

    workspace_id: str
    user_id: str
    role: WorkspaceMembershipRole
    assigned_by: str
    created_at: str
