"""Typed database repositories for users, workspace memberships, and auth sessions."""

from __future__ import annotations

import uuid
from collections.abc import Mapping
from dataclasses import dataclass
from typing import Any

from app.db.database import DbConnection
from app.db.repositories import utc_now_iso
from app.models.auth import UserRole, WorkspaceMembershipRole


@dataclass(frozen=True)
class UserRecord:
    """Internal database user record including password hash."""

    id: str
    email: str
    display_name: str
    password_hash: str
    role: UserRole
    is_active: bool
    created_at: str
    updated_at: str


class UserRepository:
    """CRUD helpers for authenticated principals."""

    @staticmethod
    def create_user(
        conn: DbConnection,
        email: str,
        display_name: str,
        password_hash: str,
        role: UserRole,
        is_active: bool = True,
    ) -> UserRecord:
        now = utc_now_iso()
        user_id = f"usr-{uuid.uuid4().hex[:12]}"
        normalized_email = email.strip().lower()
        conn.execute(
            """
            INSERT INTO users (
                id, email, display_name, password_hash, role, is_active, created_at, updated_at
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                user_id,
                normalized_email,
                display_name.strip(),
                password_hash,
                role,
                1 if is_active else 0,
                now,
                now,
            ),
        )
        return UserRecord(
            id=user_id,
            email=normalized_email,
            display_name=display_name.strip(),
            password_hash=password_hash,
            role=role,
            is_active=is_active,
            created_at=now,
            updated_at=now,
        )

    @staticmethod
    def get_by_email(conn: DbConnection, email: str) -> UserRecord | None:
        row = conn.execute(
            """
            SELECT id, email, display_name, password_hash, role, is_active, created_at, updated_at
            FROM users
            WHERE email = ?
            """,
            (email.strip().lower(),),
        ).fetchone()
        if row is None:
            return None
        return UserRepository._row_to_record(row)

    @staticmethod
    def get_by_id(
        conn: DbConnection,
        user_id: str,
        *,
        for_update: bool = False,
    ) -> UserRecord | None:
        for_update_clause = (
            " FOR UPDATE"
            if for_update and getattr(conn, "dialect", "sqlite") == "postgresql"
            else ""
        )
        row = conn.execute(
            f"""
            SELECT id, email, display_name, password_hash, role, is_active, created_at, updated_at
            FROM users
            WHERE id = ?{for_update_clause}
            """,
            (user_id,),
        ).fetchone()
        if row is None:
            return None
        return UserRepository._row_to_record(row)

    @staticmethod
    def list_users(conn: DbConnection) -> list[UserRecord]:
        rows = conn.execute(
            """
            SELECT id, email, display_name, password_hash, role, is_active, created_at, updated_at
            FROM users
            ORDER BY created_at ASC, email ASC
            """
        ).fetchall()
        return [UserRepository._row_to_record(row) for row in rows]

    @staticmethod
    def count_admins(conn: DbConnection) -> int:
        row = conn.execute(
            "SELECT COUNT(*) AS cnt FROM users WHERE role = 'ADMIN' AND is_active = 1"
        ).fetchone()
        return int(row["cnt"]) if row is not None else 0

    @staticmethod
    def update_user_status_and_role(
        conn: DbConnection,
        user_id: str,
        *,
        role: UserRole | None = None,
        is_active: bool | None = None,
    ) -> UserRecord | None:
        existing = UserRepository.get_by_id(conn, user_id)
        if existing is None:
            return None
        next_role: UserRole = role if role is not None else existing.role
        next_active = is_active if is_active is not None else existing.is_active
        now = utc_now_iso()
        conn.execute(
            """
            UPDATE users
            SET role = ?, is_active = ?, updated_at = ?
            WHERE id = ?
            """,
            (next_role, 1 if next_active else 0, now, user_id),
        )
        return UserRepository.get_by_id(conn, user_id)

    @staticmethod
    def update_password_hash(
        conn: DbConnection,
        user_id: str,
        password_hash: str,
    ) -> UserRecord | None:
        now = utc_now_iso()
        cursor = conn.execute(
            """
            UPDATE users
            SET password_hash = ?, updated_at = ?
            WHERE id = ?
            """,
            (password_hash, now, user_id),
        )
        if cursor.rowcount == 0:
            return None
        return UserRepository.get_by_id(conn, user_id)

    @staticmethod
    def _row_to_record(row: Mapping[str, Any]) -> UserRecord:
        return UserRecord(
            id=str(row["id"]),
            email=str(row["email"]),
            display_name=str(row["display_name"]),
            password_hash=str(row["password_hash"]),
            role=str(row["role"]),  # type: ignore[arg-type]
            is_active=bool(int(row["is_active"])),
            created_at=str(row["created_at"]),
            updated_at=str(row["updated_at"]),
        )


class WorkspaceMembershipRepository:
    """Explicit user-to-workspace RBAC assignments (OWNER or VIEWER)."""

    @staticmethod
    def assign_role(
        conn: DbConnection,
        workspace_id: str,
        user_id: str,
        role: WorkspaceMembershipRole,
        assigned_by: str,
    ) -> dict[str, str]:
        now = utc_now_iso()
        conn.execute(
            """
            INSERT INTO workspace_memberships (workspace_id, user_id, role, assigned_by, created_at)
            VALUES (?, ?, ?, ?, ?)
            ON CONFLICT(workspace_id, user_id) DO UPDATE SET
                role = excluded.role,
                assigned_by = excluded.assigned_by
            """,
            (workspace_id, user_id, role, assigned_by, now),
        )
        return {
            "workspace_id": workspace_id,
            "user_id": user_id,
            "role": role,
            "assigned_by": assigned_by,
            "created_at": now,
        }

    @staticmethod
    def remove_membership(
        conn: DbConnection,
        workspace_id: str,
        user_id: str,
    ) -> bool:
        cursor = conn.execute(
            "DELETE FROM workspace_memberships WHERE workspace_id = ? AND user_id = ?",
            (workspace_id, user_id),
        )
        return cursor.rowcount > 0

    @staticmethod
    def get_user_workspace_roles(
        conn: DbConnection,
        user_id: str,
    ) -> dict[str, WorkspaceMembershipRole]:
        rows = conn.execute(
            """
            SELECT workspace_id, role
            FROM workspace_memberships
            WHERE user_id = ?
            ORDER BY workspace_id ASC
            """,
            (user_id,),
        ).fetchall()
        return {str(row["workspace_id"]): str(row["role"]) for row in rows}  # type: ignore[misc]


class SessionRepository:
    """Server-side tracking for issued and revoked JWT session IDs (jti)."""

    @staticmethod
    def create_session(
        conn: DbConnection,
        jti: str,
        user_id: str,
        issued_at: str,
        expires_at: str,
    ) -> None:
        conn.execute(
            """
            INSERT INTO auth_sessions (jti, user_id, issued_at, expires_at, revoked_at)
            VALUES (?, ?, ?, ?, NULL)
            """,
            (jti, user_id, issued_at, expires_at),
        )

    @staticmethod
    def is_session_active(
        conn: DbConnection,
        jti: str,
        user_id: str,
        now_iso: str,
    ) -> bool:
        row = conn.execute(
            """
            SELECT revoked_at, expires_at
            FROM auth_sessions
            WHERE jti = ? AND user_id = ?
            """,
            (jti, user_id),
        ).fetchone()
        if row is None:
            return False
        if row["revoked_at"] is not None:
            return False
        return str(row["expires_at"]) > now_iso

    @staticmethod
    def revoke_session(conn: DbConnection, jti: str) -> bool:
        cursor = conn.execute(
            "UPDATE auth_sessions SET revoked_at = ? WHERE jti = ? AND revoked_at IS NULL",
            (utc_now_iso(), jti),
        )
        return cursor.rowcount > 0

    @staticmethod
    def revoke_all_user_sessions(conn: DbConnection, user_id: str) -> int:
        cursor = conn.execute(
            "UPDATE auth_sessions SET revoked_at = ? WHERE user_id = ? AND revoked_at IS NULL",
            (utc_now_iso(), user_id),
        )
        return int(cursor.rowcount)
