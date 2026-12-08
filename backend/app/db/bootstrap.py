"""One-time / CLI administrator and workspace-ownership bootstrap helper.

Usage:
    NEXUS_ENV=development backend/.venv/bin/python -m app.db.bootstrap --email admin@nexus.local
    NEXUS_BOOTSTRAP_ADMIN_EMAIL=... NEXUS_BOOTSTRAP_ADMIN_PASSWORD=... backend/.venv/bin/python -m app.db.bootstrap
"""

from __future__ import annotations

import argparse
import getpass
import sys
from pathlib import Path

from app.db.auth_repository import UserRepository
from app.db.database import connection_scope
from app.db.seed import initialize_and_seed_database
from app.models.auth import CreateUserRequest
from app.services.auth_service import (
    assign_seeded_workspace_ownership,
    bootstrap_admin_from_env,
    create_user_account,
)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Bootstrap NEXUS-AI admin and seeded workspace ownership")
    parser.add_argument("--email", type=str, default=None, help="Admin email address")
    parser.add_argument("--name", type=str, default="Platform Administrator", help="Admin display name")
    parser.add_argument("--db", type=str, default=None, help="Optional SQLite DB path override")
    parser.add_argument("--database-url", type=str, default=None, help="Optional PostgreSQL DSN override")
    args = parser.parse_args(argv)

    db_path = Path(args.db) if args.db else None
    resolved = initialize_and_seed_database(db_path, database_url=args.database_url)

    with connection_scope(resolved, database_url=args.database_url) as conn:
        env_id = bootstrap_admin_from_env(conn)
        if env_id is not None:
            print(f"Bootstrapped admin user '{env_id}' and seeded workspace ownership via environment variables.")
            return 0

        if not args.email:
            print("Provide --email or set NEXUS_BOOTSTRAP_ADMIN_EMAIL + NEXUS_BOOTSTRAP_ADMIN_PASSWORD.", file=sys.stderr)
            return 1

        existing = UserRepository.get_by_email(conn, args.email)
        if existing is not None:
            assigned = assign_seeded_workspace_ownership(conn, existing.id, assigned_by="cli:bootstrap")
            print(f"User '{existing.email}' already exists; ensured ownership on {len(assigned)} seeded workspaces.")
            return 0

        pw_1 = getpass.getpass("Enter new administrator password (min 10 chars): ")
        pw_2 = getpass.getpass("Confirm administrator password: ")
        if pw_1 != pw_2:
            print("Passwords did not match.", file=sys.stderr)
            return 1

        summary = create_user_account(
            conn,
            CreateUserRequest(email=args.email, display_name=args.name, password=pw_1, role="ADMIN"),
        )
        assigned = assign_seeded_workspace_ownership(conn, summary.id, assigned_by="cli:bootstrap")
        print(f"Created ADMIN '{summary.email}' ({summary.id}) with OWNER access to {assigned}.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
