"""Unified SQLite and PostgreSQL connection, pooling, and transaction management."""

from __future__ import annotations

import hashlib
import logging
import sqlite3
import threading
import uuid
from collections.abc import Iterator, Sequence
from contextlib import contextmanager
from pathlib import Path
from typing import Any, Literal, Protocol, runtime_checkable
from urllib.parse import urlsplit, urlunsplit

from app.core.config import settings
from app.db.migrations import (
    V1_DDL_STATEMENTS,
    V2_DDL_STATEMENTS,
    V3_DDL_STATEMENTS,
    migrate_database,
)

logger = logging.getLogger("nexus.db")

DbDialect = Literal["sqlite", "postgresql"]

SCHEMA_SQL = ";\n\n".join(
    stmt.strip()
    for stmt in (*V1_DDL_STATEMENTS, *V2_DDL_STATEMENTS, *V3_DDL_STATEMENTS)
) + ";\n"

# Consistent lock class hierarchy (GLOBAL < USER < WORKSPACE) prevents lock-order inversion deadlocks.
LOCK_CLASS_GLOBAL = 100
LOCK_CLASS_USER = 150
LOCK_CLASS_WORKSPACE = 200

_GLOBAL_LOCKS: dict[str, int] = {
    "schema_migration": 1,
    "auth_admin": 2,
    "workspace_seed": 3,
}


class DatabaseError(RuntimeError):
    """Sanitized database exception raised uniformly across SQLite and PostgreSQL backends."""


class DatabaseUnavailableError(DatabaseError):
    """Raised when the database or its connection pool is temporarily unavailable."""


class DuplicateRecordError(DatabaseError):
    """Raised on unique-constraint violations across SQLite and PostgreSQL backends."""

    def __init__(
        self,
        message: str = "Record violates a uniqueness constraint.",
        *,
        constraint_name: str | None = None,
    ) -> None:
        super().__init__(message)
        self.constraint_name = constraint_name


def redact_database_url(url: str | None) -> str:
    """Return a credential-redacted PostgreSQL URL safe for error messages and logs."""
    if not url:
        return "<unset>"
    try:
        parts = urlsplit(url)
        hostname = parts.hostname or ""
        port_part = f":{parts.port}" if parts.port is not None else ""
        if parts.username is not None or parts.password is not None:
            user_part = f"{parts.username or ''}:***@"
        else:
            user_part = ""
        return urlunsplit((parts.scheme, f"{user_part}{hostname}{port_part}", parts.path, "", ""))
    except Exception:
        return "<redacted-db-url>"


class _CompatRow(dict[str, Any]):
    """Dict row supporting both mapping access (row['col'], dict(row)) and ordinal indexing (row[0])."""

    def __getitem__(self, key: str | int) -> Any:  # type: ignore[override]
        if isinstance(key, int):
            return tuple(self.values())[key]
        return super().__getitem__(key)


@runtime_checkable
class DbCursor(Protocol):
    """Minimal uniform cursor result interface across SQLite and psycopg 3."""

    @property
    def rowcount(self) -> int: ...

    @property
    def lastrowid(self) -> int | None: ...

    def fetchone(self) -> Any: ...

    def fetchall(self) -> list[Any]: ...


@runtime_checkable
class DbConnection(Protocol):
    """Dialect-agnostic synchronous database connection contract."""

    @property
    def dialect(self) -> DbDialect: ...

    @property
    def in_transaction(self) -> bool: ...

    def execute(self, sql: str, params: Sequence[Any] | None = None) -> DbCursor: ...

    def executemany(self, sql: str, seq_of_params: Sequence[Sequence[Any]]) -> DbCursor: ...

    def commit(self) -> None: ...

    def rollback(self) -> None: ...

    def close(self) -> None: ...


def adapt_qmark_sql_for_postgres(sql: str, *, escape_percent: bool = False) -> str:
    """Safely convert unquoted qmark placeholders ('?') into psycopg '%s' placeholders.

    Preserves '?' inside single-quoted string literals, double-quoted identifiers, dollar-quoted
    blocks, single-line ('--') comments, and nested block ('/* ... */') comments. When
    ``escape_percent`` is True (parameterized statements passed to psycopg), literal '%' characters
    are escaped as '%%' outside converted placeholders.
    """
    out: list[str] = []
    n = len(sql)
    i = 0

    def emit_char(ch: str) -> None:
        if escape_percent and ch == "%":
            out.append("%%")
        else:
            out.append(ch)

    while i < n:
        ch = sql[i]

        # Single-line SQL comment: -- ... \n
        if ch == "-" and i + 1 < n and sql[i + 1] == "-":
            while i < n and sql[i] != "\n":
                emit_char(sql[i])
                i += 1
            continue

        # Block SQL comment (PostgreSQL supports nested /* ... */)
        if ch == "/" and i + 1 < n and sql[i + 1] == "*":
            depth = 1
            emit_char("/")
            emit_char("*")
            i += 2
            while i < n and depth > 0:
                if sql[i] == "/" and i + 1 < n and sql[i + 1] == "*":
                    depth += 1
                    emit_char("/")
                    emit_char("*")
                    i += 2
                elif sql[i] == "*" and i + 1 < n and sql[i + 1] == "/":
                    depth -= 1
                    emit_char("*")
                    emit_char("/")
                    i += 2
                else:
                    emit_char(sql[i])
                    i += 1
            continue

        # Single-quoted SQL string literal ('...''...')
        if ch == "'":
            emit_char("'")
            i += 1
            while i < n:
                cur = sql[i]
                emit_char(cur)
                i += 1
                if cur == "'":
                    if i < n and sql[i] == "'":
                        emit_char("'")
                        i += 1
                    else:
                        break
            continue

        # Double-quoted identifier ("...""...")
        if ch == '"':
            emit_char('"')
            i += 1
            while i < n:
                cur = sql[i]
                emit_char(cur)
                i += 1
                if cur == '"':
                    if i < n and sql[i] == '"':
                        emit_char('"')
                        i += 1
                    else:
                        break
            continue

        # Dollar-quoted PostgreSQL literal ($$...$$ or $tag$...$tag$)
        if ch == "$":
            tag_end = i + 1
            while tag_end < n and (sql[tag_end].isalnum() or sql[tag_end] == "_"):
                tag_end += 1
            if tag_end < n and sql[tag_end] == "$":
                tag = sql[i : tag_end + 1]
                for c in tag:
                    emit_char(c)
                i = tag_end + 1
                close_pos = sql.find(tag, i)
                if close_pos == -1:
                    while i < n:
                        emit_char(sql[i])
                        i += 1
                else:
                    while i < close_pos:
                        emit_char(sql[i])
                        i += 1
                    for c in tag:
                        emit_char(c)
                    i += len(tag)
                continue

        # Unquoted SQL token: convert '?' parameter marker to '%s'
        if ch == "?":
            out.append("%s")
            i += 1
            continue

        emit_char(ch)
        i += 1

    return "".join(out)


def _derive_lock_key(lock_scope: str) -> tuple[int, int]:
    """Map a logical lock scope ('global:<name>', 'user:<id>', 'workspace:<id>') to ordered (class_id, obj_id)."""
    if ":" not in lock_scope:
        raise ValueError(f"Invalid lock scope '{lock_scope}'; expected '<kind>:<identifier>'.")
    kind, target = lock_scope.split(":", 1)
    if kind == "global":
        if target not in _GLOBAL_LOCKS:
            raise ValueError(f"Unknown global advisory lock scope '{target}'.")
        return LOCK_CLASS_GLOBAL, _GLOBAL_LOCKS[target]
    if kind == "user":
        digest = hashlib.blake2b(f"user:{target}".encode("utf-8"), digest_size=4).digest()
        return LOCK_CLASS_USER, int.from_bytes(digest, "big", signed=True)
    if kind == "workspace":
        digest = hashlib.blake2b(f"workspace:{target}".encode("utf-8"), digest_size=4).digest()
        return LOCK_CLASS_WORKSPACE, int.from_bytes(digest, "big", signed=True)
    raise ValueError(f"Unsupported lock scope class '{kind}'.")


class _SqliteDuplicateError(DuplicateRecordError, sqlite3.IntegrityError):
    """Dual-inheriting duplicate violation for SQLite + cross-backend DuplicateRecordError callers."""


class _SqliteIntegrityError(DatabaseError, sqlite3.IntegrityError):
    """Dual-inheriting integrity error for SQLite + cross-backend DatabaseError callers."""


class _SqliteOperationalError(DatabaseError, sqlite3.Error):
    """Dual-inheriting execution error for SQLite + cross-backend DatabaseError callers."""


def _parse_sqlite_duplicate(exc: sqlite3.IntegrityError) -> DuplicateRecordError:
    return _SqliteDuplicateError(str(exc), constraint_name=None)


class _PostgresCursorAdapter:
    """Wraps a psycopg cursor so dict/ordinal row access matches SQLite repositories cleanly."""

    def __init__(self, raw_cursor: Any) -> None:
        self._cursor = raw_cursor

    @property
    def rowcount(self) -> int:
        return int(self._cursor.rowcount)

    @property
    def lastrowid(self) -> int | None:
        return None

    def fetchone(self) -> _CompatRow | None:
        row = self._cursor.fetchone()
        if row is None:
            return None
        if isinstance(row, _CompatRow):
            return row
        return _CompatRow(row)

    def fetchall(self) -> list[_CompatRow]:
        rows = self._cursor.fetchall()
        return [r if isinstance(r, _CompatRow) else _CompatRow(r) for r in rows]


class SqliteConnection:
    """Adapter around ``sqlite3.Connection`` exposing the unified ``DbConnection`` contract."""

    dialect: DbDialect = "sqlite"

    def __init__(self, raw_conn: sqlite3.Connection) -> None:
        self._conn = raw_conn

    @property
    def raw(self) -> sqlite3.Connection:
        return self._conn

    @property
    def in_transaction(self) -> bool:
        return bool(self._conn.in_transaction)

    def execute(self, sql: str, params: Sequence[Any] | None = None) -> Any:
        from app.core.metrics import record_db_error

        try:
            if params is None:
                return self._conn.execute(sql)
            return self._conn.execute(sql, tuple(params))
        except sqlite3.IntegrityError as exc:
            if "unique constraint failed" in str(exc).lower():
                record_db_error("sqlite", "duplicate")
                raise _parse_sqlite_duplicate(exc) from exc
            record_db_error("sqlite", "integrity")
            raise _SqliteIntegrityError(str(exc)) from exc
        except sqlite3.Error as exc:
            record_db_error("sqlite", "operational")
            raise _SqliteOperationalError(f"SQLite execution error: {type(exc).__name__}") from exc

    def executemany(self, sql: str, seq_of_params: Sequence[Sequence[Any]]) -> Any:
        from app.core.metrics import record_db_error

        try:
            return self._conn.executemany(sql, seq_of_params)
        except sqlite3.IntegrityError as exc:
            if "unique constraint failed" in str(exc).lower():
                record_db_error("sqlite", "duplicate")
                raise _parse_sqlite_duplicate(exc) from exc
            record_db_error("sqlite", "integrity")
            raise _SqliteIntegrityError(str(exc)) from exc
        except sqlite3.Error as exc:
            record_db_error("sqlite", "operational")
            raise _SqliteOperationalError(f"SQLite executemany error: {type(exc).__name__}") from exc

    def commit(self) -> None:
        self._conn.commit()

    def rollback(self) -> None:
        self._conn.rollback()

    def close(self) -> None:
        self._conn.close()


class PostgresConnection:
    """Adapter around ``psycopg.Connection`` supporting dict rows, lock ordering, and error mapping."""

    dialect: DbDialect = "postgresql"

    def __init__(self, raw_conn: Any) -> None:
        self._conn = raw_conn
        self._held_locks: list[tuple[int, int]] = []

    @property
    def raw(self) -> Any:
        return self._conn

    @property
    def in_transaction(self) -> bool:
        from psycopg.pq import TransactionStatus

        return self._conn.info.transaction_status != TransactionStatus.IDLE

    def acquire_advisory_xact_lock(self, lock_scope: str) -> None:
        """Acquire a transaction-scoped PostgreSQL advisory lock obeying strict lock ordering."""
        key = _derive_lock_key(lock_scope)
        if key in self._held_locks:
            return
        if self._held_locks and key < max(self._held_locks):
            raise DatabaseError(
                f"Advisory lock ordering violation: attempted {key} after holding {self._held_locks}."
            )
        self.execute("SELECT pg_advisory_xact_lock(?, ?)", (key[0], key[1])).fetchone()
        self._held_locks.append(key)

    def execute(self, sql: str, params: Sequence[Any] | None = None) -> _PostgresCursorAdapter:
        import psycopg

        from app.core.metrics import record_db_error

        has_params = params is not None
        pg_sql = adapt_qmark_sql_for_postgres(sql, escape_percent=has_params)
        try:
            if params is None:
                cur = self._conn.execute(pg_sql)
            else:
                cur = self._conn.execute(pg_sql, tuple(params))
            return _PostgresCursorAdapter(cur)
        except psycopg.errors.UniqueViolation as exc:
            record_db_error("postgresql", "duplicate")
            constraint = getattr(getattr(exc, "diag", None), "constraint_name", None)
            raise DuplicateRecordError(
                f"PostgreSQL unique constraint violation ({constraint or 'unknown'}).",
                constraint_name=constraint,
            ) from exc
        except psycopg.errors.IntegrityError as exc:
            record_db_error("postgresql", "integrity")
            raise DatabaseError(f"PostgreSQL integrity error: {type(exc).__name__}") from exc
        except (psycopg.OperationalError, psycopg.errors.AdminShutdown) as exc:
            record_db_error("postgresql", "operational")
            raise DatabaseUnavailableError(
                f"PostgreSQL connection unavailable: {type(exc).__name__}"
            ) from exc
        except psycopg.Error as exc:
            record_db_error("postgresql", "operational")
            raise DatabaseError(f"PostgreSQL execution error: {type(exc).__name__}") from exc

    def executemany(
        self, sql: str, seq_of_params: Sequence[Sequence[Any]]
    ) -> _PostgresCursorAdapter:
        import psycopg

        from app.core.metrics import record_db_error

        pg_sql = adapt_qmark_sql_for_postgres(sql, escape_percent=True)
        try:
            cur = self._conn.cursor()
            cur.executemany(pg_sql, seq_of_params)
            return _PostgresCursorAdapter(cur)
        except psycopg.errors.UniqueViolation as exc:
            record_db_error("postgresql", "duplicate")
            constraint = getattr(getattr(exc, "diag", None), "constraint_name", None)
            raise DuplicateRecordError(
                f"PostgreSQL unique constraint violation ({constraint or 'unknown'}).",
                constraint_name=constraint,
            ) from exc
        except psycopg.errors.IntegrityError as exc:
            record_db_error("postgresql", "integrity")
            raise DatabaseError(f"PostgreSQL integrity error: {type(exc).__name__}") from exc
        except psycopg.Error as exc:
            record_db_error("postgresql", "operational")
            raise DatabaseError(f"PostgreSQL executemany error: {type(exc).__name__}") from exc

    def commit(self) -> None:
        self._conn.commit()
        self._held_locks.clear()

    def rollback(self) -> None:
        self._conn.rollback()
        self._held_locks.clear()

    def close(self) -> None:
        self._held_locks.clear()
        self._conn.close()


_PG_POOL_LOCK = threading.Lock()
_SQLITE_WAL_LOCK = threading.Lock()
_PG_POOL: Any = None
_PG_POOL_KEY: tuple[str, int, int, int, int] | None = None


def _build_postgres_pool(
    dsn: str,
    *,
    min_size: int,
    max_size: int,
    timeout: int,
    connect_timeout: int,
) -> Any:
    from psycopg.rows import dict_row
    from psycopg_pool import ConnectionPool

    pool = ConnectionPool(
        conninfo=dsn,
        min_size=min_size,
        max_size=max_size,
        timeout=float(timeout),
        max_idle=60.0,
        open=True,
        check=ConnectionPool.check_connection,
        kwargs={
            "autocommit": False,
            "row_factory": dict_row,
            "connect_timeout": connect_timeout,
        },
    )
    pool.wait(timeout=float(max(timeout, connect_timeout + 5)))
    return pool


def init_postgres_pool(database_url: str | None = None) -> Any | None:
    """Initialize (or reuse) the bounded psycopg_pool.ConnectionPool for the active configuration."""
    global _PG_POOL, _PG_POOL_KEY
    resolved_url = database_url if database_url is not None else settings.database_url
    if not resolved_url:
        return None

    desired_key = (
        resolved_url,
        settings.db_pool_min_size,
        settings.db_pool_max_size,
        settings.db_pool_timeout_seconds,
        settings.db_connect_timeout_seconds,
    )
    with _PG_POOL_LOCK:
        if _PG_POOL is not None and _PG_POOL_KEY == desired_key:
            return _PG_POOL
        if _PG_POOL is not None:
            try:
                _PG_POOL.close()
            except Exception:
                pass
            _PG_POOL = None
            _PG_POOL_KEY = None

        _PG_POOL = _build_postgres_pool(
            resolved_url,
            min_size=desired_key[1],
            max_size=desired_key[2],
            timeout=desired_key[3],
            connect_timeout=desired_key[4],
        )
        _PG_POOL_KEY = desired_key
        logger.info(
            "PostgreSQL connection pool initialized (target=%s, min=%d, max=%d).",
            redact_database_url(resolved_url),
            desired_key[1],
            desired_key[2],
        )
        return _PG_POOL


def close_postgres_pool() -> None:
    """Close any active PostgreSQL connection pool cleanly on shutdown or test teardown."""
    global _PG_POOL, _PG_POOL_KEY
    with _PG_POOL_LOCK:
        if _PG_POOL is not None:
            try:
                _PG_POOL.close()
            finally:
                _PG_POOL = None
                _PG_POOL_KEY = None


def get_postgres_pool_stats() -> dict[str, Any] | None:
    """Return a point-in-time snapshot of psycopg_pool connection statistics if initialized."""
    with _PG_POOL_LOCK:
        if _PG_POOL is None:
            return None
        try:
            return dict(_PG_POOL.get_stats())
        except Exception:
            return None


def resolve_db_path(db_path: Path | None = None) -> Path:
    """Resolve target SQLite database path and ensure its parent directory exists."""
    target = db_path if db_path is not None else settings.database_path
    if str(target) != ":memory:":
        target.parent.mkdir(parents=True, exist_ok=True)
    return target


def get_connection(db_path: Path | None = None) -> DbConnection:
    """Create a configured database connection adapter for SQLite (default) or PostgreSQL."""
    if db_path is None and settings.database_url is not None:
        import psycopg
        from psycopg.rows import dict_row

        raw_conn = psycopg.connect(
            settings.database_url,
            autocommit=False,
            row_factory=dict_row,
            connect_timeout=settings.db_connect_timeout_seconds,
        )
        return PostgresConnection(raw_conn)

    resolved = resolve_db_path(db_path)
    raw_sqlite = sqlite3.connect(str(resolved), check_same_thread=False, timeout=5.0)
    raw_sqlite.row_factory = sqlite3.Row
    raw_sqlite.execute("PRAGMA foreign_keys = ON;")
    if str(resolved) != ":memory:":
        raw_sqlite.execute("PRAGMA busy_timeout = 5000;")
        with _SQLITE_WAL_LOCK:
            current_mode = str(raw_sqlite.execute("PRAGMA journal_mode;").fetchone()[0]).lower()
            if current_mode != "wal":
                for attempt in range(5):
                    try:
                        raw_sqlite.execute("PRAGMA journal_mode = WAL;")
                        break
                    except sqlite3.OperationalError:
                        if attempt == 4:
                            raise
                        import time

                        time.sleep(0.05 * (attempt + 1))
    return SqliteConnection(raw_sqlite)


@contextmanager
def connection_scope(
    db_path: Path | None = None,
    *,
    database_url: str | None = None,
) -> Iterator[DbConnection]:
    """Yield a transactional SQLite or pooled PostgreSQL connection with automatic commit/rollback."""
    effective_url = database_url if database_url is not None else (
        settings.database_url if db_path is None else None
    )
    if effective_url is not None:
        from psycopg_pool import PoolTimeout

        from app.core.metrics import record_db_error

        pool = init_postgres_pool(effective_url)
        assert pool is not None
        try:
            with pool.connection() as raw_pg:
                adapter = PostgresConnection(raw_pg)
                try:
                    yield adapter
                    if adapter.in_transaction:
                        adapter.commit()
                except Exception:
                    try:
                        adapter.rollback()
                    except Exception:
                        pass
                    raise
        except PoolTimeout as exc:
            record_db_error("postgresql", "pool")
            try:
                pool.check()
            except Exception:
                pass
            raise DatabaseUnavailableError(
                "PostgreSQL connection pool temporarily unavailable."
            ) from exc
        return

    conn = get_connection(db_path)
    try:
        yield conn
        if conn.in_transaction:
            conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


def _dialect_of(conn: Any) -> DbDialect:
    return getattr(conn, "dialect", "sqlite")


@contextmanager
def immediate_transaction(
    conn: DbConnection | sqlite3.Connection,
    *,
    lock_scope: str | None = None,
) -> Iterator[Any]:
    """Acquire an atomic serialized write transaction across check-then-write flows.

    - SQLite: issues ``BEGIN IMMEDIATE`` (or a nested ``SAVEPOINT`` if already in a transaction).
    - PostgreSQL: issues ``BEGIN`` (or nested ``SAVEPOINT``), acquiring ``pg_advisory_xact_lock``
      for ``lock_scope`` when provided so global/workspace invariants serialize deterministically.
    """
    dialect = _dialect_of(conn)
    if conn.in_transaction:
        savepoint = f"sp_{uuid.uuid4().hex[:12]}"
        conn.execute(f"SAVEPOINT {savepoint};")
        try:
            if isinstance(conn, PostgresConnection) and lock_scope:
                conn.acquire_advisory_xact_lock(lock_scope)
            yield conn
            conn.execute(f"RELEASE SAVEPOINT {savepoint};")
        except Exception:
            conn.execute(f"ROLLBACK TO SAVEPOINT {savepoint};")
            conn.execute(f"RELEASE SAVEPOINT {savepoint};")
            raise
        return

    if dialect == "postgresql":
        conn.execute("BEGIN;")
        try:
            if isinstance(conn, PostgresConnection) and lock_scope:
                conn.acquire_advisory_xact_lock(lock_scope)
            yield conn
            conn.commit()
        except Exception:
            conn.rollback()
            raise
        return

    conn.execute("BEGIN IMMEDIATE;")
    try:
        yield conn
        conn.commit()
    except Exception:
        conn.rollback()
        raise


@contextmanager
def read_transaction(conn: DbConnection | sqlite3.Connection) -> Iterator[Any]:
    """Open a consistent point-in-time read snapshot without acquiring write locks."""
    if conn.in_transaction:
        yield conn
        return
    if _dialect_of(conn) == "postgresql":
        conn.execute("BEGIN ISOLATION LEVEL REPEATABLE READ READ ONLY;")
    else:
        conn.execute("BEGIN DEFERRED;")
    try:
        yield conn
    finally:
        conn.rollback()


def init_db(
    db_path: Path | None = None,
    *,
    database_url: str | None = None,
) -> Path | None:
    """Initialize and migrate the active database (SQLite or PostgreSQL) idempotently."""
    effective_url = database_url if database_url is not None else (
        settings.database_url if db_path is None else None
    )
    if effective_url is not None:
        migrate_database(database_url=effective_url)
        return None

    resolved = resolve_db_path(db_path)
    migrate_database(resolved)
    return resolved
