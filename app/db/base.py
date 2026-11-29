import contextlib
import os
import threading

from sqlalchemy import create_engine
from sqlalchemy import event
from sqlalchemy.orm import Session, declarative_base, sessionmaker
from sqlalchemy.types import LargeBinary as SA_LargeBinary, TypeDecorator
from sqlalchemy import Integer, SmallInteger
from sqlalchemy.dialects import mysql
from app.core.config import settings
import re


class FlexibleBinary(TypeDecorator):
    """Store strings and bytes in a binary-compatible column without breaking inserts."""

    impl = SA_LargeBinary
    cache_ok = True

    def __init__(self, length=None, *, mysql_type=None):
        super().__init__(length=length)
        self.mysql_type = mysql_type

    def load_dialect_impl(self, dialect):
        if dialect.name == "mysql" and self.mysql_type is not None:
            return dialect.type_descriptor(self.mysql_type)
        return super().load_dialect_impl(dialect)

    def process_bind_param(self, value, dialect):
        if value is None:
            return None
        if isinstance(value, str):
            return value.encode("utf-8")
        if isinstance(value, (bytes, bytearray, memoryview)):
            return bytes(value)
        return bytes(str(value).encode("utf-8"))

    def process_result_value(self, value, dialect):
        return value if value is None else bytes(value)


def mysql_integer(*, width: int = 10, unsigned: bool = True):
    return Integer().with_variant(
        mysql.INTEGER(display_width=width, unsigned=unsigned), "mysql"
    )


def mysql_mediumint(*, width: int = 8, unsigned: bool = True):
    return Integer().with_variant(
        mysql.MEDIUMINT(display_width=width, unsigned=unsigned), "mysql"
    )


def mysql_smallint(*, width: int = 5, unsigned: bool = True):
    return SmallInteger().with_variant(
        mysql.SMALLINT(display_width=width, unsigned=unsigned), "mysql"
    )


def mysql_tinyint(*, width: int = 1, unsigned: bool = True):
    return SmallInteger().with_variant(
        mysql.TINYINT(display_width=width, unsigned=unsigned), "mysql"
    )

engine = create_engine(settings.DATABASE_URL, pool_pre_ping=True) if settings.DATABASE_URL else None

SCHEMA_STATEMENT_RE = re.compile(
    r"^\s*(?:"
    r"create|alter|drop|truncate|rename|"
    r"grant|revoke"
    r")\b",
    re.IGNORECASE,
)


class SchemaMutationError(RuntimeError):
    """Raised when Python tries to mutate the PHP-owned sysPass schema."""


class GuardedSession(Session):
    pass


def _schema_guard_enabled() -> bool:
    return bool(settings.SQLALCHEMY_SCHEMA_GUARD)


_schema_ddl_local = threading.local()


@contextlib.contextmanager
def schema_ddl_authorization(connection=None):
    """Authorize schema DDL issued by an initialization path (bootstrap, Alembic).

    The guard (``prevent_schema_mutations`` below) honours this claim only
    for the *exact connection pool entry* passed in, for as long as the
    context is open on the claiming thread.  Runtime sessions use different
    connections and keep failing closed on DDL; the ``SQLALCHEMY_SCHEMA_GUARD``
    setting is never toggled and the engine listener is never removed, so
    nothing outside the authorized executor can inherit the bypass.  The
    claim is re-checked on every statement (not latched), restored on exit
    even on failure, and nests.  *connection* may be an
    ``sqlalchemy.Connection`` or a raw DBAPI connection (the legacy test
    entry point of ``execute_schema_statements``); the guard resolves the
    pool entry on both sides so the two forms never confuse each other.
    """
    key = _guard_connection_key(connection)
    stack = getattr(_schema_ddl_local, "stack", None)
    if stack is None:
        stack = _schema_ddl_local.stack = []
    stack.append(key)
    try:
        yield
    finally:
        stack.pop()
        if not stack:
            _schema_ddl_local.stack = []


def _guard_connection_key(connection):
    """Identity of *connection* stable across SQLAlchemy/DBAPI views.

    SQLAlchemy fires the event with its ``Connection`` for ORM text/
    ``exec_driver_sql`` paths and with the raw DBAPI connection (the
    ``Connection`` proxy's ``connection`` attribute) for
    ``engine.raw_connection()`` users; both must map to the same claim key
    for the same underlying pool entry.
    """
    if connection is None:
        return None
    try:
        from sqlalchemy.engine import Connection as _SAConnection

        if isinstance(connection, _SAConnection):
            inner = connection.connection
            if inner is not None:
                return inner
    except Exception:
        pass
    return connection


def _schema_ddl_permitted(conn) -> bool:
    """Whether *conn* is currently running under a schema-DDL authorization."""
    stack = getattr(_schema_ddl_local, "stack", None)
    if not stack:
        return False
    claimed = [_guard_connection_key(entry) for entry in stack]
    return _guard_connection_key(conn) in claimed and _guard_connection_key(conn) is not None


def prevent_schema_mutations(conn, cursor, statement, parameters, context, executemany):
    """Block PHP-owned schema changes attempted through a SQLAlchemy connection."""
    if not _schema_guard_enabled():
        return

    if SCHEMA_STATEMENT_RE.match(statement):
        if _schema_ddl_permitted(conn):
            # This exact connection is running an authorized
            # initialization statement stream (bootstrap / Alembic via
            # app.db.bootstrap.execute_schema_statements).  The guard
            # remains in force for every other caller: the runtime still
            # fails closed on DDL.
            return
        raise SchemaMutationError(
            "SQLAlchemy schema-guard mode is enabled; refusing database schema change."
        )


if engine is not None:
    event.listen(engine, "before_cursor_execute", prevent_schema_mutations)

# ``settings`` is a singleton built at import time.  A test harness (or an
# operator reloading configuration) can set DATABASE_URL after that point, so
# keep a lazily created engine for the guard and resolve it when a session is
# constructed.  Bootstrap and Alembic still bypass the guard via their own
# connections; this only makes the Python runtime path bind reliably.
_guard_engine = engine


def _resolve_guard_engine():
    global _guard_engine
    if _guard_engine is None:
        # settings may predate a DATABASE_URL set later in os.environ (pytest
        # imports the app during collection, before test modules set the var).
        database_url = settings.DATABASE_URL or os.environ.get("DATABASE_URL")
        if not database_url:
            return None
        _guard_engine = create_engine(database_url, pool_pre_ping=True)
        event.listen(_guard_engine, "before_cursor_execute", prevent_schema_mutations)
    return _guard_engine


class _GuardedSessionMaker(sessionmaker):
    """Bind each new session to the resolved guard engine, not a stale None bind."""

    def __call__(self, **local_kw):
        kw = dict(self.kw)
        kw["bind"] = _resolve_guard_engine()
        kw.update(local_kw)
        return self.class_(**kw)


SessionLocal = _GuardedSessionMaker(autocommit=False, autoflush=False, bind=engine, class_=GuardedSession)

Base = declarative_base()

PHP_MYSQL_TABLE_OPTIONS = {
    "engine": "InnoDB",
    "charset": "utf8",
    "collate": "utf8_unicode_ci",
}


def apply_php_mysql_table_options(metadata=Base.metadata) -> None:
    """Apply upstream PHP storage options to mapped physical tables."""
    for table in metadata.tables.values():
        if table.info.get("is_view"):
            continue
        mysql_options = table.dialect_options["mysql"]
        for key, value in PHP_MYSQL_TABLE_OPTIONS.items():
            mysql_options[key] = value

def get_db():
    if engine is None:
        raise RuntimeError("DATABASE_URL is not configured.")
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()
