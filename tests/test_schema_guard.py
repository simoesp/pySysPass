"""Test that SchemaMutationError is raised on CREATE/ALTER/DROP in GuardedSession."""
import importlib

import pytest
from sqlalchemy import text


@pytest.fixture(scope="module")
def guarded_session_factory():
    """Reload app.db.base against an in-memory SQLite DB for this module only.

    The schema guard is an engine-level ``before_cursor_execute`` listener
    registered at import time, so the module must import app.db.base while
    ``settings.DATABASE_URL`` points at a real (in-memory) database. Reloading
    the module replaces ``engine``/``SessionLocal``/``Base`` globally, so the
    originals are restored on teardown to avoid leaking global state into other
    test modules (which would orphan models registered on the previous Base).
    """
    from app.core.config import settings
    from app.db import base

    saved_engine = base.engine
    saved_session_local = base.SessionLocal
    saved_base = base.Base
    saved_db_url = settings.DATABASE_URL
    saved_guard = settings.SQLALCHEMY_SCHEMA_GUARD

    settings.DATABASE_URL = "sqlite:///:memory:"
    settings.SQLALCHEMY_SCHEMA_GUARD = True
    importlib.reload(base)
    try:
        yield base.SessionLocal
    finally:
        settings.DATABASE_URL = saved_db_url
        settings.SQLALCHEMY_SCHEMA_GUARD = saved_guard
        base.engine = saved_engine
        base.SessionLocal = saved_session_local
        base.Base = saved_base


def test_schema_guard_blocks_create(guarded_session_factory):
    """CREATE TABLE in GuardedSession should raise SchemaMutationError."""
    from app.db.base import SchemaMutationError

    db = guarded_session_factory()

    try:
        # Attempt CREATE TABLE - should be blocked by schema guard
        with pytest.raises(SchemaMutationError, match="SQLAlchemy schema-guard mode is enabled"):
            db.execute(text("CREATE TABLE test (id INTEGER PRIMARY KEY)"))
        db.rollback()
    finally:
        db.close()


def test_schema_guard_blocks_alter(guarded_session_factory):
    """ALTER TABLE in GuardedSession should raise SchemaMutationError."""
    from app.db.base import SchemaMutationError

    db = guarded_session_factory()

    try:
        # Attempt ALTER TABLE - should be blocked by schema guard
        # (table doesn't need to exist beforehand; guard blocks the statement regardless)
        with pytest.raises(SchemaMutationError, match="SQLAlchemy schema-guard mode is enabled"):
            db.execute(text("ALTER TABLE test ADD COLUMN name VARCHAR(100)"))
        db.rollback()
    finally:
        db.close()


def test_schema_guard_blocks_drop(guarded_session_factory):
    """DROP TABLE in GuardedSession should raise SchemaMutationError."""
    from app.db.base import SchemaMutationError

    db = guarded_session_factory()

    try:
        # Attempt DROP TABLE - should be blocked by schema guard
        with pytest.raises(SchemaMutationError, match="SQLAlchemy schema-guard mode is enabled"):
            db.execute(text("DROP TABLE IF EXISTS test"))
        db.rollback()
    finally:
        db.close()


def test_schema_guard_blocks_truncate(guarded_session_factory):
    """TRUNCATE TABLE in GuardedSession should raise SchemaMutationError."""
    from app.db.base import SchemaMutationError

    db = guarded_session_factory()

    try:
        # Attempt TRUNCATE - should be blocked by schema guard
        with pytest.raises(SchemaMutationError, match="SQLAlchemy schema-guard mode is enabled"):
            db.execute(text("TRUNCATE TABLE test"))
        db.rollback()
    finally:
        db.close()


def test_schema_guard_disabled_when_config_false(guarded_session_factory):
    """When SQLALCHEMY_SCHEMA_GUARD is false, DDL should not be blocked."""
    from app.core.config import settings
    from app.db.base import SchemaMutationError

    # Temporarily disable the guard
    original_value = settings.SQLALCHEMY_SCHEMA_GUARD
    settings.SQLALCHEMY_SCHEMA_GUARD = False

    try:
        db = guarded_session_factory()
        try:
            # Should NOT raise when guard is disabled
            db.execute(text("CREATE TABLE guard_disabled_test (id INTEGER PRIMARY KEY)"))
            db.rollback()
        finally:
            db.close()
    finally:
        settings.SQLALCHEMY_SCHEMA_GUARD = original_value


def test_sqla_statement_re_pattern():
    """Verify the SCHEMA_STATEMENT_RE regex matches expected statements."""
    from app.db.base import SCHEMA_STATEMENT_RE

    # These should match
    assert SCHEMA_STATEMENT_RE.match("CREATE TABLE foo (id INT)") is not None
    assert SCHEMA_STATEMENT_RE.match("ALTER TABLE foo ADD COLUMN bar INT") is not None
    assert SCHEMA_STATEMENT_RE.match("DROP TABLE foo") is not None
    assert SCHEMA_STATEMENT_RE.match("TRUNCATE TABLE foo") is not None
    assert SCHEMA_STATEMENT_RE.match("RENAME TABLE foo TO bar") is not None
    assert SCHEMA_STATEMENT_RE.match("GRANT SELECT ON foo TO bar") is not None
    assert SCHEMA_STATEMENT_RE.match("REVOKE SELECT ON foo FROM bar") is not None

    # These should NOT match (safe statements)
    assert SCHEMA_STATEMENT_RE.match("SELECT * FROM foo") is None
    assert SCHEMA_STATEMENT_RE.match("INSERT INTO foo (id) VALUES (1)") is None
    assert SCHEMA_STATEMENT_RE.match("UPDATE foo SET bar = 1") is None
    assert SCHEMA_STATEMENT_RE.match("DELETE FROM foo") is None
