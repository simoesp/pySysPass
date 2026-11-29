"""Regression tests: schema guard vs authorized bootstrap/Alembic DDL.

Playwright e2e CI incident (t_ad339db3): IMPL-035 moved bootstrap DDL onto
the coordinated schema-mutation lock connection, which belongs to the same
engine that carries the runtime schema-guard listener.  With the guard
armed (the default), the first ``CREATE TABLE`` of the bootstrap raised
SchemaMutationError, the backend container never finished startup, and the
e2e stack timed out.  These tests pin both sides of the fix:

* authorized initialization DDL (the lock connection inside
  ``execute_schema_statements``) is allowed through, and
* the runtime guard keeps failing closed for every other connection.

SQLite stands in for MySQL where marked; the MySQL-backed test runs the
exact container-startup flow (``bootstrap_database_on_startup`` then
``alembic upgrade head``) against a disposable real MySQL 8 database when
``PYSYSPASS_MYSQL_TEST_URL`` is set (CI provides it).
"""

import os

os.environ.setdefault("DATABASE_URL", "sqlite:///:memory:")

import secrets
import threading

import pytest
from sqlalchemy import create_engine, event, text
from sqlalchemy.engine import make_url
from sqlalchemy.pool import NullPool

from app.db.base import (
    SchemaMutationError,
    prevent_schema_mutations,
    schema_ddl_authorization,
)
from app.db.bootstrap import execute_schema_statements

MYSQL_URL = os.environ.get("PYSYSPASS_MYSQL_TEST_URL")


def _guarded_engine(tmp_path):
    """File-backed engine with the production guard listener attached."""
    engine = create_engine(
        f"sqlite:///{tmp_path / 'guard.db'}",
        poolclass=NullPool,  # every connect() is a distinct DBAPI connection
    )
    event.listen(engine, "before_cursor_execute", prevent_schema_mutations)
    return engine


def test_execute_schema_statements_allows_ddl_on_guarded_engine(tmp_path):
    """The authorized executor can create tables through the guarded engine."""
    engine = _guarded_engine(tmp_path)
    execute_schema_statements(
        ["CREATE TABLE DemoTable (id INTEGER PRIMARY KEY, name TEXT)"],
        engine_obj=engine,
    )
    with engine.connect() as conn:
        rows = conn.exec_driver_sql(
            "SELECT name FROM sqlite_master WHERE type='table' AND name='DemoTable'"
        ).fetchall()
    assert rows == [("DemoTable",)]


def test_execute_schema_statements_authorizes_lock_connection(tmp_path):
    """The SQLAlchemy-Connection branch (IMPL-035 lock path) gets through."""
    from app.db.schema_lock import schema_mutation_lock

    engine = _guarded_engine(tmp_path)
    with schema_mutation_lock(engine) as lock_connection:
        execute_schema_statements(
            [
                "CREATE TABLE LockPathTable (id INTEGER PRIMARY KEY)",
                "CREATE INDEX idx_lock_path ON LockPathTable (id)",
            ],
            engine_obj=engine,
            connection=lock_connection,
        )
    with engine.connect() as conn:
        rows = conn.exec_driver_sql(
            "SELECT name FROM sqlite_master WHERE type='table' AND name='LockPathTable'"
        ).fetchall()
    assert rows == [("LockPathTable",)]


def test_guard_blocks_other_connections_during_authorized_ddl(tmp_path):
    """While the claim is open, a *different* connection still fails closed."""
    from app.db.schema_lock import schema_mutation_lock

    engine = _guarded_engine(tmp_path)
    blocked: list[bool] = []

    def probe_during_ddl():
        # A second, runtime-style connection while bootstrap DDL is in flight.
        with engine.connect() as runtime:
            try:
                runtime.exec_driver_sql("CREATE TABLE RuntimePathTable (id INTEGER)")
                blocked.append(False)
            except SchemaMutationError:
                blocked.append(True)

    with schema_mutation_lock(engine) as lock_conn:
        # Claim open around the DDL exactly like execute_schema_statements.
        with schema_ddl_authorization(lock_conn):
            probe_during_ddl()
            lock_conn.exec_driver_sql("CREATE TABLE Authorized (id INTEGER)")
    assert blocked == [True]

    # The authorized statement itself did run.
    with engine.connect() as conn:
        rows = conn.exec_driver_sql(
            "SELECT name FROM sqlite_master WHERE type='table' AND name='Authorized'"
        ).fetchall()
    assert rows == [("Authorized",)]


def test_guard_rearmed_after_authorized_execution(tmp_path):
    """After the executor returns, the guarded engine refuses DDL again."""
    engine = _guarded_engine(tmp_path)
    execute_schema_statements(
        ["CREATE TABLE BootstrapTable (id INTEGER PRIMARY KEY)"],
        engine_obj=engine,
    )
    with pytest.raises(SchemaMutationError, match="schema-guard mode is enabled"):
        with engine.connect() as runtime:
            runtime.exec_driver_sql("CREATE TABLE RuntimeDdl (id INTEGER)")


def test_guard_blocks_runtime_session_during_other_thread_authorization(tmp_path):
    """Authorization on another thread must not open this thread's guard."""
    engine = _guarded_engine(tmp_path)
    started = threading.Event()
    release = threading.Event()

    def worker():
        conn = engine.connect()
        with schema_ddl_authorization(conn):
            started.set()
            release.wait(5)
            conn.close()

    thread = threading.Thread(target=worker, daemon=True)
    thread.start()
    assert started.wait(5)
    try:
        with pytest.raises(SchemaMutationError, match="schema-guard mode is enabled"):
            with engine.connect() as runtime:
                runtime.exec_driver_sql("CREATE TABLE CrossThread (id INTEGER)")
    finally:
        release.set()
        thread.join(5)


def test_authorization_restored_on_failure(tmp_path):
    """A failing DDL stream releases the claim; the guard fails closed again."""
    engine = _guarded_engine(tmp_path)
    execute_schema_statements(["CREATE TABLE Ok (id INTEGER PRIMARY KEY)"], engine_obj=engine)
    with pytest.raises(Exception):
        execute_schema_statements(
            ["CREATE TABLE Ok (id INTEGER PRIMARY KEY)"],  # duplicate -> error
            engine_obj=engine,
        )
    with pytest.raises(SchemaMutationError, match="schema-guard mode is enabled"):
        with engine.connect() as runtime:
            runtime.exec_driver_sql("CREATE TABLE AfterFailure (id INTEGER)")


def test_authorization_nests_and_inner_exit_keeps_outer_claim(tmp_path):
    """Nested claims (bootstrap inside Alembic tooling) stay open until the
    outermost context exits, then everything fails closed."""
    engine = _guarded_engine(tmp_path)
    with engine.connect() as conn:
        with schema_ddl_authorization(conn):
            with schema_ddl_authorization(conn):
                conn.exec_driver_sql("CREATE TABLE NestA (id INTEGER)")
            # inner exited, outer still open -> still authorized
            conn.exec_driver_sql("CREATE TABLE NestB (id INTEGER)")
        try:
            conn.exec_driver_sql("CREATE TABLE NestC (id INTEGER)")
            pytest.fail("DDL allowed after outermost claim exited")
        except SchemaMutationError:
            pass


@pytest.mark.skipif(not MYSQL_URL, reason="PYSYSPASS_MYSQL_TEST_URL not set")
def test_container_startup_flow_on_real_mysql8(monkeypatch, tmp_path):
    """The exact Playwright e2e provisioning flow on disposable MySQL 8.

    A guarded engine standing in for the container's eager engine, the
    AUTO_INIT_DB_ON_STARTUP bootstrap against the real dbstructure.sql, a
    no-op second startup, ``alembic upgrade head`` under the coordinated
    lock, and the runtime guard failing closed afterwards.
    """
    from alembic.command import upgrade as alembic_upgrade
    from alembic.config import Config

    import app.db.bootstrap as bootstrap_mod
    from app.core.config import settings
    from app.db.base import prevent_schema_mutations as guard  # noqa: F401

    server_url = make_url(MYSQL_URL)
    database = f"pw_guard_{secrets.token_hex(4)}"
    admin = create_engine(server_url.set(database=None))
    with admin.begin() as conn:
        conn.execute(text(f"CREATE DATABASE `{database}` CHARACTER SET utf8mb4"))
    db_url = server_url.set(database=database).render_as_string(hide_password=False)

    try:
        engine = create_engine(db_url, pool_pre_ping=True)
        event.listen(engine, "before_cursor_execute", guard)

        assert bootstrap_mod.bootstrap_database_on_startup(engine) is True
        assert bootstrap_mod.bootstrap_database_on_startup(engine) is False

        monkeypatch.setenv("DATABASE_URL", db_url)
        monkeypatch.setattr(settings, "DATABASE_URL", db_url)
        from pathlib import Path

        proj = Path(bootstrap_mod.__file__).resolve().parents[2]
        cfg = Config(str(proj / "alembic.ini"))
        alembic_upgrade(cfg, "head")
        with engine.connect() as conn:
            version = conn.execute(text("SELECT version_num FROM alembic_version")).scalar()
        assert str(version) == "005"

        with pytest.raises(SchemaMutationError, match="schema-guard mode is enabled"):
            with engine.connect() as probe:
                probe.execute(text("CREATE TABLE guard_probe (id INT)"))
    finally:
        with admin.begin() as conn:
            conn.execute(text(f"DROP DATABASE IF EXISTS `{database}`"))
        admin.dispose()
