"""IMPL-017: database-backed session revocation (ADR-0009 / ADR-0015 / ADR-0016).

Verifies the authoritative store, the Alembic revision chain, the one-time
legacy ``sessions.json`` import and the fail-closed backend contract.
"""
import importlib.util
import io
import json
import time
from pathlib import Path

import pytest
from alembic.migration import MigrationContext
from alembic.operations import Operations

from app.db.base import Base
from app.models.session import Session as SessionRecord
from app.services.session_service import (
    ALL_USERS,
    MAX_SESSION_SECONDS,
    LEGACY_MARKER,
    SessionStore,
    SessionStoreUnavailableError,
)
from tests.conftest import TestingSessionLocal


def test_sessions_table_is_python_extension():
    table = Base.metadata.tables["sessions"]
    assert table.info.get("is_php_extension") is True
    expected = {
        "id", "session_id", "user_id", "scope", "authenticated_until",
        "vault_until", "revoked", "revoked_until", "not_before",
        "ip_address", "user_agent", "created_at",
    }
    assert expected.issubset(set(table.columns.keys()))


def test_migration_declares_correct_revision_chain():
    """006 extends the Python extension chain (003 → 004 → 005 → 006).

    Alembic's ScriptDirectory cannot load the current integration baseline:
    revision 004 is declared as ``004`` while 005 still points at
    ``004_audit_logging``. That pre-existing defect belongs to the audit/
    service-account cards and is reported separately; this card verifies its
    own link statically so it does not silently adopt the broken revision id.
    """
    versions = Path(__file__).resolve().parents[1] / "alembic" / "versions"
    source = (versions / "006_database_sessions.py").read_text(encoding="utf-8")
    assert 'revision = "006_database_sessions"' in source
    assert 'down_revision = "005_service_accounts"' in source
    assert 'op.create_table(' in source
    assert '"sessions"' in source
    assert 'op.drop_table("sessions")' in source


def test_migration_renders_mysql_ddl():
    """upgrade() emits a valid MySQL CREATE TABLE for the extension table."""
    migrations = Path(__file__).resolve().parents[1] / "alembic" / "versions"
    path = migrations / "006_database_sessions.py"
    spec = importlib.util.spec_from_file_location("impl017_migration_006", path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)

    buffer = io.StringIO()
    context = MigrationContext.configure(
        dialect_name="mysql", opts={"as_sql": True, "output_buffer": buffer}
    )
    with Operations.context(context):
        module.upgrade()
    sql = buffer.getvalue()
    assert "CREATE TABLE sessions" in sql
    assert "uk_sessions_session_id UNIQUE (session_id)" in sql
    assert "fk_sessions_user FOREIGN KEY(user_id) REFERENCES `User` (id)" in sql
    assert "CHARSET=utf8mb4 COLLATE utf8mb4_unicode_ci" in sql


def test_revocation_is_immediate_across_independent_stores(db_session):
    writer = SessionStore(session_factory=TestingSessionLocal)
    reader = SessionStore(session_factory=TestingSessionLocal)
    payload = {"jti": "worker-token", "user_id": 42, "iat": time.time()}
    assert reader.is_revoked(payload) is False
    writer.revoke_token("worker-token", time.time() + 120)
    assert reader.is_revoked(payload) is True


def test_global_revocation_keeps_tokens_issued_after_it(db_session):
    store = SessionStore(session_factory=TestingSessionLocal)
    before = time.time() - 10
    after = time.time() + 10
    store.revoke_all(before)
    assert store.is_revoked({"jti": "old", "user_id": 3, "iat": before - 1}) is True
    assert store.is_revoked({"jti": "new", "user_id": 3, "iat": after}) is False

    row = db_session.query(SessionRecord).filter_by(session_id=ALL_USERS).one()
    assert row.scope == "global"
    assert row.user_id is None
    assert pytest.approx(row.revoked_until, rel=0.001) == before + MAX_SESSION_SECONDS


def test_user_revocation_does_not_affect_other_users(db_session):
    store = SessionStore(session_factory=TestingSessionLocal)
    stamp = time.time() - 5
    store.revoke_user(7, before=stamp)
    assert store.is_revoked({"jti": "a", "user_id": 7, "iat": stamp - 1}) is True
    assert store.is_revoked({"jti": "b", "user_id": 8, "iat": stamp - 1}) is False
    assert store.is_revoked({"jti": "c", "user_id": 7, "iat": stamp + 1}) is False


def test_backend_failure_fails_closed(db_session):
    def unavailable():
        raise RuntimeError("database down")

    store = SessionStore(session_factory=unavailable)
    payload = {"jti": "anything", "user_id": 1, "iat": time.time()}
    with pytest.raises(SessionStoreUnavailableError):
        store.is_revoked(payload)
    with pytest.raises(SessionStoreUnavailableError):
        store.revoke_token("anything", time.time() + 60)


def test_legacy_file_is_imported_once_then_archived(tmp_path, db_session):
    legacy = tmp_path / "sessions.json"
    now = time.time()
    legacy.write_text(json.dumps({
        "revoked": {"live-jti": now + 300, "old-jti": now - 1},
        "not_before": {"5": now - 20, "9": now - MAX_SESSION_SECONDS - 100},
    }), encoding="utf-8")

    store = SessionStore(legacy, session_factory=TestingSessionLocal)
    assert store.is_revoked({"jti": "live-jti", "user_id": 1, "iat": now}) is True
    assert store.is_revoked({"jti": "other", "user_id": 5, "iat": now - 30}) is True
    assert store.is_revoked({"jti": "other", "user_id": 9, "iat": now - 30}) is False
    assert not legacy.exists()
    assert (tmp_path / "sessions.json.migrated").exists()

    ids = {row.session_id for row in db_session.query(SessionRecord).all()}
    assert "live-jti" in ids
    assert "old-jti" not in ids
    assert f"user:5" in ids
    assert LEGACY_MARKER in ids

    # A second store must not re-import the archived file.
    second = SessionStore(legacy, session_factory=TestingSessionLocal)
    second.revoke_token("brand-new", now + 60)
    assert db_session.query(SessionRecord).filter_by(session_id=LEGACY_MARKER).count() == 1


def test_db_backed_store_does_not_recreate_the_legacy_file(tmp_path, db_session):
    legacy = tmp_path / "sessions.json"
    store = SessionStore(legacy, session_factory=TestingSessionLocal)
    store.revoke_token("no-file", time.time() + 60)
    assert store.is_revoked({"jti": "no-file", "user_id": 1, "iat": time.time()}) is True
    assert not legacy.exists()
