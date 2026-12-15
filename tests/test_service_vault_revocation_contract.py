"""Revocation API transaction contract + forward security (IMPL-042, audit P0-1).

Contract under test (owner of the service-vault revocation primitives):

* ``revoke_context`` / ``rotate_master_password`` / ``delete_service`` are
  transaction-neutral: they never call ``commit()``/``rollback()`` on the
  caller-supplied session, they flush, and they raise on failure — so a
  failure inside revocation leaves no committed partial state (fault
  injection below).
* The explicit committing wrappers ``revoke_context_committed`` /
  ``rotate_master_password_committed`` exist for standalone callers.
* Revocation is forward-secure: after revocation the stored blob fails
  closed under ``decrypt_service_vault_context`` even with the sealing key.
"""
import os

import pytest

from app.models.account import Config, User
from app.services.auth_service import (
    get_password_hash,
    hash_master_key,
    store_user_master_pass,
)

MASTER = "test-master-password-123"
SVK = "test-service-vault-key-32bytes-long!!"


@pytest.fixture
def vault_user(db_session, monkeypatch):
    monkeypatch.setenv("SERVICE_VAULT_KEY", SVK)
    hashed = get_password_hash("testpassword")
    encoded = hashed.encode("utf-8") if isinstance(hashed, str) else hashed
    user = User(
        id=2, name="Test User", username="testuser", email="t@example.com",
        password=encoded, isUserAdmin=False, userGroupId=1, userProfileId=1,
        hashSalt=os.urandom(32), loginCount=0, lastUpdateMPass=0,
    )
    db_session.add(user)
    db_session.flush()
    store_user_master_pass(user, "testpassword", MASTER)
    db_session.add(Config(parameter="masterPwd", value=hash_master_key(MASTER)))
    db_session.commit()
    db_session.refresh(user)
    return user


def _create(db_session):
    from app.core.service_vault_key import seal_master_artifact
    from app.services.service_account_service import ServiceAccountService
    from app.services.service_token_service import ServiceTokenService

    # Seal the master artifact so lazy provisioning can resolve the master
    seal_master_artifact(MASTER)

    result = ServiceAccountService(db_session).create_service_account(
        service_name="contract-probe", owner_id=2, purpose="p",
        scopes=["read"], login_password="testpassword",
    )

    # Trigger lazy provisioning (ADR-0010 §3)
    token_svc = ServiceTokenService(db_session)
    token_svc.get_vault_context(result["service_id"])

    return result


class _CommitSpy:
    def __init__(self, session):
        self.session = session
        self.commits = 0
        self.rollbacks = 0
        self._commit = session.commit
        self._rollback = session.rollback

    def install(self, monkeypatch):
        spy = self

        def commit(*a, **kw):
            spy.commits += 1
            return spy._commit(*a, **kw)

        def rollback(*a, **kw):
            spy.rollbacks += 1
            return spy._rollback(*a, **kw)

        monkeypatch.setattr(self.session, "commit", commit)
        monkeypatch.setattr(self.session, "rollback", rollback)


def test_rotate_master_password_is_transaction_neutral(vault_user, db_session, monkeypatch):
    from app.models.account import ServiceVaultContext
    from app.services.service_vault_context_service import ServiceVaultContextService

    result = _create(db_session)
    vault = ServiceVaultContextService(db_session)
    vault.get_valid_context(result["service_id"])
    spy = _CommitSpy(db_session)
    spy.install(monkeypatch)

    count = vault.rotate_master_password(owner_id=2)

    assert count == 1
    assert spy.commits == 0 and spy.rollbacks == 0
    row = db_session.query(ServiceVaultContext).filter_by(
        service_id=result["service_id"]).first()
    assert row.revoked is True  # flushed, visible in the caller's session


def test_revoke_context_is_transaction_neutral(vault_user, db_session, monkeypatch):
    from app.services.service_vault_context_service import ServiceVaultContextService

    result = _create(db_session)
    vault = ServiceVaultContextService(db_session)
    spy = _CommitSpy(db_session)
    spy.install(monkeypatch)

    assert vault.revoke_context(result["service_id"], reason="key_compromise") is True
    assert spy.commits == 0 and spy.rollbacks == 0


def test_committing_wrappers_exist_for_standalone_callers(vault_user, db_session, monkeypatch):
    from app.services.service_vault_context_service import ServiceVaultContextService

    result = _create(db_session)
    vault = ServiceVaultContextService(db_session)
    spy = _CommitSpy(db_session)
    spy.install(monkeypatch)

    assert vault.revoke_context_committed(result["service_id"], reason="r") is True
    assert spy.commits == 1 and spy.rollbacks == 0

    result2 = _create2(db_session)
    spy2 = _CommitSpy(db_session)
    spy2.install(monkeypatch)
    assert vault.rotate_master_password_committed(owner_id=2) == 1
    assert spy2.commits == 1 and spy2.rollbacks == 0


def _create2(db_session):
    from app.core.service_vault_key import seal_master_artifact
    from app.services.service_account_service import ServiceAccountService
    from app.services.service_token_service import ServiceTokenService

    # Seal the master artifact so lazy provisioning can resolve the master
    seal_master_artifact(MASTER)

    result = ServiceAccountService(db_session).create_service_account(
        service_name="contract-probe-2", owner_id=2, purpose="p",
        scopes=["read"], login_password="testpassword",
    )

    # Trigger lazy provisioning (ADR-0010 §3)
    token_svc = ServiceTokenService(db_session)
    token_svc.get_vault_context(result["service_id"])

    return result


def test_fault_inside_revocation_raises_and_commits_nothing(
        vault_user, db_session, monkeypatch, tmp_path):
    """Fault injection: with the keyring active, a DEK-rotation failure inside
    rotate_master_password propagates and no partial state is committed."""
    from app.core import service_vault_keyring as kr
    from app.services.service_vault_context_service import ServiceVaultContextService

    keyring = tmp_path / "keyring.json"
    monkeypatch.setenv(kr.KEYRING_ENV, str(keyring))
    kr.init_keyring("v1", str(keyring))
    kr._keyring_path_cache = None
    kr._keyring_cache = None

    result = _create(db_session)
    vault = ServiceVaultContextService(db_session)
    vault.get_valid_context(result["service_id"])

    def boom(service_id, **kw):
        raise RuntimeError("injected DEK rotation failure")

    monkeypatch.setattr(kr, "rotate_service_dek", boom)
    spy = _CommitSpy(db_session)
    spy.install(monkeypatch)

    with pytest.raises(RuntimeError, match="injected DEK rotation failure"):
        vault.rotate_master_password(owner_id=2)
    assert spy.commits == 0 and spy.rollbacks == 0


def test_revoked_blob_fails_closed_after_revocation(vault_user, db_session):
    from app.core.service_vault_crypto import (
        ServiceVaultDecryptError,
        decrypt_service_vault_context,
    )
    from app.models.account import ServiceVaultContext
    from app.services.service_vault_context_service import ServiceVaultContextService

    result = _create(db_session)
    vault = ServiceVaultContextService(db_session)
    context = vault.get_valid_context(result["service_id"])
    blob = bytes(context.encrypted_context)
    service_id = result["service_id"]

    vault.revoke_context(service_id, reason="manual_revocation")

    with pytest.raises(ServiceVaultDecryptError):
        decrypt_service_vault_context(blob, {"aad": service_id})
    row = db_session.query(ServiceVaultContext).filter_by(
        service_id=service_id).first()
    with pytest.raises(ServiceVaultDecryptError):
        decrypt_service_vault_context(bytes(row.encrypted_context), {"aad": service_id})
