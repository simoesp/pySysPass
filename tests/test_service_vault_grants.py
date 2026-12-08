"""Tests for the service vault provisioning grant domain service (GOV-002B).

Covers:
- Grant creation (master-bearing and account-keys)
- Two-person rule (export/admin scopes)
- Grant approval
- Grant renewal
- Grant revocation
- Grant derivation (open envelope)
- Rotation re-seal (DECISION 5a, R1-R6)
- Lifetime clamping (DECISION 3)
"""
from __future__ import annotations

import json
import os
from datetime import UTC, datetime, timedelta

import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

from app.db.base import Base
from app.models.service_account import ServiceAccount
from app.models.service_vault_grant import (
    GRANT_KIND_ACCOUNT_KEYS,
    GRANT_KIND_MASTER,
    GRANT_STATE_ACTIVE,
    GRANT_STATE_EXPIRED,
    GRANT_STATE_PROPOSED,
    GRANT_STATE_REVOKED,
    GRANT_STATE_SUPERSEDED,
    ServiceVaultGrant,
)
from app.services.service_vault_grant_service import (
    DEFAULT_GRANT_LIFETIME_DAYS,
    MAX_GRANT_LIFETIME_DAYS,
    ServiceVaultGrantService,
    ServiceVaultGrantApprovalRequiredError,
    ServiceVaultGrantError,
    ServiceVaultGrantExpiredError,
    ServiceVaultGrantInvalidStateError,
    ServiceVaultGrantMasterRequiredError,
    ServiceVaultGrantNotFoundError,
)

TEST_MASTER_PASSWORD = "test-master-password-123"


@pytest.fixture()
def keyring_path(tmp_path, monkeypatch):
    """Create a temporary keyring for testing."""
    import json as json_module

    keyring_file = tmp_path / "service-vault-keyring.json"
    # Create a minimal keyring with a master key (IMPL-043 format with _version)
    keyring_data = {
        "_version": 1,
        "current": "v1",
        "keys": {
            "v1": {
                "key": "a" * 64,  # 64 hex chars = 32 bytes
                "created_at": "2026-01-01T00:00:00+00:00",
            }
        },
        "service_deks": {},
    }
    keyring_file.write_text(json_module.dumps(keyring_data))
    monkeypatch.setenv("SERVICE_VAULT_KEYRING_PATH", str(keyring_file))
    return keyring_file


@pytest.fixture()
def db_session(tmp_path):
    """Create an in-memory SQLite database for testing."""
    engine = create_engine(
        f"sqlite:///{tmp_path}/test.db",
        connect_args={"check_same_thread": False},
    )
    Base.metadata.create_all(engine)
    session_maker = sessionmaker(bind=engine)
    session = session_maker()
    yield session
    session.close()


@pytest.fixture()
def service_account(db_session):
    """Create a test service account."""
    account = ServiceAccount(
        service_id="test-service",
        service_name="Test Service",
        owner_id=1,
        enabled=True,
        scopes=json.dumps(["read", "write"]),
    )
    db_session.add(account)
    db_session.flush()
    return account


@pytest.fixture()
def grant_service(db_session):
    """Create a grant service instance."""
    return ServiceVaultGrantService(db_session)


class TestGrantCreation:
    """Test grant creation (GOV-002B DECISION 8 / M3)."""

    def test_create_master_grant_for_write_scope(self, keyring_path, grant_service, service_account):
        """Scopes that create accounts get a master-bearing grant."""
        grant = grant_service.create_grant(
            service_id="test-service",
            master_pass=TEST_MASTER_PASSWORD,
            scopes=["read", "write"],
            granted_by=1,
        )
        assert grant["grant_kind"] == GRANT_KIND_MASTER
        assert grant["state"] == GRANT_STATE_ACTIVE
        assert grant["service_id"] == "test-service"

    def test_create_account_keys_grant_for_read_scope(self, keyring_path, grant_service, service_account):
        """Read-only scopes get scoped per-account key grants (no master)."""
        grant = grant_service.create_grant(
            service_id="test-service",
            master_pass=TEST_MASTER_PASSWORD,
            scopes=["read"],
            granted_by=1,
        )
        assert grant["grant_kind"] == GRANT_KIND_ACCOUNT_KEYS
        assert grant["state"] == GRANT_STATE_ACTIVE

    def test_create_grant_requires_master_for_write_scope(self, keyring_path, grant_service, service_account):
        """A master-bearing grant requires a vault-unlocked session."""
        with pytest.raises(ServiceVaultGrantMasterRequiredError):
            grant_service.create_grant(
                service_id="test-service",
                master_pass=None,  # No master material
                scopes=["write"],
                granted_by=1,
            )

    def test_create_grant_clamps_lifetime(self, keyring_path, grant_service, service_account):
        """Grant lifetime is clamped to MAX_GRANT_LIFETIME_DAYS (DECISION 3)."""
        grant = grant_service.create_grant(
            service_id="test-service",
            master_pass=TEST_MASTER_PASSWORD,
            scopes=["read"],
            granted_by=1,
            lifetime_days=200,  # Exceeds max
        )
        not_after = datetime.fromisoformat(grant["not_after"])
        created_at = datetime.fromisoformat(grant["created_at"])
        lifetime = (not_after - created_at).days
        assert lifetime <= MAX_GRANT_LIFETIME_DAYS

    def test_create_grant_default_lifetime(self, keyring_path, grant_service, service_account):
        """Default grant lifetime is 30 days (DECISION 3)."""
        grant = grant_service.create_grant(
            service_id="test-service",
            master_pass=TEST_MASTER_PASSWORD,
            scopes=["read"],
            granted_by=1,
        )
        not_after = datetime.fromisoformat(grant["not_after"])
        created_at = datetime.fromisoformat(grant["created_at"])
        lifetime = (not_after - created_at).days
        assert lifetime == DEFAULT_GRANT_LIFETIME_DAYS


class TestTwoPersonRule:
    """Test the two-person rule (GOV-002B DECISION 1)."""

    def test_export_scope_creates_proposed_grant(self, keyring_path, grant_service, service_account):
        """Export scopes create a proposed grant requiring second-admin approval."""
        grant = grant_service.create_grant(
            service_id="test-service",
            master_pass=TEST_MASTER_PASSWORD,
            scopes=["read", "export"],
            granted_by=1,
        )
        assert grant["state"] == GRANT_STATE_PROPOSED
        assert grant["approved_by"] is None

    def test_admin_scope_creates_proposed_grant(self, keyring_path, grant_service, service_account):
        """Admin scopes create a proposed grant requiring second-admin approval."""
        grant = grant_service.create_grant(
            service_id="test-service",
            master_pass=TEST_MASTER_PASSWORD,
            scopes=["admin"],
            granted_by=1,
        )
        assert grant["state"] == GRANT_STATE_PROPOSED

    def test_approve_grant(self, keyring_path, grant_service, service_account):
        """A second administrator can approve a proposed grant."""
        grant = grant_service.create_grant(
            service_id="test-service",
            master_pass=TEST_MASTER_PASSWORD,
            scopes=["export"],
            granted_by=1,
        )
        approved = grant_service.approve_grant(grant_id=grant["grant_id"], approved_by=2)
        assert approved["state"] == GRANT_STATE_ACTIVE
        assert approved["approved_by"] == 2

    def test_approve_grant_rejects_same_admin(self, keyring_path, grant_service, service_account):
        """The grantor cannot approve their own proposal (DECISION 1)."""
        grant = grant_service.create_grant(
            service_id="test-service",
            master_pass=TEST_MASTER_PASSWORD,
            scopes=["export"],
            granted_by=1,
        )
        with pytest.raises(ServiceVaultGrantApprovalRequiredError):
            grant_service.approve_grant(grant_id=grant["grant_id"], approved_by=1)

    def test_approve_grant_rejects_non_proposed(self, keyring_path, grant_service, service_account):
        """Only proposed grants can be approved."""
        grant = grant_service.create_grant(
            service_id="test-service",
            master_pass=TEST_MASTER_PASSWORD,
            scopes=["read"],  # No two-person rule
            granted_by=1,
        )
        with pytest.raises(ServiceVaultGrantInvalidStateError):
            grant_service.approve_grant(grant_id=grant["grant_id"], approved_by=2)


class TestGrantRenewal:
    """Test grant renewal (GOV-002B DECISION 2)."""

    def test_renew_grant(self, keyring_path, grant_service, service_account):
        """Renewing a grant creates a new grant and supersedes the old one."""
        old_grant = grant_service.create_grant(
            service_id="test-service",
            master_pass=TEST_MASTER_PASSWORD,
            scopes=["read"],
            granted_by=1,
        )
        new_grant = grant_service.renew_grant(
            grant_id=old_grant["grant_id"],
            master_pass=TEST_MASTER_PASSWORD,
            renewed_by=1,
        )
        assert new_grant["grant_id"] != old_grant["grant_id"]
        assert new_grant["state"] == GRANT_STATE_ACTIVE

        # Old grant is superseded
        old = grant_service.get_grant(old_grant["grant_id"])
        assert old["state"] == GRANT_STATE_SUPERSEDED

    def test_renew_grant_copies_scopes(self, keyring_path, grant_service, service_account):
        """Renewed grant copies scopes and resource restrictions."""
        old_grant = grant_service.create_grant(
            service_id="test-service",
            master_pass=TEST_MASTER_PASSWORD,
            scopes=["read", "write"],
            granted_by=1,
            resource_restrictions={"groups": ["admins"]},
        )
        new_grant = grant_service.renew_grant(
            grant_id=old_grant["grant_id"],
            master_pass=TEST_MASTER_PASSWORD,
            renewed_by=1,
        )
        # to_dict() already parses scopes from JSON
        assert new_grant["scopes"] == ["read", "write"]
        assert new_grant["resource_restrictions"] == {"groups": ["admins"]}


class TestGrantRevocation:
    """Test grant revocation (GOV-002B DECISION 4)."""

    def test_revoke_grant(self, keyring_path, grant_service, service_account):
        """Revoking a grant marks it as revoked."""
        grant = grant_service.create_grant(
            service_id="test-service",
            master_pass=TEST_MASTER_PASSWORD,
            scopes=["read"],
            granted_by=1,
        )
        revoked = grant_service.revoke_grant(
            grant_id=grant["grant_id"],
            revoked_by=1,
            reason="test_revocation",
        )
        assert revoked["state"] == GRANT_STATE_REVOKED
        assert revoked["revoke_reason"] == "test_revocation"

    def test_revoke_grants_for_identity(self, keyring_path, grant_service, service_account):
        """Revoke all active/proposed grants for an identity (DECISION 4)."""
        grant_service.create_grant(
            service_id="test-service",
            master_pass=TEST_MASTER_PASSWORD,
            scopes=["read"],
            granted_by=1,
        )
        grant_service.create_grant(
            service_id="test-service",
            master_pass=TEST_MASTER_PASSWORD,
            scopes=["write"],
            granted_by=1,
        )
        count = grant_service.revoke_grants_for_identity(
            service_id="test-service",
            revoked_by=1,
            reason="compromise_flagged_disable",
        )
        assert count == 2

    def test_revoke_already_revoked_grant(self, keyring_path, grant_service, service_account):
        """Cannot revoke an already-revoked grant."""
        grant = grant_service.create_grant(
            service_id="test-service",
            master_pass=TEST_MASTER_PASSWORD,
            scopes=["read"],
            granted_by=1,
        )
        grant_service.revoke_grant(grant_id=grant["grant_id"], revoked_by=1, reason="test")
        with pytest.raises(ServiceVaultGrantInvalidStateError):
            grant_service.revoke_grant(grant_id=grant["grant_id"], revoked_by=1, reason="test2")


class TestGrantDerivation:
    """Test grant envelope derivation (GOV-002B §4)."""

    def test_derive_master_from_grant(self, keyring_path, grant_service, service_account):
        """Open a master-bearing grant envelope and return the master password."""
        grant = grant_service.create_grant(
            service_id="test-service",
            master_pass=TEST_MASTER_PASSWORD,
            scopes=["write"],
            granted_by=1,
        )
        grant_obj = grant_service._get_grant_or_404(grant["grant_id"])
        master = grant_service.derive_master_from_grant(grant_obj)
        assert master == TEST_MASTER_PASSWORD

    def test_derive_master_from_account_keys_grant_raises(self, keyring_path, grant_service, service_account):
        """Cannot derive master from an account-keys grant."""
        grant = grant_service.create_grant(
            service_id="test-service",
            master_pass=TEST_MASTER_PASSWORD,
            scopes=["read"],
            granted_by=1,
        )
        grant_obj = grant_service._get_grant_or_404(grant["grant_id"])
        with pytest.raises(ServiceVaultGrantError):
            grant_service.derive_master_from_grant(grant_obj)


class TestRotationReseal:
    """Test rotation re-seal (GOV-002B DECISION 5a, addendum R1-R6)."""

    def test_reseal_active_grants(self, keyring_path, grant_service, service_account):
        """Re-seal every active grant under the new master version."""
        grant_service.create_grant(
            service_id="test-service",
            master_pass=TEST_MASTER_PASSWORD,
            scopes=["write"],
            granted_by=1,
        )
        result = grant_service.reseal_active_grants(
            new_master_pass="new-master-password",
            rotation_id="rotation-123",
            resealed_by=1,
        )
        assert result["resealed"] == 1

    def test_reseal_skips_expired_grants(self, keyring_path, grant_service, db_session, service_account):
        """Expired grants are not re-sealed (R2)."""
        grant = grant_service.create_grant(
            service_id="test-service",
            master_pass=TEST_MASTER_PASSWORD,
            scopes=["write"],
            granted_by=1,
            lifetime_days=1,
        )
        # Manually expire the grant
        grant_obj = grant_service._get_grant_or_404(grant["grant_id"])
        grant_obj.not_after = datetime.now(UTC).replace(tzinfo=None) - timedelta(days=1)
        db_session.flush()

        result = grant_service.reseal_active_grants(
            new_master_pass="new-master-password",
            rotation_id="rotation-123",
            resealed_by=1,
        )
        assert result["resealed"] == 0
        assert result["skipped_expired"] == 1

    def test_reseal_records_rotation_id(self, keyring_path, grant_service, service_account):
        """Re-sealed grants record the rotation id (R4)."""
        grant = grant_service.create_grant(
            service_id="test-service",
            master_pass=TEST_MASTER_PASSWORD,
            scopes=["write"],
            granted_by=1,
        )
        grant_service.reseal_active_grants(
            new_master_pass="new-master-password",
            rotation_id="rotation-456",
            resealed_by=1,
        )
        grant_obj = grant_service._get_grant_or_404(grant["grant_id"])
        assert grant_obj.resealed_in_rotation == "rotation-456"


class TestGrantQueries:
    """Test grant queries."""

    def test_list_grants(self, keyring_path, grant_service, service_account):
        """List all grants for a service."""
        grant_service.create_grant(
            service_id="test-service",
            master_pass=TEST_MASTER_PASSWORD,
            scopes=["read"],
            granted_by=1,
        )
        grant_service.create_grant(
            service_id="test-service",
            master_pass=TEST_MASTER_PASSWORD,
            scopes=["write"],
            granted_by=1,
        )
        grants = grant_service.list_grants(service_id="test-service")
        assert len(grants) == 2

    def test_get_active_grants(self, keyring_path, grant_service, service_account):
        """Get currently-valid grants for a service."""
        grant_service.create_grant(
            service_id="test-service",
            master_pass=TEST_MASTER_PASSWORD,
            scopes=["read"],
            granted_by=1,
        )
        active = grant_service.get_active_grants("test-service")
        assert len(active) == 1
        assert active[0].state == GRANT_STATE_ACTIVE

    def test_get_grant_not_found(self, grant_service):
        """Getting a non-existent grant raises NotFoundError."""
        with pytest.raises(ServiceVaultGrantNotFoundError):
            grant_service._get_grant_or_404("nonexistent-grant")
