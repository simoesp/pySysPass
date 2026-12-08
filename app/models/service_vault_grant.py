"""Service vault provisioning grant table (GOV-002B / ADR-0010 §18).

A *Provisioning Grant* is a persisted, versioned authorization record that
binds one Service Account to (a) a grant envelope, (b) the master-password
version it was sealed under, (c) the root-key version, (d) an absolute expiry,
and (e) the granting authority. It is the only durable source from which a
Service Vault Context may be derived (GOV-002B proposal §0, §3).

Python-only extension table (ADR-0002 isolation: never a PHP table, excluded
from the PHP schema-parity gates via ``is_php_extension``), but it follows the
sysPass column conventions (unsigned integer PKs, ``utf8mb4_unicode_ci``).

Grants are never edited in place; a change means a new grant (GOV-002B §1).
A grant ends as ``expired``, ``revoked`` or ``superseded``.
"""

from datetime import UTC, datetime
from typing import Optional

from sqlalchemy import Column, DateTime, Index, Integer, String, Text, text
from sqlalchemy.dialects import mysql

from app.db.base import Base, FlexibleBinary, mysql_integer


def _utc_now_naive() -> datetime:
    return datetime.now(UTC).replace(tzinfo=None)


#: Grant lifecycle states (GOV-002B §1). A grant is created ``active`` (or
#: ``proposed`` under the two-person rule) and ends as ``expired``, ``revoked``
#: or ``superseded``. Grants are never edited in place.
GRANT_STATE_ACTIVE = "active"
GRANT_STATE_PROPOSED = "proposed"
GRANT_STATE_EXPIRED = "expired"
GRANT_STATE_REVOKED = "revoked"
GRANT_STATE_SUPERSEDED = "superseded"

#: Grant envelope kinds (GOV-002B addendum, DECISION 8 / Option M3).
#: ``master`` — the envelope seals the global master password (scopes that
#: create accounts). ``account_keys`` — the envelope seals the unlocked
#: per-account keys inside the service's resource scope (read/export only,
#: no global master exposure).
GRANT_KIND_MASTER = "master"
GRANT_KIND_ACCOUNT_KEYS = "account_keys"


class ServiceVaultGrant(Base):
    """A provisioning grant binding a service identity to sealed vault material.

    The ``grant_envelope`` holds the AES-256-GCM sealed material (master
    password or per-account keys) under the per-service DEK. The DEK is wrapped
    by the root key (Service Vault Key). The AAD binds service id, grant id,
    master version and root-key version, so tampering with any bound field makes
    the envelope unopenable (GOV-002B §3).
    """

    __tablename__ = "service_vault_grants"
    __table_args__ = (
        Index("idx_service_vault_grants_service", "service_id"),
        Index("idx_service_vault_grants_state", "state"),
        Index("idx_service_vault_grants_not_after", "not_after"),
        {"info": {"is_php_extension": True}},
    )

    id = Column(mysql_integer(unsigned=True), primary_key=True, autoincrement=True)
    #: Durable grant identifier (UUID). Recorded on derived contexts and used as
    #: AEAD AAD material.
    grant_id = Column(String(64), nullable=False, unique=True)
    #: The service identity this grant belongs to (service_accounts.service_id).
    service_id = Column(String(64), nullable=False)
    #: Envelope kind: ``master`` (global master sealed) or ``account_keys``
    #: (per-account keys sealed, no master). DECISION 8 / Option M3.
    grant_kind = Column(String(32), nullable=False, server_default=text("'master'"))
    #: AES-256-GCM sealed material under the per-service DEK.
    # Uses FlexibleBinary without mysql_type to get LONGBLOB on MySQL.
    grant_envelope = Column(FlexibleBinary, nullable=False)
    #: AEAD nonce for the envelope seal.
    grant_envelope_nonce = Column(FlexibleBinary(12, mysql_type=mysql.VARBINARY(12)), nullable=False)
    #: Master-password version the envelope was sealed under. A grant sealed
    #: under version *n* can never yield a context after rotation to *n+1*
    #: (GOV-002B §9).
    master_version = Column(Integer, nullable=False, server_default=text("1"))
    #: Root-key (Service Vault Key) version the DEK is wrapped under.
    root_key_version = Column(String(32), nullable=False)
    #: Absolute expiry. Nothing can make a grant valid past it (GOV-002B §6).
    not_after = Column(DateTime, nullable=False)
    #: Lifecycle state: active / proposed / expired / revoked / superseded.
    state = Column(String(32), nullable=False, server_default=text("'active'"))
    #: The human administrator who granted this grant (User.id).
    granted_by = Column(mysql_integer(unsigned=True), nullable=False)
    #: Second administrator who approved it (two-person rule, DECISION 1).
    approved_by = Column(mysql_integer(unsigned=True), nullable=True)
    #: TTL for a proposed grant awaiting second-admin approval (DECISION 1).
    proposal_expires_at = Column(DateTime, nullable=True)
    #: Scopes this grant covers (JSON array).
    scopes = Column(Text, nullable=True)
    #: Resource restrictions (JSON), mirrors service_accounts.resource_restrictions.
    resource_restrictions = Column(Text, nullable=True)
    #: rotation_id when this grant was re-sealed during a master-password
    #: rotation (GOV-002B addendum R4). The re-sealer is recorded, not a new
    #: grantor.
    resealed_in_rotation = Column(String(64), nullable=True)
    created_at = Column(DateTime, default=_utc_now_naive, nullable=False)
    updated_at = Column(DateTime, default=_utc_now_naive, onupdate=_utc_now_naive, nullable=False)
    revoked_at = Column(DateTime, nullable=True)
    revoke_reason = Column(String(190), nullable=True)

    def to_dict(self) -> dict:
        """Serialize to a plain dict (no secret material — envelope stays sealed)."""
        import json

        return {
            "id": self.id,
            "grant_id": self.grant_id,
            "service_id": self.service_id,
            "grant_kind": self.grant_kind,
            "master_version": self.master_version,
            "root_key_version": self.root_key_version,
            "not_after": self.not_after.isoformat() if self.not_after else None,
            "state": self.state,
            "granted_by": self.granted_by,
            "approved_by": self.approved_by,
            "proposal_expires_at": (
                self.proposal_expires_at.isoformat() if self.proposal_expires_at else None
            ),
            "scopes": json.loads(self.scopes) if self.scopes else [],
            "resource_restrictions": (
                json.loads(self.resource_restrictions) if self.resource_restrictions else None
            ),
            "resealed_in_rotation": self.resealed_in_rotation,
            "created_at": self.created_at.isoformat() if self.created_at else None,
            "revoked_at": self.revoked_at.isoformat() if self.revoked_at else None,
            "revoke_reason": self.revoke_reason,
        }


__all__ = [
    "ServiceVaultGrant",
    "GRANT_STATE_ACTIVE",
    "GRANT_STATE_PROPOSED",
    "GRANT_STATE_EXPIRED",
    "GRANT_STATE_REVOKED",
    "GRANT_STATE_SUPERSEDED",
    "GRANT_KIND_MASTER",
    "GRANT_KIND_ACCOUNT_KEYS",
]
