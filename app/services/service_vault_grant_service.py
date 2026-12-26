"""Service vault provisioning grant domain service (GOV-002B / ADR-0010 §18).

Implements the provisioning-grant lifecycle: create, approve (two-person rule),
renew, revoke, and context derivation. A grant is the only durable source from
which a Service Vault Context may be derived.

Owner-approved decisions (2026-12-07):
1. Single admin may grant; two-person rule for ``export``/``admin`` scopes.
2. No automatic grant renewal; a human renews, with notifications before expiry.
3. Grant lifetime: 30 days default, 90 days maximum, configurable lower.
4. A compromise-flagged disable revokes the identity's grants; a pause does not.
5. (a) Re-seal active grants inside the master-password rotation transaction.
6. Invalidate all service vault contexts at process start.
7. Containment table approved as written.
8. M3 hybrid: read/export scopes get scoped per-account key grants (no master);
   master-bearing grants only for scopes that create accounts.

P0-2 (audit): only an explicit Provisioning Grant may supply master material.
The login-derived master resolution (``MasterKeyProvider.note_login``) is no
longer a source of master material for service provisioning.
"""
from __future__ import annotations

import json
import os
import uuid
from datetime import UTC, datetime, timedelta
from typing import Any, Optional

from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from sqlalchemy.orm import Session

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
from app.core.service_vault_keyring import (
    ServiceVaultKeyMissingError,
    current_master_key,
    get_service_dek,
    provision_service_dek,
)

#: Default grant lifetime (GOV-002B DECISION 3).
DEFAULT_GRANT_LIFETIME_DAYS = 30
#: Maximum grant lifetime (GOV-002B DECISION 3).
MAX_GRANT_LIFETIME_DAYS = 90
#: Two-person-rule proposal TTL (DECISION 1): a proposed grant must be approved
#: within this window or it lapses.
TWO_PERSON_PROPOSAL_TTL_HOURS = 24

#: Scopes that create accounts and therefore need a master-bearing grant
#: (GOV-002B addendum, DECISION 8 / Option M3). All other scopes get scoped
#: per-account key grants with no global master exposure.
_ACCOUNT_CREATING_SCOPES = frozenset({"write", "admin"})
#: Scopes subject to the two-person rule (DECISION 1).
_TWO_PERSON_SCOPES = frozenset({"export", "admin"})


def _utc_now_naive() -> datetime:
    return datetime.now(UTC).replace(tzinfo=None)


class ServiceVaultGrantError(Exception):
    """Base error for grant operations."""


class ServiceVaultGrantNotFoundError(ServiceVaultGrantError):
    """The requested grant does not exist."""


class ServiceVaultGrantInvalidStateError(ServiceVaultGrantError):
    """The grant is not in a state that permits the operation."""


class ServiceVaultGrantExpiredError(ServiceVaultGrantError):
    """The grant has passed its absolute expiry."""


class ServiceVaultGrantApprovalRequiredError(ServiceVaultGrantError):
    """A two-person-rule grant needs a second administrator to approve it."""


class ServiceVaultGrantMasterRequiredError(ServiceVaultGrantError):
    """The granting session is not vault-unlocked (no master material)."""


class ServiceVaultGrantService:
    """Domain service for provisioning grants (GOV-002B).

    Only this service and the service-vault context service read grant
    envelopes; the API layer never sees them (GOV-002B §3).
    """

    def __init__(self, db: Session) -> None:
        self.db = db

    # ------------------------------------------------------------------
    # Grant creation
    # ------------------------------------------------------------------

    def create_grant(
        self,
        *,
        service_id: str,
        master_pass: Optional[str],
        scopes: list[str],
        granted_by: int,
        resource_restrictions: Optional[dict[str, Any]] = None,
        lifetime_days: Optional[float] = None,
        approved_by: Optional[int] = None,
    ) -> dict:
        """Create a provisioning grant for a service identity.

        The master material comes from the granting authority's live unlocked
        session (``master_pass``), never from the request body (GOV-002B §2).
        For M3 (DECISION 8), scopes that create accounts get a master-bearing
        grant; all other scopes get scoped per-account key grants.

        Under the two-person rule (DECISION 1), ``export``/``admin`` scopes
        create a ``proposed`` grant that a second administrator must approve
        within :data:`TWO_PERSON_PROPOSAL_TTL_HOURS`.
        """
        account = self._get_account(service_id)
        if not account.enabled:
            raise ServiceVaultGrantError(
                f"Service identity {service_id} is disabled; cannot grant"
            )

        if lifetime_days is None:
            lifetime_days = DEFAULT_GRANT_LIFETIME_DAYS
        lifetime_days = self._clamp_lifetime(lifetime_days)

        grant_kind = self._determine_grant_kind(scopes)
        needs_two_person = bool(set(scopes) & _TWO_PERSON_SCOPES)

        if grant_kind == GRANT_KIND_MASTER and not master_pass:
            raise ServiceVaultGrantMasterRequiredError(
                "A master-bearing grant requires a vault-unlocked session "
                "(master material is never read from configuration or logs)"
            )

        grant_id = f"grant_{uuid.uuid4().hex}"
        now = _utc_now_naive()
        not_after = now + timedelta(days=lifetime_days)

        # Determine state: two-person scopes start proposed unless already approved.
        if needs_two_person and approved_by is None:
            state = GRANT_STATE_PROPOSED
            proposal_expires_at = now + timedelta(hours=TWO_PERSON_PROPOSAL_TTL_HOURS)
        else:
            state = GRANT_STATE_ACTIVE
            proposal_expires_at = None

        master_version = self._current_master_version()
        root_key_version = self._current_root_key_version()

        # Seal the envelope under the per-service DEK.
        envelope, nonce = self._seal_envelope(
            service_id=service_id,
            grant_id=grant_id,
            grant_kind=grant_kind,
            master_pass=master_pass,
            master_version=master_version,
            root_key_version=root_key_version,
            resource_restrictions=resource_restrictions,
        )

        grant = ServiceVaultGrant(
            grant_id=grant_id,
            service_id=service_id,
            grant_kind=grant_kind,
            grant_envelope=envelope,
            grant_envelope_nonce=nonce,
            master_version=master_version,
            root_key_version=root_key_version,
            not_after=not_after,
            state=state,
            granted_by=granted_by,
            approved_by=approved_by,
            proposal_expires_at=proposal_expires_at,
            scopes=json.dumps(scopes),
            resource_restrictions=(
                json.dumps(resource_restrictions) if resource_restrictions else None
            ),
            created_at=now,
            updated_at=now,
        )
        self.db.add(grant)
        self.db.flush()  # assign id without committing (caller owns the transaction)

        return grant.to_dict()

    def approve_grant(self, *, grant_id: str, approved_by: int) -> dict:
        """Second administrator approves a proposed grant (two-person rule).

        The approver must differ from the grantor (DECISION 1). Approval must
        happen within the proposal TTL or the grant lapses.
        """
        grant = self._get_grant_or_404(grant_id)
        if grant.state != GRANT_STATE_PROPOSED:
            raise ServiceVaultGrantInvalidStateError(
                f"Grant {grant_id} is {grant.state}, not proposed"
            )
        if grant.proposal_expires_at and grant.proposal_expires_at < _utc_now_naive():
            grant.state = GRANT_STATE_EXPIRED
            grant.updated_at = _utc_now_naive()
            raise ServiceVaultGrantExpiredError(
                f"Proposal for grant {grant_id} lapsed before approval"
            )
        if grant.granted_by == approved_by:
            raise ServiceVaultGrantApprovalRequiredError(
                "The two-person rule requires a second administrator; the "
                "grantor cannot approve their own proposal"
            )
        grant.state = GRANT_STATE_ACTIVE
        grant.approved_by = approved_by
        grant.proposal_expires_at = None
        grant.updated_at = _utc_now_naive()
        self.db.flush()
        return grant.to_dict()

    # ------------------------------------------------------------------
    # Grant renewal / revocation
    # ------------------------------------------------------------------

    def renew_grant(
        self,
        *,
        grant_id: str,
        master_pass: Optional[str],
        renewed_by: int,
        lifetime_days: Optional[float] = None,
    ) -> dict:
        """Renew a grant: issue a new grant and supersede the old one.

        Renewing a grant is a provisioning act governed by the same authority
        rules as creation (GOV-002B §5). The new grant copies scopes and
        resource restrictions; the previous grant becomes ``superseded``.
        """
        old = self._get_grant_or_404(grant_id)
        if old.state not in (GRANT_STATE_ACTIVE, GRANT_STATE_EXPIRED):
            raise ServiceVaultGrantInvalidStateError(
                f"Grant {grant_id} is {old.state}; only active or expired grants renew"
            )
        if old.state == GRANT_STATE_EXPIRED and old.not_after < _utc_now_naive():
            # Renewal after expiry is allowed (a human re-grants), but the new
            # grant gets a fresh lifetime.
            pass

        scopes = json.loads(old.scopes) if old.scopes else []
        restrictions = (
            json.loads(old.resource_restrictions) if old.resource_restrictions else None
        )

        new_grant = self.create_grant(
            service_id=old.service_id,
            master_pass=master_pass,
            scopes=scopes,
            granted_by=renewed_by,
            resource_restrictions=restrictions,
            lifetime_days=lifetime_days,
        )
        # Supersede the old grant.
        old.state = GRANT_STATE_SUPERSEDED
        old.updated_at = _utc_now_naive()
        self.db.flush()
        return new_grant

    def revoke_grant(self, *, grant_id: str, revoked_by: int, reason: str) -> dict:
        """Revoke a grant. The grant record is retained for audit (GOV-002B §1)."""
        grant = self._get_grant_or_404(grant_id)
        if grant.state in (GRANT_STATE_REVOKED, GRANT_STATE_EXPIRED, GRANT_STATE_SUPERSEDED):
            raise ServiceVaultGrantInvalidStateError(
                f"Grant {grant_id} is already {grant.state}"
            )
        grant.state = GRANT_STATE_REVOKED
        grant.revoked_at = _utc_now_naive()
        grant.revoke_reason = reason[:190]
        grant.updated_at = _utc_now_naive()
        self.db.flush()
        return grant.to_dict()

    def revoke_grants_for_identity(
        self, *, service_id: str, revoked_by: int, reason: str
    ) -> int:
        """Revoke every active/proposed grant for an identity (DECISION 4).

        Used by a compromise-flagged disable. Returns the number revoked.
        """
        count = 0
        grants = (
            self.db.query(ServiceVaultGrant)
            .filter(
                ServiceVaultGrant.service_id == service_id,
                ServiceVaultGrant.state.in_([GRANT_STATE_ACTIVE, GRANT_STATE_PROPOSED]),
            )
            .all()
        )
        now = _utc_now_naive()
        for grant in grants:
            grant.state = GRANT_STATE_REVOKED
            grant.revoked_at = now
            grant.revoke_reason = reason[:190]
            grant.updated_at = now
            count += 1
        if count:
            self.db.flush()
        return count

    # ------------------------------------------------------------------
    # Queries
    # ------------------------------------------------------------------

    def list_grants(self, service_id: Optional[str] = None) -> list[dict]:
        query = self.db.query(ServiceVaultGrant)
        if service_id:
            query = query.filter(ServiceVaultGrant.service_id == service_id)
        return [g.to_dict() for g in query.order_by(ServiceVaultGrant.created_at.desc()).all()]

    def get_grant(self, grant_id: str) -> Optional[dict]:
        grant = self._get_grant_or_404(grant_id)
        return grant.to_dict()

    def get_active_grants(self, service_id: str) -> list[ServiceVaultGrant]:
        """Return currently-valid grants for a service (active, unexpired)."""
        now = _utc_now_naive()
        return (
            self.db.query(ServiceVaultGrant)
            .filter(
                ServiceVaultGrant.service_id == service_id,
                ServiceVaultGrant.state == GRANT_STATE_ACTIVE,
                ServiceVaultGrant.not_after > now,
            )
            .order_by(ServiceVaultGrant.not_after.asc())
            .all()
        )

    # ------------------------------------------------------------------
    # Context derivation (GOV-002B §4)
    # ------------------------------------------------------------------

    def derive_master_from_grant(self, grant: ServiceVaultGrant) -> str:
        """Open a master-bearing grant envelope and return the master password.

        The caller must have already validated token, identity, scope and grant
        state. Raises :class:`ServiceVaultGrantError` if the envelope cannot be
        opened (tampering, wrong DEK, stale master version).
        """
        if grant.grant_kind != GRANT_KIND_MASTER:
            raise ServiceVaultGrantError(
                f"Grant {grant.grant_id} is {grant.grant_kind}, not master-bearing"
            )
        dek = self._get_dek(grant.service_id)
        aad = self._build_aad(
            service_id=grant.service_id,
            grant_id=grant.grant_id,
            master_version=grant.master_version,
            root_key_version=grant.root_key_version,
        )
        try:
            plaintext = AESGCM(dek).decrypt(
                bytes(grant.grant_envelope_nonce), bytes(grant.grant_envelope), aad
            )
        except Exception as exc:  # noqa: BLE001 — AEAD failure means unusable grant
            raise ServiceVaultGrantError(
                f"Grant {grant.grant_id} envelope could not be opened"
            ) from exc
        return plaintext.decode("utf-8")

    def derive_account_keys_from_grant(
        self, grant: ServiceVaultGrant
    ) -> dict[str, str]:
        """Open an account-keys grant envelope and return {account_id: key}.

        M3 (DECISION 8): read/export scopes get scoped per-account key grants
        with no global master exposure.
        """
        if grant.grant_kind != GRANT_KIND_ACCOUNT_KEYS:
            raise ServiceVaultGrantError(
                f"Grant {grant.grant_id} is {grant.grant_kind}, not account-keys"
            )
        dek = self._get_dek(grant.service_id)
        aad = self._build_aad(
            service_id=grant.service_id,
            grant_id=grant.grant_id,
            master_version=grant.master_version,
            root_key_version=grant.root_key_version,
        )
        try:
            plaintext = AESGCM(dek).decrypt(
                bytes(grant.grant_envelope_nonce), bytes(grant.grant_envelope), aad
            )
        except Exception as exc:  # noqa: BLE001
            raise ServiceVaultGrantError(
                f"Grant {grant.grant_id} envelope could not be opened"
            ) from exc
        return json.loads(plaintext.decode("utf-8"))

    # ------------------------------------------------------------------
    # Rotation re-seal (GOV-002B DECISION 5a, addendum R1-R6)
    # ------------------------------------------------------------------

    def reseal_active_grants(
        self,
        *,
        new_master_pass: str,
        rotation_id: str,
        resealed_by: Optional[int] = None,
    ) -> dict:
        """Re-seal every active grant under the new master version.

        Called inside the master-password rotation transaction (DECISION 5a).
        Guarantees (addendum R1-R6):
        - R2: only active, unexpired, enabled-identity grants are re-sealed.
        - R4: scopes, expiry, restrictions and the original grantor are copied;
          ``resealed_in_rotation`` records the rotation, not a new grantor.
        - R5: no secret material is returned or logged; counts only.

        Returns a counts dict (re-sealed, skipped-expired, skipped-revoked).
        """
        now = _utc_now_naive()
        new_master_version = self._current_master_version()
        root_key_version = self._current_root_key_version()

        resealed = 0
        skipped_expired = 0
        skipped_revoked = 0

        # R2: select active grants whose identity is enabled.
        candidates = (
            self.db.query(ServiceVaultGrant)
            .join(ServiceAccount, ServiceAccount.service_id == ServiceVaultGrant.service_id)
            .filter(
                ServiceVaultGrant.state == GRANT_STATE_ACTIVE,
                ServiceAccount.enabled.is_(True),
            )
            .all()
        )

        for grant in candidates:
            if grant.not_after <= now:
                # Expired: not re-sealed; old envelope retained for audit.
                skipped_expired += 1
                continue

            scopes = json.loads(grant.scopes) if grant.scopes else []
            restrictions = (
                json.loads(grant.resource_restrictions)
                if grant.resource_restrictions
                else None
            )

            # Re-seal under the new master version, same DEK, same expiry.
            envelope, nonce = self._seal_envelope(
                service_id=grant.service_id,
                grant_id=grant.grant_id,
                grant_kind=grant.grant_kind,
                master_pass=new_master_pass,
                master_version=new_master_version,
                root_key_version=root_key_version,
                resource_restrictions=restrictions,
            )
            grant.grant_envelope = envelope
            grant.grant_envelope_nonce = nonce
            grant.master_version = new_master_version
            grant.root_key_version = root_key_version
            grant.resealed_in_rotation = rotation_id
            grant.updated_at = now
            resealed += 1

        if resealed or skipped_expired or skipped_revoked:
            self.db.flush()

        return {
            "resealed": resealed,
            "skipped_expired": skipped_expired,
            "skipped_revoked": skipped_revoked,
        }

    # ------------------------------------------------------------------
    # Internal helpers
    # ------------------------------------------------------------------

    def _get_account(self, service_id: str) -> ServiceAccount:
        account = (
            self.db.query(ServiceAccount)
            .filter(ServiceAccount.service_id == service_id)
            .first()
        )
        if not account:
            raise ServiceVaultGrantError(f"Service identity {service_id} not found")
        return account

    def _get_grant_or_404(self, grant_id: str) -> ServiceVaultGrant:
        grant = (
            self.db.query(ServiceVaultGrant)
            .filter(ServiceVaultGrant.grant_id == grant_id)
            .first()
        )
        if not grant:
            raise ServiceVaultGrantNotFoundError(f"Grant {grant_id} not found")
        return grant

    @staticmethod
    def _clamp_lifetime(lifetime_days: float) -> float:
        if lifetime_days <= 0:
            raise ServiceVaultGrantError("Grant lifetime must be positive")
        return min(lifetime_days, MAX_GRANT_LIFETIME_DAYS)

    @staticmethod
    def _determine_grant_kind(scopes: list[str]) -> str:
        """M3 (DECISION 8): master-bearing only for account-creating scopes."""
        if set(scopes) & _ACCOUNT_CREATING_SCOPES:
            return GRANT_KIND_MASTER
        return GRANT_KIND_ACCOUNT_KEYS

    def _current_master_version(self) -> int:
        """Current master-password version. Incremented on each rotation.

        Tracked via the ``serviceVaultMasterVersion`` config parameter so the
        value survives restarts and is shared across processes.
        """
        from app.models.account import Config

        row = (
            self.db.query(Config)
            .filter(Config.parameter == "serviceVaultMasterVersion")
            .first()
        )
        if row is None:
            row = Config(parameter="serviceVaultMasterVersion", value="1")
            self.db.add(row)
            self.db.flush()
            return 1
        try:
            return int(row.value)
        except (TypeError, ValueError):
            return 1

    def bump_master_version(self) -> int:
        """Increment and return the master-password version (called on rotation)."""
        from app.models.account import Config

        current = self._current_master_version()
        new_version = current + 1
        row = (
            self.db.query(Config)
            .filter(Config.parameter == "serviceVaultMasterVersion")
            .first()
        )
        if row:
            row.value = str(new_version)
        else:
            self.db.add(Config(parameter="serviceVaultMasterVersion", value=str(new_version)))
        self.db.flush()
        return new_version

    @staticmethod
    def _current_root_key_version() -> str:
        """Current root-key (Service Vault Key) version id."""
        try:
            key_id, _ = current_master_key()
            return key_id
        except ServiceVaultKeyMissingError:
            return "v1"

    def _get_dek(self, service_id: str) -> bytes:
        """Get the per-service DEK, provisioning one if absent."""
        try:
            _, dek = get_service_dek(service_id)
            return dek
        except ServiceVaultKeyMissingError:
            provision_service_dek(service_id)
            _, dek = get_service_dek(service_id)
            return dek

    @staticmethod
    def _build_aad(
        *,
        service_id: str,
        grant_id: str,
        master_version: int,
        root_key_version: str,
    ) -> bytes:
        """AAD binds service id, grant id, master version and root-key version.

        Tampering with any bound field makes the envelope unopenable
        (GOV-002B §3).
        """
        return f"{service_id}|{grant_id}|{master_version}|{root_key_version}".encode("utf-8")

    def _seal_envelope(
        self,
        *,
        service_id: str,
        grant_id: str,
        grant_kind: str,
        master_pass: Optional[str],
        master_version: int,
        root_key_version: str,
        resource_restrictions: Optional[dict[str, Any]],
    ) -> tuple[bytes, bytes]:
        """Seal the grant material under the per-service DEK.

        Returns ``(envelope, nonce)``. For master-bearing grants the plaintext
        is the master password; for account-keys grants it is a JSON map of
        {account_id: unlocked_key}.
        """
        dek = self._get_dek(service_id)
        aad = self._build_aad(
            service_id=service_id,
            grant_id=grant_id,
            master_version=master_version,
            root_key_version=root_key_version,
        )
        if grant_kind == GRANT_KIND_MASTER:
            plaintext = (master_pass or "").encode("utf-8")
        else:
            # M3 account-keys grant: seal the unlocked per-account keys inside
            # the service's resource scope. For now we seal an empty map when
            # no accounts are resolvable; the scope-aware key collection is
            # populated by the account-key collection helper below.
            account_keys = self._collect_account_keys(
                service_id=service_id,
                master_pass=master_pass,
                resource_restrictions=resource_restrictions,
            )
            plaintext = json.dumps(account_keys).encode("utf-8")

        nonce = os.urandom(12)
        envelope = AESGCM(dek).encrypt(nonce, plaintext, aad)
        return envelope, nonce

    def _collect_account_keys(
        self,
        *,
        service_id: str,
        master_pass: Optional[str],
        resource_restrictions: Optional[dict[str, Any]],
    ) -> dict[str, str]:
        """Collect unlocked per-account keys inside the service's resource scope.

        M3 (DECISION 8 / Option M1): at grant time the provisioning authority
        unlocks only the per-account keys inside the service's resource scope
        and seals those unlocked keys, not the master. Accounts created or moved
        into scope after the grant are invisible until the grant is refreshed.
        """
        from app.core.defuse_compat import unlock_mkey
        from app.models.account import Account, UserToUserGroup

        query = self.db.query(Account)
        restrictions = resource_restrictions or {}
        groups = restrictions.get("groups")
        exclude_private = restrictions.get("exclude_private", False)

        if groups:
            # Restrict to accounts owned by users in the given groups.
            from app.models.account import UserGroup

            group_ids = (
                self.db.query(UserGroup.id)
                .filter(UserGroup.name.in_(groups))
                .subquery()
            )
            user_ids = (
                self.db.query(UserToUserGroup.userId)
                .filter(UserToUserGroup.userGroupId.in_(group_ids))
                .subquery()
            )
            query = query.filter(Account.userId.in_(user_ids))

        if exclude_private:
            query = query.filter(Account.private == 0)

        account_keys: dict[str, str] = {}
        for account in query.all():
            key_raw = account.key
            if not key_raw:
                continue
            try:
                key_ascii = (
                    key_raw.decode("ascii") if isinstance(key_raw, (bytes, bytearray)) else str(key_raw)
                )
                # unlock_mkey returns raw key bytes; encode as base64 for storage
                raw_key = unlock_mkey(key_ascii, master_pass or "")
                import base64

                account_keys[str(account.id)] = base64.b64encode(raw_key).decode("ascii")
            except Exception:  # noqa: BLE001 — a single unreadable key is skipped
                continue
        return account_keys


__all__ = [
    "ServiceVaultGrantService",
    "ServiceVaultGrantError",
    "ServiceVaultGrantNotFoundError",
    "ServiceVaultGrantInvalidStateError",
    "ServiceVaultGrantExpiredError",
    "ServiceVaultGrantApprovalRequiredError",
    "ServiceVaultGrantMasterRequiredError",
    "DEFAULT_GRANT_LIFETIME_DAYS",
    "MAX_GRANT_LIFETIME_DAYS",
    "TWO_PERSON_PROPOSAL_TTL_HOURS",
]
