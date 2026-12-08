"""Service Account Service - HTTP API adapter (IMPL-025).

This module adapts the core service account implementation to the HTTP
router interface. It uses the underlying ServiceAccountService from
app.services.service_account_service but provides the method signatures
expected by the router.
"""
from __future__ import annotations

from typing import Optional

from sqlalchemy.orm import Session

from app.models.account import User
from app.models.service_account import AuthTokenMetadata, ServiceAccount, ServiceVaultContext
from app.schemas.service_account import ServiceAccountCreate
from app.services.service_token_service import (
    ServiceTokenService,
    ServiceTokenError,
    ServiceTokenInvalidError,
    ServiceTokenRevokedError,
    ServiceTokenExpiredError,
    ServiceTokenScopeDeniedError,
    ServiceVaultError,
    ServiceVaultContextExpiredError,
    ServiceVaultContextRevokedError,
    ServiceVaultKeyError,
    ServiceVaultDecryptError,
    new_service_id,
    hash_service_token,
    verify_service_token,
)
from app.services.service_vault_context_service import (
    DEFAULT_CONTEXT_LIFETIME_HOURS,
    DEFAULT_INACTIVITY_TIMEOUT_HOURS,
    DEFAULT_TOKEN_EXPIRES_DAYS,
    VALID_SCOPES,
    ServiceAccountError,
    ServiceVaultContextService,
    _utc_now_naive,
)
from app.core.service_vault_crypto import (
    SERVICE_VAULT_CONTEXT_VERSION,
    ServiceVaultKeyError,
    resolve_service_vault_key,
    _keyring_active,
)
from app.core.service_vault_keyring import (
    ServiceVaultKeyMissingError,
    provision_service_dek,
)
from app.services.audit_service import AuditService
from app.models.audit import AuditEventType, AuditResult, AuditSeverity
from app.core.operations import record_failure
import bcrypt
import hashlib
import json
import secrets
from datetime import timedelta


class ServiceAccountService:
    """HTTP-facing service account operations.

    Adapts the core implementation to the router's expected interface.
    """

    def __init__(self, db: Session):
        self.db = db

    def create_service_account(self, service_account=None, **fields) -> dict:
        """Create a service account from a ServiceAccountCreate schema.

        The HTTP router calls this adapter with the validated request fields
        as keyword arguments (ADR-0018 §3); direct/unit callers may pass the
        ``ServiceAccountCreate`` schema itself. Accept both shapes so the
        contract is exercised end-to-end rather than only via mocks.
        """
        if service_account is None:
            service_account = ServiceAccountCreate(**fields)
        scopes = [s.value if hasattr(s, "value") else str(s) for s in (service_account.scopes or ["read"])]
        unknown = [s for s in scopes if s not in VALID_SCOPES]
        if unknown:
            raise ServiceAccountError(f"unknown service scopes: {', '.join(unknown)}")
        if not service_account.service_name or not str(service_account.service_name).strip():
            raise ServiceAccountError("service_name is required")
        for name, value in (("context_lifetime_hours", service_account.context_lifetime_hours),
                            ("inactivity_timeout_hours", service_account.inactivity_timeout_hours)):
            if not isinstance(value, (int, float)) or isinstance(value, bool) or value <= 0:
                raise ServiceAccountError(f"{name} must be greater than zero")
        token_exp_hours = service_account.token_expires_hours
        if token_exp_hours is not None and (
            not isinstance(token_exp_hours, (int, float)) or token_exp_hours <= 0
        ):
            raise ServiceAccountError("token_expires_hours must be greater than zero")

        # For HTTP API, we don't have a login_password - we need the owner's master
        # This will fail closed per ADR-0010 §3
        owner = self.db.get(User, service_account.owner_id if hasattr(service_account, 'owner_id') else 0)
        # In the HTTP path, the current user is the creator - get from the request context
        # For now, we'll require the owner_id to be passed or derived from current_user
        # This is a simplification - the real implementation needs the master password

        # Get current user from context (this is set by the dependency)
        # For now, we'll use a placeholder - the actual owner_id should come from the request
        owner_id = getattr(service_account, 'owner_id', None)
        if owner_id is None:
            # Try to get from the request context or use a default admin
            owner = self.db.query(User).filter(User.isAdminApp.is_(True)).first()
            if not owner:
                raise ServiceAccountError("no admin user available to own the service account")
            owner_id = owner.id
        else:
            owner = self.db.get(User, owner_id)
            if owner is None:
                raise ServiceAccountError(f"owner user {owner_id} does not exist")

        if self.db.query(ServiceAccount).filter_by(service_name=service_account.service_name).first():
            raise ServiceAccountError(f"a service account named '{service_account.service_name}' already exists")

        # Fail-secure on SERVICE_VAULT_KEY configuration (ADR-0010 §3).
        try:
            key_material = resolve_service_vault_key()
        except ServiceVaultKeyError:
            raise

        # For HTTP API, we cannot get the master password - this is a design limitation
        # The service account creation via HTTP requires the master password to be available
        # via the unlock artifact or login fingerprint. We'll fail with a clear message.
        from app.core.service_vault_key import master_key_provider
        master = master_key_provider.resolve(self.db, user=owner)
        if master is None:
            raise ServiceAccountError(
                "cannot resolve the owner's master password for the service vault context; "
                "sign in first, or bootstrap the deployment unlock artifact "
                "(scripts/generate_service_vault_master.py)"
            )

        now = _utc_now_naive()
        service_id = new_service_id()
        token = secrets.token_hex(32)  # 64-char hex secret, one-time disclosure
        expires_hours = (
            service_account.token_expires_hours
            if service_account.token_expires_hours
            else DEFAULT_TOKEN_EXPIRES_DAYS * 24
        )

        account = ServiceAccount(
            service_id=service_id,
            service_name=service_account.service_name,
            owner_id=owner_id,
            purpose=service_account.purpose or "",
            scopes=json.dumps(scopes),
            resource_restrictions=(
                json.dumps(service_account.resource_restrictions)
                if service_account.resource_restrictions
                else None
            ),
            enabled=True,
            context_lifetime_hours=float(service_account.context_lifetime_hours),
            inactivity_timeout_hours=float(service_account.inactivity_timeout_hours),
            token_expires_hours=float(expires_hours),
            created_at=now,
            updated_at=now,
            last_used_at=now,
        )
        token_meta = AuthTokenMetadata(
            service_id=service_id,
            token_hash=hash_service_token(token),
            owner_id=owner_id,
            scopes=json.dumps(scopes),
            resource_restrictions=(
                json.dumps(service_account.resource_restrictions)
                if service_account.resource_restrictions
                else None
            ),
            created_at=now,
            expires_at=now + timedelta(hours=expires_hours),
            last_used_at=now,
            revoked=False,
        )
        self.db.add(account)
        self.db.add(token_meta)
        self.db.flush()

        # Provision a per-service DEK only when keyring is active
        if _keyring_active():
            try:
                provision_service_dek(service_id)
            except ServiceVaultKeyMissingError:
                raise ServiceAccountError(
                    "cannot provision service DEK: service vault keyring not initialized"
                )

        service_key = hashlib.sha256(
            b"svk|" + key_material + service_id.encode("utf-8")
        ).hexdigest()
        # SEC-P4 (ADR-0010 §4): provisioning seals NO vault context. A sealed
        # context is vault material; it is created lazily by the first read-
        # scoped vault access (ServiceVaultService.get_vault_context ->
        # get_valid_context -> provision), after the scope gate. A token
        # without the read scope therefore gets 403 at the bearer dependency
        # and leaves no vault material behind. The provisioning response
        # reports the context version the lazily sealed context will carry.
        self.db.commit()

        self._audit_created(service_id, service_account.service_name, owner, scopes)

        return {
            "service_id": service_id,
            "service_name": service_account.service_name,
            "owner_id": owner_id,
            "purpose": service_account.purpose or "",
            "scopes": scopes,
            "resource_restrictions": service_account.resource_restrictions,
            "enabled": True,
            "created_at": now,
            "context_lifetime_hours": service_account.context_lifetime_hours,
            "inactivity_timeout_hours": service_account.inactivity_timeout_hours,
            "vault_context_version": SERVICE_VAULT_CONTEXT_VERSION,
        }

    def _audit_created(self, service_id, service_name, owner, scopes,
                       bootstrap_source: Optional[str] = None) -> None:
        actor_type = "service" if bootstrap_source == "operator_bootstrap" else "user"
        metadata = {"scopes": scopes}
        error_message = None
        if bootstrap_source:
            metadata["operator_bootstrap"] = True
            error_message = "operator_bootstrap=true"
        try:
            AuditService(self.db).log_event(
                event_type=AuditEventType.AUTH_SERVICE_CREATED,
                severity=AuditSeverity.INFO,
                actor_type=actor_type,
                actor_id=None if bootstrap_source else owner.id,
                actor_username="service-vault-operator" if bootstrap_source else owner.username,
                result=AuditResult.SUCCESS.value,
                resource_type="token",
                resource_name=service_name,
                operation_action="write",
                service_id=service_id,
                error_message=error_message,
                metadata=metadata,
            )
        except Exception:  # pragma: no cover - audit must not break provisioning
            record_failure("audit_service_created")

    def list_service_accounts(self) -> list[dict]:
        accounts = self.db.query(ServiceAccount).all()
        return [
            {
                "service_id": sa.service_id,
                "service_name": sa.service_name,
                "owner_id": sa.owner_id,
                "purpose": sa.purpose,
                "scopes": sa.scopes_list,
                "resource_restrictions": sa.restrictions,
                "enabled": sa.enabled,
                "created_at": sa.created_at,
                "context_lifetime_hours": sa.context_lifetime_hours or DEFAULT_CONTEXT_LIFETIME_HOURS,
                "inactivity_timeout_hours": sa.inactivity_timeout_hours or DEFAULT_INACTIVITY_TIMEOUT_HOURS,
                "vault_context_version": SERVICE_VAULT_CONTEXT_VERSION,
            }
            for sa in accounts
        ]

    def get_service_account(self, account_id: int) -> Optional[dict]:
        sa = self.db.query(ServiceAccount).filter(ServiceAccount.id == account_id).first()
        if not sa:
            return None
        return {
            "service_id": sa.service_id,
            "service_name": sa.service_name,
            "owner_id": sa.owner_id,
            "purpose": sa.purpose,
            "scopes": sa.scopes_list,
            "resource_restrictions": sa.restrictions,
            "enabled": sa.enabled,
            "created_at": sa.created_at,
            "context_lifetime_hours": sa.context_lifetime_hours or DEFAULT_CONTEXT_LIFETIME_HOURS,
            "inactivity_timeout_hours": sa.inactivity_timeout_hours or DEFAULT_INACTIVITY_TIMEOUT_HOURS,
            "vault_context_version": SERVICE_VAULT_CONTEXT_VERSION,
        }

    def disable_service_account(self, account_id: int) -> bool:
        sa = self.db.query(ServiceAccount).filter(ServiceAccount.id == account_id).first()
        if sa is None:
            return False
        sa.enabled = False
        sa.updated_at = _utc_now_naive()
        self.db.commit()
        return True


__all__ = [
    "ServiceAccountService",
    "ServiceAccountError",
]
