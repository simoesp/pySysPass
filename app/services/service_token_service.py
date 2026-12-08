"""Service Token Service - HTTP API adapter (IMPL-025).

This module provides the service token operations expected by the router,
adapting the core implementation from ServiceVaultContextService and
ServiceAccountService.
"""
from __future__ import annotations

import logging
from dataclasses import dataclass
from typing import Optional

from sqlalchemy.orm import Session

from app.models.account import User
from app.models.service_account import AuthTokenMetadata, ServiceAccount, ServiceVaultContext
from app.services.service_vault_context_service import (
    DEFAULT_CONTEXT_LIFETIME_HOURS,
    DEFAULT_INACTIVITY_TIMEOUT_HOURS,
    DEFAULT_TOKEN_EXPIRES_DAYS,
    VALID_SCOPES,
    ServiceAccountError,
    ServiceVaultContextService,
    ServiceVaultError,
    ServiceVaultContextExpired,
    ServiceVaultContextRevoked,
    ServiceIdentityDisabled,
    new_service_id,
    _utc_now_naive,
)
from app.core.service_vault_crypto import (
    SERVICE_VAULT_CONTEXT_VERSION,
    ServiceVaultKeyError,
    ServiceVaultDecryptError,
    decrypt_service_vault_context,
)
from app.core.service_vault_keyring import ServiceVaultKeyMissing
import bcrypt
import json
import secrets
from datetime import timedelta

logger = logging.getLogger(__name__)


class ServiceTokenInvalidError(ServiceVaultError):
    """Service token format invalid or not found."""


class ServiceTokenRevokedError(ServiceVaultError):
    """Service token explicitly revoked."""


class ServiceTokenExpiredError(ServiceVaultError):
    """Service token past its expiry."""


class ServiceTokenScopeDeniedError(ServiceVaultError):
    """Service token lacks required scope."""


class ServiceTokenError(RuntimeError):
    """Base for service token operation errors."""


def hash_service_token(token: str) -> str:
    """PHP Hash::hashKey() semantics, like API tokens: bcrypt with $2y$ tag."""
    hashed = bcrypt.hashpw(token.encode("utf-8"), bcrypt.gensalt(rounds=10))
    return hashed.replace(b"$2b$", b"$2y$").decode()


def verify_service_token(token: str, hashed: Optional[str]) -> bool:
    if not token or not hashed:
        return False
    data = hashed.encode() if isinstance(hashed, str) else hashed
    if data.startswith(b"$2y$"):
        data = b"$2b$" + data[4:]
    try:
        return bcrypt.checkpw(token.encode("utf-8"), data)
    except ValueError:
        return False


@dataclass
class ServiceTokenContext:
    """Validated service token context for request processing."""
    service_id: str
    scopes: list[str]
    resource_restrictions: Optional[dict]


@dataclass
class ServiceTokenMetadata:
    """Service token metadata returned on creation."""
    service_id: str
    scopes_list: list[str]
    expires_at: Optional[str]
    created_at: str


class ServiceTokenService:
    """HTTP-facing service token operations."""

    def __init__(self, db: Session):
        self.db = db

    def validate_service_token(
        self,
        token: str,
        required_scopes: Optional[list[str]] = None,
    ) -> ServiceTokenContext:
        """Validate a service token and return its context.

        Fails closed with specific exceptions for each failure mode.
        """
        # Find token by comparing against all hashes (bcrypt requires compare)
        candidates = self.db.query(AuthTokenMetadata).filter_by(revoked=False).all()
        if not candidates:
            raise ServiceTokenInvalidError("No valid service tokens configured")

        token_meta = None
        for candidate in candidates:
            if verify_service_token(token, candidate.token_hash):
                token_meta = candidate
                break

        if token_meta is None:
            raise ServiceTokenInvalidError("Invalid service token")

        # Check token revocation
        if token_meta.revoked:
            raise ServiceTokenRevokedError("Service token has been revoked")

        # Check token expiry
        now = _utc_now_naive()
        if token_meta.expires_at is not None and now >= token_meta.expires_at:
            raise ServiceTokenExpiredError("Service token has expired")

        # Check service account exists and is enabled
        account = self.db.query(ServiceAccount).filter_by(service_id=token_meta.service_id).first()
        if account is None or not account.enabled:
            raise ServiceIdentityDisabled("Service identity is disabled or does not exist")

        # Check scope requirements
        if required_scopes:
            token_scopes = json.loads(token_meta.scopes) if token_meta.scopes else []
            for scope in required_scopes:
                if scope not in token_scopes:
                    raise ServiceTokenScopeDeniedError(f"Service token lacks required scope: {scope}")

        return ServiceTokenContext(
            service_id=token_meta.service_id,
            scopes=(
                json.loads(token_meta.scopes) if token_meta.scopes else []
            ),
            resource_restrictions=(
                json.loads(token_meta.resource_restrictions)
                if token_meta.resource_restrictions
                else None
            ),
        )

    def create_service_token(
        self,
        service_id: str,
        scopes: list[str],
        owner_id: int,
    ) -> tuple[str, ServiceTokenMetadata]:
        """Create a new service token for an existing service account."""
        account = self.db.query(ServiceAccount).filter_by(service_id=service_id).first()
        if account is None:
            raise ServiceAccountError(f"Service account {service_id} not found")
        if not account.enabled:
            raise ServiceAccountError("Service account is disabled")

        # Validate scopes
        unknown = [s for s in scopes if s not in VALID_SCOPES]
        if unknown:
            raise ServiceTokenError(f"unknown service scopes: {', '.join(unknown)}")

        now = _utc_now_naive()
        plain_token = secrets.token_hex(32)  # 64-char hex secret
        expires_hours = account.token_expires_hours or DEFAULT_TOKEN_EXPIRES_DAYS * 24

        # P-5 fix: UNIQUE(service_id) constraint means we can only have one
        # token per service. Delete the existing token (if any) before creating
        # a new one. This allows rotation over HTTP per ADR-0010 §11/§17.
        existing = self.db.query(AuthTokenMetadata).filter_by(service_id=service_id).first()
        if existing:
            self.db.delete(existing)
            self.db.flush()

        token_meta = AuthTokenMetadata(
            service_id=service_id,
            token_hash=hash_service_token(plain_token),
            owner_id=owner_id,
            scopes=json.dumps(scopes),
            resource_restrictions=None,
            created_at=now,
            expires_at=now + timedelta(hours=expires_hours),
            last_used_at=now,
            revoked=False,
        )
        self.db.add(token_meta)
        self.db.commit()

        self._audit_token_issued(service_id, owner_id, scopes)

        return plain_token, ServiceTokenMetadata(
            service_id=service_id,
            scopes_list=scopes,
            expires_at=token_meta.expires_at.isoformat() if token_meta.expires_at else None,
            created_at=token_meta.created_at.isoformat(),
        )

    def revoke_service_token(
        self,
        service_id: str,
        revoked_by: Optional[int] = None,
        reason: Optional[str] = None,
    ) -> bool:
        """Revoke a service token and its vault context."""
        token_meta = self.db.query(AuthTokenMetadata).filter_by(service_id=service_id).first()
        if token_meta is None:
            return False
        token_meta.revoked = True
        token_meta.revoked_at = _utc_now_naive()
        token_meta.revoke_reason = reason
        self.db.commit()

        # Also revoke the vault context (independent revocation per ADR-0010 §5)
        vault_service = ServiceVaultContextService(self.db)
        vault_service.revoke_context(service_id, revoker_id=revoked_by, reason=reason or "token_revoked")

        return True

    def get_vault_context(self, service_id: str) -> dict:
        """Get the decrypted vault context for a service."""
        vault_service = ServiceVaultContextService(self.db)
        context_row = vault_service.get_valid_context(service_id, renew=True)

        try:
            payload = decrypt_service_vault_context(
                bytes(context_row.encrypted_context), bytes(context_row.encrypted_with_key)
            )
        except (ServiceVaultDecryptError, ServiceVaultKeyError):
            raise
        except Exception as exc:
            raise ServiceVaultError(f"vault context unreadable: {exc}") from exc

        # P-10 fix: audit the credential/vault-read disclosure per ADR-0011
        self._audit_vault_read(service_id)

        return {
            "service_id": service_id,
            "master_password": payload["master_password"],
            "service_key": payload["service_key"],
            "vault_context_version": payload["vault_context_version"],
            "inactivity_timeout_hours": payload["inactivity_timeout_hours"],
        }

    def _audit_vault_read(self, service_id: str) -> None:
        """Record vault context read per ADR-0011 (audit must never break the request)."""
        try:
            from app.models.audit import AuditEventType, AuditResult, AuditSeverity, AuditOperationAction
            from app.services.audit_service import AuditService

            AuditService(self.db).log_event(
                event_type=AuditEventType.AUTH_VAULT_CONTEXT_READ,
                severity=AuditSeverity.INFO,
                actor_type="service",
                result=AuditResult.SUCCESS,
                actor_id=None,
                resource_type="token",
                resource_name=service_id,
                operation_action=AuditOperationAction.READ,
                service_id=service_id,
            )
        except Exception:
            logger.exception("audit event write failed for vault context read")

    def _audit_token_issued(self, service_id: str, owner_id: int, scopes: list[str]) -> None:
        """Record token issuance per ADR-0011 (audit must never break the request)."""
        try:
            from app.models.audit import AuditEventType, AuditResult, AuditSeverity, AuditOperationAction
            from app.services.audit_service import AuditService

            AuditService(self.db).log_event(
                event_type=AuditEventType.AUTH_SERVICE_TOKEN_ISSUED,
                severity=AuditSeverity.INFO,
                actor_type="user",
                result=AuditResult.SUCCESS,
                actor_id=owner_id,
                resource_type="token",
                resource_name=service_id,
                operation_action=AuditOperationAction.WRITE,
                operation_scope=scopes,
                service_id=service_id,
            )
        except Exception:
            logger.exception("audit event write failed for service token issuance")


class ServiceVaultService:
    """HTTP-facing service vault operations."""

    def __init__(self, db: Session):
        self.db = db

    def get_vault_password(self, service_id: str) -> str:
        """Retrieve a vault password for a service account.

        This is used by the admin endpoint to get the PHP-compatible
        vault password for a service account.
        """
        # The vault password is the master password sealed in the context
        vault_service = ServiceVaultContextService(self.db)
        context_row = vault_service.get_valid_context(service_id, renew=True)

        try:
            payload = decrypt_service_vault_context(
                bytes(context_row.encrypted_context), bytes(context_row.encrypted_with_key)
            )
        except (ServiceVaultDecryptError, ServiceVaultKeyError):
            raise
        except Exception as exc:
            raise ServiceVaultError(f"vault context unreadable: {exc}") from exc

        return payload["master_password"]


__all__ = [
    "ServiceTokenService",
    "ServiceVaultService",
    "ServiceTokenContext",
    "ServiceTokenMetadata",
    "ServiceTokenError",
    "ServiceTokenInvalidError",
    "ServiceTokenRevokedError",
    "ServiceTokenExpiredError",
    "ServiceTokenScopeDeniedError",
    "ServiceVaultError",
    "ServiceVaultContextExpired",
    "ServiceVaultContextRevoked",
    "ServiceIdentityDisabled",
    "ServiceAccountError",
    "hash_service_token",
    "verify_service_token",
    "new_service_id",
]
