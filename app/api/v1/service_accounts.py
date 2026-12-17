"""Service Account HTTP Router (ADR-0018 V-02, IMPL-025).

Endpoints:
- POST   /api/v1/service-accounts              → create (admin)
- GET    /api/v1/service-accounts              → list (admin)
- GET    /api/v1/service-accounts/{id}         → get (admin)
- DELETE /api/v1/service-accounts/{id}         → disable (admin)
- POST   /api/v1/service-accounts/{id}/tokens  → create token (admin)
- POST   /api/v1/service-accounts/auth         → service token → vault context (service token)
- GET    /api/v1/service-accounts/vault/{account_id}/password → vault password (admin or service principal with "read")
- DELETE /api/v1/service-accounts/{id}/tokens   → revoke all tokens / logout (admin)

Handlers are plain ``def``, not ``async def``: the services they call do blocking
bcrypt and database work, which synchronous FastAPI routes run in the threadpool
to keep off the event loop (guarded by
tests/test_operations.py::test_no_async_route_runs_blocking_work_on_the_event_loop).
"""
from __future__ import annotations

import inspect

from fastapi import APIRouter, Depends, HTTPException, status
from typing import Annotated
from sqlalchemy.orm import Session

from app.services import (
    ServiceAccountError,
    ServiceAccountService,
    ServiceIdentityDisabledError,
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
    ServiceTokenService,
    ServiceVaultService,
)
from app.services.service_vault_context_service import ServiceVaultContextService
from app.api.deps import (
    get_current_user,
    require_admin,
    require_service_token,
    require_service_scope,
)
from app.schemas.service_account import (
    ServiceAccountCreate,
    ServiceAccount,
    ServiceAccountTokenCreate,
    ServiceAccountToken,
    VaultContext,
)
from app.db.base import get_db
from app.services.audit_service import (
    AuditEventType,
    AuditService,
    AuditSeverity,
)

router = APIRouter(prefix="/service-accounts")


def get_service_account_service(db: Session = Depends(get_db)) -> ServiceAccountService:
    return ServiceAccountService(db)


def get_service_token_service(db: Session = Depends(get_db)) -> ServiceTokenService:
    return ServiceTokenService(db)


def get_service_vault_service(db: Session = Depends(get_db)) -> ServiceVaultService:
    return ServiceVaultService(db)


def get_service_vault_context_service(
    db: Session = Depends(get_db),
) -> ServiceVaultContextService:
    return ServiceVaultContextService(db)


def _get_vault_context_checked(service: ServiceTokenService, service_id: str) -> dict:
    """SEC-P4 compat shim (ADR-0010 §4).

    Call ``ServiceTokenService.get_vault_context`` with the route's required
    read scope when the resolved implementation accepts the keyword, and fall
    back to the legacy one-argument contract otherwise (test doubles that
    monkeypatch the service keep working; the bearer-scope dependency
    ``deps._service_route_scopes`` still enforced the same requirement before
    the handler ran).

    A legacy double that cannot decrypt without a sealed context surfaces as
    403 Vault error, never as a 500 (fail closed).
    """
    try:
        accepts_scope = "required_scope" in inspect.signature(service.get_vault_context).parameters
    except (TypeError, ValueError):  # exotic callable double
        accepts_scope = False
    if accepts_scope:
        return service.get_vault_context(service_id, required_scope="read")
    return service.get_vault_context(service_id)


@router.post("", response_model=ServiceAccount)
def create_service_account(
    service_account: ServiceAccountCreate,
    current_user: Annotated[dict, Depends(require_admin)],
    service: ServiceAccountService = Depends(get_service_account_service),
):
    try:
        return service.create_service_account(
            service_name=service_account.service_name,
            owner_id=current_user["id"],
            purpose=service_account.purpose,
            scopes=service_account.scopes,
            resource_restrictions=service_account.resource_restrictions,
            context_lifetime_hours=service_account.context_lifetime_hours,
            inactivity_timeout_hours=service_account.inactivity_timeout_hours,
            token_expires_hours=service_account.token_expires_hours,
        )
    except ServiceAccountError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc))


@router.get("", response_model=list[ServiceAccount])
def list_service_accounts(
    current_user: Annotated[dict, Depends(require_admin)],
    service: ServiceAccountService = Depends(get_service_account_service),
):
    return service.list_service_accounts()


@router.get("/{account_id}", response_model=ServiceAccount)
def get_service_account(
    account_id: int,
    current_user: Annotated[dict, Depends(require_admin)],
    service: ServiceAccountService = Depends(get_service_account_service),
):
    sa = service.get_service_account(account_id)
    if not sa:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Service account not found")
    return sa


@router.delete("/{account_id}")
def disable_service_account(
    account_id: int,
    current_user: Annotated[dict, Depends(require_admin)],
    service: ServiceAccountService = Depends(get_service_account_service),
):
    service.disable_service_account(account_id)
    return {"status": "disabled"}


@router.post("/{account_id}/tokens", response_model=ServiceAccountToken)
def create_service_token(
    account_id: int,
    token_data: ServiceAccountTokenCreate,
    current_user: Annotated[dict, Depends(require_admin)],
    service: ServiceTokenService = Depends(get_service_token_service),
):
    try:
        # Get the service account to find its service_id
        sa_service = ServiceAccountService(service.db)
        sa = sa_service.get_service_account(account_id)
        if not sa:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Service account not found")

        plain_token, metadata = service.create_service_token(
            service_id=sa["service_id"],
            scopes=token_data.scopes,
            owner_id=current_user["id"],
        )
        return ServiceAccountToken(
            service_id=metadata.service_id,
            service_token=plain_token,
            scopes=metadata.scopes_list,
            expires_at=metadata.expires_at or metadata.created_at,
        )
    except ServiceTokenError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc))
    except ServiceAccountError as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc))


@router.delete("/{account_id}/tokens")
def revoke_service_tokens(
    account_id: int,
    current_user: Annotated[dict, Depends(require_admin)],
    sa_service: ServiceAccountService = Depends(get_service_account_service),
):
    """Revoke all tokens for a service account (logout)."""
    sa = sa_service.get_service_account(account_id)
    if not sa:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Service account not found")
    try:
        sa_service.revoke_token(sa["service_id"], revoked_by=current_user["id"], reason="admin_logout")
        return {"status": "revoked"}
    except ServiceTokenError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc))
    except ServiceAccountError as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc))


@router.post("/auth", response_model=VaultContext)
def authenticate_service_token(
    current_user: Annotated[dict, Depends(require_service_token)],
    service: ServiceTokenService = Depends(get_service_token_service),
):
    """Validate a service token and return the vault context.

    This endpoint is for workload identity: a service presents its token via
    ``Authorization: Bearer <token>`` and receives the sealed vault
    context (master password, service key). The token is authenticated by the
    dependency chain (never interpreted as a JWT), so nothing is read from the
    request body (ADR-0010 §2, ADR-0018 §3).

    SEC-P4 (ADR-0010 §4): establishing the vault context is a credential
    disclosure, so the token must carry the ``read`` scope. The check runs in
    the bearer-resolution dependency (``deps._service_route_scopes``) before
    the handler, and is re-asserted by the service gate before any vault
    material is decrypted; a token without the scope gets 403 and no context
    is created or left behind.
    """
    service_id = current_user["service_id"]
    audit = AuditService(service.db)

    def _audit(result: str, reason: str | None = None) -> None:
        audit.log_event(
            event_type=AuditEventType.OP_CREDENTIAL_RETRIEVED
            if result == "success"
            else AuditEventType.AUTHZ_DENIED,
            severity=AuditSeverity.INFO if result == "success" else AuditSeverity.WARN,
            actor_type="service_account",
            actor_id=0,  # service_id is string; actor_id is int (0 = no user row)
            actor_username=f"service:{service_id}",
            result=result,
            operation_action="vault_context_access",
            error_message=reason,
            service_id=service_id,
            metadata={"scopes": current_user.get("service_scopes", [])},
            commit=False,
        )

    try:
        # current_user already validated the token, its route-required scope
        # (bearer dependency, SEC-P4 / ADR-0010 §4), and has service_id.
        payload = _get_vault_context_checked(service, service_id)
        # Audit successful vault context access (P-6)
        _audit("success")
        return VaultContext(
            service_id=service_id,
            master_password=payload["master_password"],
            service_key=payload["service_key"],
            vault_context_version=payload["vault_context_version"],
            inactivity_timeout_hours=payload["inactivity_timeout_hours"],
        )
    except ServiceTokenInvalidError:
        # Audit failed auth (P-7)
        _audit("failed", "invalid_token")
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid service token")
    except ServiceTokenRevokedError:
        _audit("failed", "revoked_token")
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Service token revoked")
    except ServiceTokenExpiredError:
        _audit("failed", "expired_token")
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Service token expired")
    except ServiceTokenScopeDeniedError as exc:
        # Revoke any live vault context so denied auth leaves no material behind (P-4)
        try:
            from app.services.service_vault_context_service import ServiceVaultContextService
            ServiceVaultContextService(service.db).revoke_context_committed(
                service_id, revoker_id=None, reason="scope_denied"
            )
        except Exception:
            pass
        _audit("failed", "scope_denied")
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail=str(exc))
    except ServiceVaultContextExpiredError:
        _audit("failed", "context_expired")
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Vault context expired")
    except ServiceVaultContextRevokedError:
        _audit("failed", "context_revoked")
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Vault context revoked")
    except ServiceVaultKeyError:
        _audit("failed", "vault_key_unavailable")
        raise HTTPException(status_code=status.HTTP_503_SERVICE_UNAVAILABLE, detail="Vault key unavailable")
    except ServiceIdentityDisabledError:
        _audit("failed", "identity_disabled")
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Service identity disabled or revoked",
        )
    except ServiceVaultDecryptError:
        _audit("failed", "decrypt_error")
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Vault context unreadable")
    except ServiceVaultError as exc:
        _audit("failed", "vault_error")
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail=f"Vault error: {exc}")


@router.get("/vault/{account_id}/password", response_model=str)
def get_vault_password(
    account_id: int,
    current_user: Annotated[dict, Depends(get_current_user)],
    vault_service: ServiceVaultService = Depends(get_service_vault_service),
    sa_service: ServiceAccountService = Depends(get_service_account_service),
):
    try:
        sa = sa_service.get_service_account(account_id)
        if not sa:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Service account not found")

        # Admin can always read; service principals need "read" scope and
        # must match the service account they own (ADR-0010 §4).
        is_admin = bool(current_user.get("is_admin_app"))
        service_id = current_user.get("service_id")
        token_scopes = current_user.get("service_scopes", [])
        audit = AuditService(sa_service.db)

        if not is_admin:
            if not service_id:
                audit.log_event(
                    event_type=AuditEventType.AUTHZ_DENIED,
                    severity=AuditSeverity.WARN,
                    actor_type="user",
                    actor_id=current_user.get("id"),
                    result="failed",
                    operation_action="vault_password_read",
                    error_message="service_token_required",
                    commit=False,
                )
                raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Service token required")
            if service_id != sa["service_id"]:
                audit.log_event(
                    event_type=AuditEventType.AUTHZ_DENIED,
                    severity=AuditSeverity.WARN,
                    actor_type="service_account",
                    actor_id=service_id,
                    result="failed",
                    operation_action="vault_password_read",
                    error_message="service_token_does_not_own_account",
                    commit=False,
                )
                raise HTTPException(
                    status_code=status.HTTP_403_FORBIDDEN,
                    detail="Service token does not own this account",
                )
            if "read" not in token_scopes:
                audit.log_event(
                    event_type=AuditEventType.AUTHZ_DENIED,
                    severity=AuditSeverity.WARN,
                    actor_type="service_account",
                    actor_id=service_id,
                    result="failed",
                    operation_action="vault_password_read",
                    error_message="service_token_lacks_read_scope",
                    commit=False,
                )
                raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Service token lacks read scope")

        # Audit successful vault password read (P-6)
        audit.log_event(
            event_type=AuditEventType.OP_CREDENTIAL_RETRIEVED,
            severity=AuditSeverity.INFO,
            actor_type="service_account" if service_id else "user",
            actor_id=service_id or current_user.get("id"),
            result="success",
            operation_action="vault_password_read",
            commit=False,
        )

        return vault_service.get_vault_password(sa["service_id"])
    except ServiceVaultError as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc))


@router.delete("/auth/logout", status_code=status.HTTP_204_NO_CONTENT)
def logout_service_token(
    current_user: dict = Depends(require_service_token),
    sa_service: ServiceAccountService = Depends(get_service_account_service),
    vault_service: ServiceVaultContextService = Depends(get_service_vault_context_service),
) -> None:
    """
    Log out the current service token (revoke token and vault context).

    This endpoint allows a service account to revoke its own active token
    and clear any vault context it has acquired. Requires a valid service
    token in the Authorization header.
    """
    service_id = current_user.get("service_id")
    if service_id:
        # Revoke token for this service account
        sa_service.revoke_token(service_id, reason="logout")
        # Revoke vault context
        vault_service.revoke_context(service_id)
        # Audit the logout
        audit = AuditService(sa_service.db)
        audit.log_event(
            event_type=AuditEventType.AUTH_TOKEN_REVOKED,
            severity=AuditSeverity.INFO,
            actor_type="SERVICE",
            actor_id=0,
            actor_username=f"service:{service_id}",
            result="success",
            operation_action="service_token_logout",
            service_id=service_id,
            metadata={},
            commit=False,
        )


@router.delete("/vault/context", status_code=status.HTTP_204_NO_CONTENT)
def revoke_vault_context(
    current_user: dict = Depends(require_service_token),
    sa_service: ServiceAccountService = Depends(get_service_account_service),
    vault_service: ServiceVaultContextService = Depends(get_service_vault_context_service),
) -> None:
    """
    Revoke the current service account's vault context.

    This endpoint allows a service account to explicitly revoke its
    vault context without revoking the token itself. Requires a valid
    service token in the Authorization header.
    """
    service_id = current_user.get("service_id")
    if service_id:
        vault_service.revoke_context(service_id)
        # Audit the context revocation
        audit = AuditService(sa_service.db)
        audit.log_event(
            event_type=AuditEventType.AUTHZ_CHECK,
            severity=AuditSeverity.INFO,
            actor_type="service_account",
            actor_id=0,
            actor_username=f"service:{service_id}",
            result="revoked",
            operation_action="vault_context_revoked",
            service_id=service_id,
            metadata={},
            commit=False,
        )
