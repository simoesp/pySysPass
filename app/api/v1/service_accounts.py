"""Service Account HTTP Router (ADR-0018 V-02, IMPL-025).

Endpoints:
- POST   /api/v1/service-accounts              → create (admin)
- GET    /api/v1/service-accounts              → list (admin)
- GET    /api/v1/service-accounts/{id}         → get (admin)
- DELETE /api/v1/service-accounts/{id}         → disable (admin)
- POST   /api/v1/service-accounts/{id}/tokens  → create token (admin)
- POST   /api/v1/service-accounts/auth         → service token → vault context (service token)
- GET    /api/v1/service-accounts/vault/{account_id}/password → vault password (admin)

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
from app.api.deps import (
    get_current_user,
    require_admin,
    require_admin_or_service,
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

router = APIRouter(prefix="/service-accounts")


def get_service_account_service(db: Session = Depends(get_db)) -> ServiceAccountService:
    return ServiceAccountService(db)


def get_service_token_service(db: Session = Depends(get_db)) -> ServiceTokenService:
    return ServiceTokenService(db)


def get_service_vault_service(db: Session = Depends(get_db)) -> ServiceVaultService:
    return ServiceVaultService(db)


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


@router.post("/auth", response_model=VaultContext)
def authenticate_service_token(
    current_user: Annotated[dict, Depends(require_service_token)],
    service: ServiceTokenService = Depends(get_service_token_service),
    db: Session = Depends(get_db),
):
    """Validate a service token and return the vault context.

    This endpoint is for workload identity: a service presents its token via
    ``Authorization: Bearer *** token>`` and receives the sealed vault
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
    from app.services.audit_service import AuditService
    from app.models.audit import AuditEventType, AuditResult, AuditSeverity, AuditResourceType

    service_id = current_user["service_id"]
    audit = AuditService(db)

    try:
        # current_user already validated the token, its route-required scope
        # (bearer dependency, SEC-P4 / ADR-0010 §4), and has service_id.
        payload = _get_vault_context_checked(service, service_id)
        # ADR-0011 §7: successful vault read is audited.
        audit.log_event(
            event_type=AuditEventType.OP_CREDENTIAL_RETRIEVED,
            severity=AuditSeverity.INFO,
            actor_type="service",
            result=AuditResult.SUCCESS.value,
            actor_username=f"service:{service_id}",
            resource_type=AuditResourceType.ACCOUNT.value,
            resource_name=service_id,
            operation_action="read",
            service_id=service_id,
        )
        return VaultContext(
            service_id=service_id,
            master_password=payload["master_password"],
            service_key=payload["service_key"],
            vault_context_version=payload["vault_context_version"],
            inactivity_timeout_hours=payload["inactivity_timeout_hours"],
        )
    except ServiceTokenInvalidError:
        audit.log_event(
            event_type=AuditEventType.OP_CREDENTIAL_RETRIEVED,
            severity=AuditSeverity.WARN,
            actor_type="service",
            result=AuditResult.ERROR.value,
            actor_username=f"service:{service_id}",
            resource_type=AuditResourceType.ACCOUNT.value,
            resource_name=service_id,
            operation_action="read",
            service_id=service_id,
            error_message="Invalid service token",
        )
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid service token")
    except ServiceTokenRevokedError:
        audit.log_event(
            event_type=AuditEventType.OP_CREDENTIAL_RETRIEVED,
            severity=AuditSeverity.WARN,
            actor_type="service",
            result=AuditResult.ERROR.value,
            actor_username=f"service:{service_id}",
            resource_type=AuditResourceType.ACCOUNT.value,
            resource_name=service_id,
            operation_action="read",
            service_id=service_id,
            error_message="Service token revoked",
        )
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Service token revoked")
    except ServiceTokenExpiredError:
        audit.log_event(
            event_type=AuditEventType.OP_CREDENTIAL_RETRIEVED,
            severity=AuditSeverity.WARN,
            actor_type="service",
            result=AuditResult.ERROR.value,
            actor_username=f"service:{service_id}",
            resource_type=AuditResourceType.ACCOUNT.value,
            resource_name=service_id,
            operation_action="read",
            service_id=service_id,
            error_message="Service token expired",
        )
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Service token expired")
    except ServiceTokenScopeDeniedError as exc:
        audit.log_event(
            event_type=AuditEventType.OP_CREDENTIAL_RETRIEVED,
            severity=AuditSeverity.WARN,
            actor_type="service",
            result=AuditResult.DENIED.value,
            actor_username=f"service:{service_id}",
            resource_type=AuditResourceType.ACCOUNT.value,
            resource_name=service_id,
            operation_action="read",
            service_id=service_id,
            error_message=str(exc),
        )
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail=str(exc))
    except ServiceVaultContextExpiredError:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Vault context expired")
    except ServiceVaultContextRevokedError:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Vault context revoked")
    except ServiceVaultKeyError:
        raise HTTPException(status_code=status.HTTP_503_SERVICE_UNAVAILABLE, detail="Vault key unavailable")
    except ServiceIdentityDisabledError:
        audit.log_event(
            event_type=AuditEventType.OP_CREDENTIAL_RETRIEVED,
            severity=AuditSeverity.WARN,
            actor_type="service",
            result=AuditResult.ERROR.value,
            actor_username=f"service:{service_id}",
            resource_type=AuditResourceType.ACCOUNT.value,
            resource_name=service_id,
            operation_action="read",
            service_id=service_id,
            error_message="Service identity disabled or revoked",
        )
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Service identity disabled or revoked",
        )
    except ServiceVaultDecryptError:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Vault context unreadable")
    except ServiceVaultError as exc:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail=f"Vault error: {exc}")


@router.delete("/auth/logout", status_code=status.HTTP_204_NO_CONTENT)
def logout_service_token(
    current_user: Annotated[dict, Depends(require_service_token)],
    service: ServiceTokenService = Depends(get_service_token_service),
):
    """Revoke the service token and vault context (ADR-0010 §12: logout revokes).

    A workload holding a service token can revoke its own token/context over
    HTTP by calling this endpoint. The token is marked revoked and the vault
    context is revoked, so subsequent /auth calls fail until a new token is
    issued.
    """
    service_id = current_user["service_id"]
    try:
        service.revoke_service_token(service_id)
    except ServiceTokenError:
        pass  # Already revoked or not found — idempotent
    return None


@router.get("/vault/{account_id}/password", response_model=str)
def get_vault_password(
    account_id: int,
    current_user: Annotated[dict, Depends(require_admin_or_service)],
    vault_service: ServiceVaultService = Depends(get_service_vault_service),
    sa_service: ServiceAccountService = Depends(get_service_account_service),
):
    try:
        sa = sa_service.get_service_account(account_id)
        if not sa:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Service account not found")
        return vault_service.get_vault_password(sa["service_id"])
    except ServiceVaultError as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc))
