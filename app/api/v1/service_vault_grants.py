"""Service Vault Provisioning Grant HTTP Router (GOV-002B / ADR-0010 §18).

Endpoints:
- POST   /api/v1/service-accounts/{service_id}/grants       → create grant (admin)
- GET    /api/v1/service-accounts/{service_id}/grants       → list grants (admin)
- GET    /api/v1/service-accounts/grants/{grant_id}         → get grant (admin)
- POST   /api/v1/service-accounts/grants/{grant_id}/approve → approve (second admin)
- POST   /api/v1/service-accounts/grants/{grant_id}/renew   → renew (admin)
- DELETE /api/v1/service-accounts/grants/{grant_id}         → revoke (admin)

Handlers are plain ``def``, not ``async def``: the services they call do blocking
database work, which synchronous FastAPI routes run in the threadpool.
"""
from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, status
from pydantic import BaseModel, Field
from sqlalchemy.orm import Session
from typing import Optional

from app.services.service_vault_grant_service import (
    ServiceVaultGrantService,
    ServiceVaultGrantError,
    ServiceVaultGrantNotFoundError,
    ServiceVaultGrantInvalidStateError,
    ServiceVaultGrantExpiredError,
    ServiceVaultGrantApprovalRequiredError,
    ServiceVaultGrantMasterRequiredError,
    DEFAULT_GRANT_LIFETIME_DAYS,
    MAX_GRANT_LIFETIME_DAYS,
)
from app.api.deps import get_current_user, require_admin
from app.db.base import get_db

router = APIRouter(prefix="/service-accounts")


# ---------------------------------------------------------------------------
# Request/response schemas
# ---------------------------------------------------------------------------


class GrantCreateRequest(BaseModel):
    """Request body for creating a provisioning grant."""

    scopes: list[str] = Field(..., min_length=1, description="Granted scopes")
    resource_restrictions: Optional[dict] = Field(
        None, description="Optional resource scope restrictions"
    )
    lifetime_days: Optional[float] = Field(
        None,
        ge=1,
        le=MAX_GRANT_LIFETIME_DAYS,
        description=f"Grant lifetime in days (default {DEFAULT_GRANT_LIFETIME_DAYS}, max {MAX_GRANT_LIFETIME_DAYS})",
    )


class GrantResponse(BaseModel):
    """Response schema for a provisioning grant."""

    grant_id: str
    service_id: str
    grant_kind: str
    master_version: int
    root_key_version: str
    not_after: str
    state: str
    granted_by: int
    approved_by: Optional[int] = None
    proposal_expires_at: Optional[str] = None
    revoked_at: Optional[str] = None
    revoke_reason: Optional[str] = None
    resealed_in_rotation: Optional[str] = None
    scopes: list[str]
    resource_restrictions: Optional[dict] = None
    created_at: str
    updated_at: str


# ---------------------------------------------------------------------------
# Dependencies
# ---------------------------------------------------------------------------


def get_grant_service(db: Session = Depends(get_db)) -> ServiceVaultGrantService:
    return ServiceVaultGrantService(db)


# ---------------------------------------------------------------------------
# Endpoints
# ---------------------------------------------------------------------------


@router.post(
    "/{service_id}/grants",
    response_model=GrantResponse,
    status_code=status.HTTP_201_CREATED,
)
def create_grant(
    service_id: str,
    body: GrantCreateRequest,
    current_user: dict = Depends(require_admin),
    grant_service: ServiceVaultGrantService = Depends(get_grant_service),
) -> dict:
    """Create a provisioning grant for a service identity.

    The master material comes from the granting authority's live unlocked
    session (``master_pass``), never from the request body (GOV-002B §2).

    Under the two-person rule (DECISION 1), ``export``/``admin`` scopes create
    a ``proposed`` grant that a second administrator must approve within 24 hours.
    """
    master_pass = current_user.get("master_pass")
    try:
        grant = grant_service.create_grant(
            service_id=service_id,
            master_pass=master_pass,
            scopes=body.scopes,
            granted_by=current_user["id"],
            resource_restrictions=body.resource_restrictions,
            lifetime_days=body.lifetime_days,
        )
    except ServiceVaultGrantMasterRequiredError as exc:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=str(exc),
        ) from exc
    except ServiceVaultGrantError as exc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=str(exc),
        ) from exc
    return grant


@router.get("/{service_id}/grants", response_model=list[GrantResponse])
def list_grants(
    service_id: str,
    current_user: dict = Depends(require_admin),
    grant_service: ServiceVaultGrantService = Depends(get_grant_service),
) -> list[dict]:
    """List all provisioning grants for a service identity."""
    return grant_service.list_grants(service_id=service_id)


@router.get("/grants/{grant_id}", response_model=GrantResponse)
def get_grant(
    grant_id: str,
    current_user: dict = Depends(require_admin),
    grant_service: ServiceVaultGrantService = Depends(get_grant_service),
) -> dict:
    """Get a single provisioning grant."""
    try:
        grant = grant_service.get_grant(grant_id)
    except ServiceVaultGrantNotFoundError as exc:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=str(exc),
        ) from exc
    if grant is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Grant {grant_id} not found",
        )
    return grant


@router.post("/grants/{grant_id}/approve", response_model=GrantResponse)
def approve_grant(
    grant_id: str,
    current_user: dict = Depends(require_admin),
    grant_service: ServiceVaultGrantService = Depends(get_grant_service),
) -> dict:
    """Second administrator approves a proposed grant (two-person rule).

    The approver must differ from the grantor (DECISION 1). Approval must
    happen within the proposal TTL or the grant lapses.
    """
    try:
        grant = grant_service.approve_grant(
            grant_id=grant_id,
            approved_by=current_user["id"],
        )
    except ServiceVaultGrantNotFoundError as exc:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=str(exc),
        ) from exc
    except ServiceVaultGrantApprovalRequiredError as exc:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=str(exc),
        ) from exc
    except ServiceVaultGrantExpiredError as exc:
        raise HTTPException(
            status_code=status.HTTP_410_GONE,
            detail=str(exc),
        ) from exc
    except ServiceVaultGrantInvalidStateError as exc:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=str(exc),
        ) from exc
    return grant


@router.post("/grants/{grant_id}/renew", response_model=GrantResponse)
def renew_grant(
    grant_id: str,
    body: Optional[GrantCreateRequest] = None,
    current_user: dict = Depends(require_admin),
    grant_service: ServiceVaultGrantService = Depends(get_grant_service),
) -> dict:
    """Renew a grant: issue a new grant and supersede the old one.

    Renewing a grant is a provisioning act governed by the same authority
    rules as creation (GOV-002B §5). The new grant copies scopes and resource
    restrictions; the previous grant becomes ``superseded``.
    """
    master_pass = current_user.get("master_pass")
    lifetime_days = body.lifetime_days if body else None
    try:
        grant = grant_service.renew_grant(
            grant_id=grant_id,
            master_pass=master_pass,
            renewed_by=current_user["id"],
            lifetime_days=lifetime_days,
        )
    except ServiceVaultGrantNotFoundError as exc:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=str(exc),
        ) from exc
    except ServiceVaultGrantMasterRequiredError as exc:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=str(exc),
        ) from exc
    except ServiceVaultGrantInvalidStateError as exc:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=str(exc),
        ) from exc
    return grant


@router.delete("/grants/{grant_id}", response_model=GrantResponse)
def revoke_grant(
    grant_id: str,
    current_user: dict = Depends(require_admin),
    grant_service: ServiceVaultGrantService = Depends(get_grant_service),
) -> dict:
    """Revoke a grant. The grant record is retained for audit (GOV-002B §1)."""
    try:
        grant = grant_service.revoke_grant(
            grant_id=grant_id,
            revoked_by=current_user["id"],
            reason="revoked_by_admin",
        )
    except ServiceVaultGrantNotFoundError as exc:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=str(exc),
        ) from exc
    except ServiceVaultGrantInvalidStateError as exc:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=str(exc),
        ) from exc
    return grant
