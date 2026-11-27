"""Service account request/response schemas (ADR-0010, IMPL-025).

Pydantic models for the service-account HTTP router. These mirror the
``ServiceAccount`` / ``AuthTokenMetadata`` ORM extension tables declared in
``app.models.service_account`` (Python-only extension tables, excluded from
the PHP schema-parity gates).
"""

from datetime import datetime
from typing import Optional

from pydantic import BaseModel, Field


class ServiceAccountCreate(BaseModel):
    """Request: create a service account identity."""

    service_name: str = Field(..., min_length=1, max_length=190)
    owner_id: int = Field(..., description="User id that owns this service account")
    purpose: Optional[str] = Field(None, max_length=1024)
    scopes: Optional[str] = Field(None, description="JSON array of scopes")
    resource_restrictions: Optional[str] = Field(
        None, description="JSON object of resource restrictions"
    )
    enabled: bool = True
    context_lifetime_hours: Optional[float] = Field(
        None, description="Vault context lifetime in hours (NULL => ADR default)"
    )
    inactivity_timeout_hours: Optional[float] = None
    token_expires_hours: Optional[float] = None


class ServiceAccount(BaseModel):
    """Response: service account identity."""

    id: int
    service_id: str
    service_name: str
    owner_id: int
    purpose: Optional[str] = None
    scopes: Optional[str] = None
    resource_restrictions: Optional[str] = None
    enabled: bool
    context_lifetime_hours: Optional[float] = None
    inactivity_timeout_hours: Optional[float] = None
    token_expires_hours: Optional[float] = None
    created_at: datetime
    updated_at: datetime

    model_config = {"from_attributes": True}


class ServiceAccountTokenCreate(BaseModel):
    """Request: issue a service token."""

    service_id: str
    scopes: Optional[str] = Field(None, description="JSON array of scopes")
    resource_restrictions: Optional[str] = Field(
        None, description="JSON object of resource restrictions"
    )
    expires_at: Optional[datetime] = None


class ServiceAccountToken(BaseModel):
    """Response: service token metadata (secret disclosed once at creation)."""

    service_id: str
    scopes: Optional[str] = None
    resource_restrictions: Optional[str] = None
    expires_at: Optional[datetime] = None
    created_at: datetime
    revoked: bool = False

    model_config = {"from_attributes": True}


class VaultContext(BaseModel):
    """Response: service vault context metadata."""

    context_id: str
    service_id: str
    created_at: datetime
    expires_at: Optional[datetime] = None
    revoked: bool = False

    model_config = {"from_attributes": True}
