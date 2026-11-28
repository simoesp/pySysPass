"""Service account schemas per ADR-0010 / ADR-0018 V-02 (IMPL-025)."""
from datetime import datetime
from typing import Any, Optional

from pydantic import BaseModel, ConfigDict, Field


class ServiceAccountCreate(BaseModel):
    """Payload for creating a service account."""

    service_name: str = Field(..., min_length=1, max_length=190)
    purpose: str = ""
    scopes: list[str] = Field(default_factory=lambda: ["read"])
    resource_restrictions: Optional[dict[str, Any]] = None
    context_lifetime_hours: float = 8.0
    inactivity_timeout_hours: float = 4.0
    token_expires_hours: Optional[float] = None


class ServiceAccount(BaseModel):
    """Service account response model."""

    model_config = ConfigDict(from_attributes=True)

    service_id: str
    service_name: str
    owner_id: int
    purpose: str
    scopes: list[str]
    resource_restrictions: Optional[dict[str, Any]] = None
    enabled: bool
    created_at: datetime
    context_lifetime_hours: float
    inactivity_timeout_hours: float
    vault_context_version: int


class ServiceAccountTokenCreate(BaseModel):
    """Payload for creating a service token."""

    scopes: list[str] = Field(default_factory=lambda: ["read"])


class ServiceAccountToken(BaseModel):
    """Service token response (one-time disclosure)."""

    service_id: str
    service_token: str
    scopes: list[str]
    expires_at: datetime


class VaultContext(BaseModel):
    """Vault context returned on successful service token authentication."""

    service_id: str
    master_password: str
    service_key: str
    vault_context_version: int
    inactivity_timeout_hours: float
