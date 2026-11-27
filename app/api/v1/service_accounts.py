from fastapi import APIRouter, Depends, HTTPException, status
from typing import Annotated
from app.services.service_account_service import ServiceAccountService
from app.services.service_token_service import ServiceTokenService
from app.services.service_vault_service import ServiceVaultService
from app.api.deps import get_current_user
from app.schemas.service_account import (
    ServiceAccountCreate,
    ServiceAccount,
    ServiceAccountTokenCreate,
    ServiceAccountToken,
    VaultContext,
)

router = APIRouter()

@router.post("/", response_model=ServiceAccount)
def create_service_account(
    service_account: ServiceAccountCreate,
    current_user: Annotated[dict, Depends(get_current_user)],
    service: ServiceAccountService = Depends()
):
    if not current_user.get("is_admin"):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Admin privileges required"
        )
    return service.create_service_account(service_account)

@router.get("/", response_model=list[ServiceAccount])
def list_service_accounts(
    current_user: Annotated[dict, Depends(get_current_user)],
    service: ServiceAccountService = Depends()
):
    if not current_user.get("is_admin"):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Admin privileges required"
        )
    return service.list_service_accounts()

@router.get("/{account_id}", response_model=ServiceAccount)
def get_service_account(
    account_id: int,
    current_user: Annotated[dict, Depends(get_current_user)],
    service: ServiceAccountService = Depends()
):
    if not current_user.get("is_admin"):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Admin privileges required"
        )
    return service.get_service_account(account_id)

@router.delete("/{account_id}")
def disable_service_account(
    account_id: int,
    current_user: Annotated[dict, Depends(get_current_user)],
    service: ServiceAccountService = Depends()
):
    if not current_user.get("is_admin"):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Admin privileges required"
        )
    service.disable_service_account(account_id)
    return {"status": "disabled"}

@router.post("/{account_id}/tokens", response_model=ServiceAccountToken)
def create_service_token(
    account_id: int,
    token_data: ServiceAccountTokenCreate,
    current_user: Annotated[dict, Depends(get_current_user)],
    service: ServiceTokenService = Depends()
):
    if not current_user.get("is_admin"):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Admin privileges required"
        )
    return service.create_service_token(account_id, token_data.scopes)

@router.post("/auth", response_model=VaultContext)
def authenticate_service_token(
    token: str,
    service: ServiceTokenService = Depends()
):
    account_id = service.validate_service_token(token)
    if not account_id:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or expired token"
        )
    return service.get_vault_context(account_id)

@router.get("/vault/{account_id}/password", response_model=str)
def get_vault_password(
    account_id: int,
    current_user: Annotated[dict, Depends(get_current_user)],
    vault_service: ServiceVaultService = Depends()
):
    if not current_user.get("is_admin"):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Admin privileges required"
        )
    return vault_service.get_vault_password(account_id)
