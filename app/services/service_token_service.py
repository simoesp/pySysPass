"""Service token service stub (ADR-0010).

Minimal in-memory service so the service-account router's import of
``ServiceTokenService`` resolves. Token issuance/revocation is wired through
the service vault context lifecycle (IMPL-010/025); this module is the
registration point for that logic.
"""

from typing import Optional


class ServiceTokenService:
    """Placeholder service token operations."""

    def __init__(self) -> None:
        self.tokens: dict[str, dict] = {}

    def issue_token(
        self,
        service_id: str,
        scopes: Optional[str] = None,
        resource_restrictions: Optional[str] = None,
        expires_at: Optional[str] = None,
    ) -> dict:
        token = {
            "service_id": service_id,
            "scopes": scopes,
            "resource_restrictions": resource_restrictions,
            "expires_at": expires_at,
            "revoked": False,
        }
        self.tokens[service_id] = token
        return token

    def revoke_token(self, service_id: str) -> bool:
        if service_id in self.tokens:
            self.tokens[service_id]["revoked"] = True
            return True
        return False

    def get_token(self, service_id: str) -> Optional[dict]:
        return self.tokens.get(service_id)
