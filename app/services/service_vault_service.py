"""Service vault service stub (ADR-0010).

Minimal placeholder so the service-account router's import of
``ServiceVaultService`` resolves. Sealing/opening of vault contexts is handled
by ``app.core.service_vault_crypto`` and ``app.services.service_vault_context_service``;
this module is the registration point for higher-level vault lifecycle logic.
"""

from typing import Optional


class ServiceVaultService:
    """Placeholder service vault context operations."""

    def __init__(self) -> None:
        self.contexts: dict[str, dict] = {}

    def seal_context(
        self,
        context_id: str,
        service_id: str,
        encrypted_context: bytes,
        encrypted_with_key: bytes,
    ) -> dict:
        ctx = {
            "context_id": context_id,
            "service_id": service_id,
            "encrypted_context": encrypted_context,
            "encrypted_with_key": encrypted_with_key,
            "revoked": False,
        }
        self.contexts[context_id] = ctx
        return ctx

    def revoke_context(self, context_id: str) -> bool:
        if context_id in self.contexts:
            self.contexts[context_id]["revoked"] = True
            return True
        return False

    def get_context(self, context_id: str) -> Optional[dict]:
        return self.contexts.get(context_id)
