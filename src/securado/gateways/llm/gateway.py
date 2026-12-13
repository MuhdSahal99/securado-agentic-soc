"""LLM Gateway: the only path from harness code to a model.

Phase 2 keeps it thin: tenant check and pass-through. Phase 3 adds redaction,
per-tenant rate limits, retries with backoff, fallback and logging policy
(backlog B-201). Harness code depends on this class, never on an LLMClient.
"""

from securado.common.tenancy import TenantContext
from securado.gateways.llm.client import LLMClient, LLMRequest, LLMResponse


class LLMGateway:
    def __init__(self, client: LLMClient) -> None:
        self._client = client

    async def complete(self, ctx: TenantContext, request: LLMRequest) -> LLMResponse:
        ctx.require_tenant(request.tenant_id)
        return await self._client.complete(request)
