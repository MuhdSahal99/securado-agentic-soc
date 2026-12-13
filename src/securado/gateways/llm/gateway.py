"""LLM Gateway: the only path from harness code to a model (ADR-0010).

Per request: tenant check, per-tenant rate limit, redaction of everything
sent (system, messages, tool-use arguments), tier routing to a primary
model, retries with capped exponential backoff on retryable errors only,
then the fallback model. Each attempt has a timeout. Logs carry hashes,
sizes, tokens, cost and latency, never prompt or response text.
"""

import asyncio
from collections.abc import Awaitable, Callable
from dataclasses import dataclass

from securado.common.canonical import sha256_hex
from securado.common.clock import Clock
from securado.common.errors import (
    RateLimitedError,
    RetryableError,
    UpstreamTimeoutError,
)
from securado.common.logging import run_logger
from securado.common.redaction import redact, redact_value
from securado.common.tenancy import TenantContext
from securado.gateways.llm.client import LLMClient, LLMRequest, LLMResponse, Message, ToolUse
from securado.gateways.llm.config import LLMGatewayConfig
from securado.gateways.tool.ratelimit import RateLimiter

LIMIT_KEY = "llm"
Sleep = Callable[[float], Awaitable[None]]


@dataclass(frozen=True)
class LLMGatewayDeps:
    client: LLMClient
    config: LLMGatewayConfig
    limiter: RateLimiter
    clock: Clock
    sleep: Sleep = asyncio.sleep


def redact_request(request: LLMRequest) -> tuple[LLMRequest, int]:
    """Scrub secrets and PII from every text the model will see."""
    count = 0

    def text(value: str) -> str:
        nonlocal count
        result = redact(value)
        count += sum(result.counts.values())
        return result.text

    def use(tool_use: ToolUse) -> ToolUse:
        args = redact_value(tool_use.arguments)
        return tool_use.model_copy(update={"arguments": args})

    def message(msg: Message) -> Message:
        uses = tuple(use(u) for u in msg.tool_uses)
        return msg.model_copy(update={"content": text(msg.content), "tool_uses": uses})

    messages = tuple(message(m) for m in request.messages)
    clean = request.model_copy(update={"system": text(request.system), "messages": messages})
    return clean, count


class LLMGateway:
    def __init__(self, deps: LLMGatewayDeps) -> None:
        self._d = deps

    @property
    def config(self) -> LLMGatewayConfig:
        return self._d.config

    async def complete(self, ctx: TenantContext, request: LLMRequest) -> LLMResponse:
        ctx.require_tenant(request.tenant_id)
        config = self._d.config
        if not self._d.limiter.allow(ctx.tenant_id, LIMIT_KEY, config.requests_per_minute):
            raise RateLimitedError("tenant LLM rate limit reached")
        clean, redactions = redact_request(request)
        log = run_logger(ctx, request.run_id).bind(
            tier=request.tier.value,
            prompt_sha256=sha256_hex(clean.model_dump(mode="json")),
            redactions=redactions,
        )
        last: RetryableError = UpstreamTimeoutError("no LLM attempt was made")
        for model in config.tiers[request.tier].models():
            for attempt in range(1, config.max_attempts + 1):
                try:
                    response = await self._attempt(clean.model_copy(update={"model": model}))
                except RetryableError as exc:
                    last = exc
                    log.warning("llm.retryable_error", model=model, attempt=attempt, code=exc.code)
                    if attempt < config.max_attempts:
                        await self._d.sleep(config.backoff(attempt))
                    continue
                log.info(
                    "llm.completed",
                    model=response.model,
                    attempt=attempt,
                    fallback=model != config.tiers[request.tier].primary,
                    input_tokens=response.usage.input_tokens,
                    output_tokens=response.usage.output_tokens,
                    latency_ms=response.latency_ms,
                    response_sha256=sha256_hex(response.model_dump(mode="json")),
                )
                return response
        log.error("llm.exhausted", code=last.code)
        raise last

    async def _attempt(self, request: LLMRequest) -> LLMResponse:
        started = self._d.clock.monotonic()
        try:
            async with asyncio.timeout(self._d.config.timeout_seconds):
                response = await self._d.client.complete(request)
        except TimeoutError as exc:
            raise UpstreamTimeoutError(
                "LLM call timed out", details={"model": request.model or ""}
            ) from exc
        latency = max(0, int((self._d.clock.monotonic() - started) * 1000))
        return response.model_copy(update={"latency_ms": response.latency_ms or latency})
