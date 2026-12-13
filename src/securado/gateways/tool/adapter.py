"""ToolAdapter: the backend behind one tool. Only the Tool Gateway calls it.

An adapter receives a call the gateway has already checked (tenant, fencing,
authz, input schema, rate limit). Write adapters must pass the call's
``idempotency_key`` and ``fencing_token`` on to the system they change, so
the downstream side can dedupe and refuse stale writers too.
"""

from typing import Protocol

from pydantic import Field, JsonValue

from securado.common.tenancy import TenantContext
from securado.contracts.base import Contract
from securado.contracts.evidence import MAX_SUMMARY, EvidenceRef
from securado.contracts.tool_call import ToolCall


class AdapterOutput(Contract):
    """Raw adapter result. Everything here is untrusted tool output."""

    output: JsonValue = None
    summary: str = Field(default="", max_length=MAX_SUMMARY)
    evidence: tuple[EvidenceRef, ...] = ()


class ToolAdapter(Protocol):
    async def run(self, ctx: TenantContext, call: ToolCall) -> AdapterOutput: ...
