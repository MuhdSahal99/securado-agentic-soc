"""ToolGateway protocol: what the harness needs from the Tool Gateway.

The gateway owns the registry (name, version, schema, risk class), schema
validation, authz, idempotency and the fencing check on writes. The harness
asks the policy engine first and only then calls ``invoke``.
"""

from typing import Protocol

from pydantic import Field

from securado.common.tenancy import TenantContext
from securado.contracts.base import Contract
from securado.contracts.evidence import EvidenceRef
from securado.contracts.tool_call import RiskClass, ToolCall, ToolResult
from securado.gateways.llm.client import ToolSpec


class ToolDescriptor(Contract):
    spec: ToolSpec
    version: str = Field(min_length=1, max_length=40)
    risk_class: RiskClass


class ToolInvocation(Contract):
    """``summary`` and evidence summaries are untrusted tool output."""

    result: ToolResult
    summary: str = ""
    evidence: tuple[EvidenceRef, ...] = ()


class ToolGateway(Protocol):
    def describe(self, ctx: TenantContext, name: str) -> ToolDescriptor | None: ...

    def specs(self, ctx: TenantContext) -> tuple[ToolSpec, ...]: ...

    async def invoke(self, ctx: TenantContext, call: ToolCall) -> ToolInvocation: ...
