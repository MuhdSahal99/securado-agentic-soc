"""Provider-agnostic LLM interface: request/response types and LLMClient.

Adapters (FakeLLM now, Bedrock later) implement LLMClient. Only the LLM
Gateway holds a client; it adds redaction, budgets, retries and logging.
The model can only PROPOSE tool uses; the policy engine decides.
"""

from enum import StrEnum
from typing import Protocol, Self

from pydantic import Field, JsonValue, model_validator

from securado.common.tenancy import TENANT_ID_PATTERN
from securado.contracts.base import Contract, RunId
from securado.contracts.tool_call import TOOL_NAME_PATTERN


class ModelTier(StrEnum):
    """Routing hint; the gateway maps a tier to a concrete model per tenant."""

    FAST = "fast"
    STANDARD = "standard"
    DEEP = "deep"


class MessageRole(StrEnum):
    USER = "user"
    ASSISTANT = "assistant"
    TOOL = "tool"


class ToolSpec(Contract):
    name: str = Field(pattern=TOOL_NAME_PATTERN, max_length=100)
    description: str = Field(min_length=1, max_length=2000)
    input_schema: dict[str, JsonValue]


class ToolUse(Contract):
    """A tool call the model proposes. Not executed until policy allows it."""

    id: str = Field(min_length=1, max_length=100)
    name: str = Field(pattern=TOOL_NAME_PATTERN, max_length=100)
    arguments: dict[str, JsonValue] = Field(default_factory=dict)


class Message(Contract):
    role: MessageRole
    content: str = ""
    tool_uses: tuple[ToolUse, ...] = ()
    tool_use_id: str | None = None

    @model_validator(mode="after")
    def _check_role_fields(self) -> Self:
        if (self.role is MessageRole.TOOL) != (self.tool_use_id is not None):
            raise ValueError("tool_use_id is required on tool messages and only there")
        if self.tool_uses and self.role is not MessageRole.ASSISTANT:
            raise ValueError("only assistant messages can carry tool_uses")
        return self


class LLMRequest(Contract):
    tenant_id: str = Field(pattern=TENANT_ID_PATTERN)
    run_id: RunId | None = None
    tier: ModelTier = ModelTier.STANDARD
    model: str | None = Field(default=None, max_length=200)
    """Set by the LLM Gateway from tier routing; callers leave it empty."""
    system: str = Field(min_length=1)
    messages: tuple[Message, ...] = Field(min_length=1)
    tools: tuple[ToolSpec, ...] = ()
    max_tokens: int = Field(default=4096, ge=1, le=64_000)
    temperature: float = Field(default=0.0, ge=0.0, le=1.0)


class StopReason(StrEnum):
    END_TURN = "end_turn"
    TOOL_USE = "tool_use"
    MAX_TOKENS = "max_tokens"
    REFUSAL = "refusal"


class Usage(Contract):
    input_tokens: int = Field(ge=0)
    output_tokens: int = Field(ge=0)


class LLMResponse(Contract):
    content: str = ""
    tool_uses: tuple[ToolUse, ...] = ()
    stop_reason: StopReason
    usage: Usage
    model: str = Field(min_length=1)
    latency_ms: int = Field(default=0, ge=0)

    @model_validator(mode="after")
    def _check_stop(self) -> Self:
        if (self.stop_reason is StopReason.TOOL_USE) != bool(self.tool_uses):
            raise ValueError("stop_reason tool_use must come with tool_uses, and only then")
        return self


class LLMClient(Protocol):
    async def complete(self, request: LLMRequest) -> LLMResponse: ...
