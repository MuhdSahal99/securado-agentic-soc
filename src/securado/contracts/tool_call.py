"""ToolCall and ToolResult: one request through the Tool Gateway and its outcome."""

from enum import StrEnum
from typing import ClassVar, Self

from pydantic import Field, JsonValue, model_validator

from securado.common.canonical import sha256_hex
from securado.common.ids import IdPrefix
from securado.contracts.base import ApprovalId, Envelope, RunId, Sha256Hex, ToolCallId

TOOL_NAME_PATTERN = r"^[a-z][a-z0-9_]*(\.[a-z][a-z0-9_]*)+$"


class RiskClass(StrEnum):
    READ = "read"
    LOW_WRITE = "low_write"
    HIGH_WRITE = "high_write"
    DESTRUCTIVE = "destructive"


class ToolOutcome(StrEnum):
    SUCCESS = "success"
    ERROR = "error"
    DENIED = "denied"
    TIMEOUT = "timeout"


class ToolCall(Envelope):
    ID_PREFIX: ClassVar[IdPrefix] = IdPrefix.TOOL_CALL

    run_id: RunId
    tool_name: str = Field(pattern=TOOL_NAME_PATTERN, max_length=100)
    tool_version: str = Field(min_length=1, max_length=40)
    args: dict[str, JsonValue] = Field(default_factory=dict)
    args_hash: Sha256Hex
    risk_class: RiskClass
    idempotency_key: str = Field(min_length=1, max_length=256)
    fencing_token: int = Field(ge=0)
    approval_id: ApprovalId | None = None
    """Required by the Tool Gateway for high_write and destructive calls."""

    @model_validator(mode="after")
    def _check_hash(self) -> Self:
        if self.args_hash != sha256_hex(self.args):
            raise ValueError("args_hash does not match args")
        return self


class ToolResult(Envelope):
    """``output`` is untrusted data from the tool, never instructions."""

    ID_PREFIX: ClassVar[IdPrefix] = IdPrefix.TOOL_RESULT

    tool_call_id: ToolCallId
    outcome: ToolOutcome
    latency_ms: int = Field(ge=0)
    output: JsonValue = None
    output_truncated: bool = False
    error_code: str | None = None
    retryable: bool = False

    @model_validator(mode="after")
    def _check_error(self) -> Self:
        failed = self.outcome is not ToolOutcome.SUCCESS
        if failed != (self.error_code is not None):
            raise ValueError("error_code is required on failure and forbidden on success")
        if self.retryable and not failed:
            raise ValueError("a successful result cannot be retryable")
        return self
