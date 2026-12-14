"""Claude on Amazon Bedrock as an LLMClient (B-202, ADR-0030).

Uses the official Anthropic SDK's Bedrock client (``AsyncAnthropicBedrock``),
which speaks the Messages API over ``bedrock-runtime``. Only the LLM Gateway
holds this client; the gateway still does redaction, retries, fallback, rate
limits and hash-only logging. This module only translates our
provider-neutral request and response, and sorts SDK errors into retryable
and terminal ones.

Residency (ADR-0004, ADR-0030): the client is built for exactly one region,
and every model id is checked again here, so only an in-region id or the
pinned region's geography profile (``us.`` for ``us-east-1``) can be called.
``global.`` profiles never can.

Request shape for Claude Sonnet 5.5 (ADR-0030):
- ``thinking: {"type": "between_tools"}``: no extended thinking. Our message
  contract does not carry thinking blocks, so none are replayed and the
  history-editing check has nothing to compare.
- ``output_config.effort`` from Settings (``high`` or below, required by
  ``between_tools``).
- No ``temperature``: the model rejects non-default sampling values.
- ``tool_choice`` stays ``auto``: forced tool use is rejected.
- SDK retries are off: the LLM Gateway is the only retry owner (ADR-0005).
"""

import re
from collections.abc import Mapping, Sequence
from pathlib import Path
from typing import Any, Literal, Protocol

import anthropic
from pydantic import JsonValue

from securado.common.errors import (
    ConfigurationError,
    RateLimitedError,
    SecuradoError,
    UpstreamTimeoutError,
    UpstreamUnavailableError,
    ValidationFailedError,
)
from securado.common.settings import LLMProvider, Settings, model_id_allowed
from securado.contracts.tool_call import TOOL_NAME_PATTERN
from securado.gateways.llm.client import (
    LLMRequest,
    LLMResponse,
    Message,
    MessageRole,
    StopReason,
    ToolSpec,
    ToolUse,
    Usage,
)
from securado.gateways.llm.config import LLMGatewayConfig, load_llm_config

Effort = Literal["low", "medium", "high"]

# Messages API tool names allow only letters, digits, '_' and '-'.
_WIRE_TOOL_NAME = re.compile(r"^[a-zA-Z0-9_-]{1,64}$")
_SERVER_ERROR = 500

_STOP_REASONS: Mapping[str, StopReason] = {
    "end_turn": StopReason.END_TURN,
    "stop_sequence": StopReason.END_TURN,
    "tool_use": StopReason.TOOL_USE,
    "max_tokens": StopReason.MAX_TOKENS,
    "model_context_window_exceeded": StopReason.MAX_TOKENS,
    "refusal": StopReason.REFUSAL,
}


class MessagesAPI(Protocol):
    """The one SDK method we use: ``client.messages.create``."""

    async def create(self, **kwargs: Any) -> Any: ...  # noqa: ANN401


def wire_tool_name(name: str) -> str:
    """Our tool names use dots (``evidence.query``); the API forbids them."""
    wire = name.replace(".", "__")
    if not _WIRE_TOOL_NAME.match(wire):
        raise ValidationFailedError(f"tool name {name!r} cannot be sent to the model")
    return wire


def our_tool_name(wire: str, offered: Mapping[str, str]) -> str:
    """Map a wire tool name back to ours.

    A name the request did not offer is still passed on when it is a valid
    tool name, so the policy engine denies it visibly as for any proposal.
    """
    name = offered.get(wire) or wire.replace("__", ".")
    if not re.match(TOOL_NAME_PATTERN, name):
        raise ValidationFailedError(
            "model proposed an invalid tool name", details={"tool": wire[:100]}
        )
    return name


def _blocks(message: Message) -> list[dict[str, Any]]:
    if message.role is MessageRole.TOOL:
        return [
            {
                "type": "tool_result",
                "tool_use_id": message.tool_use_id,
                "content": message.content or "(empty)",
            }
        ]
    blocks: list[dict[str, Any]] = []
    if message.content:
        blocks.append({"type": "text", "text": message.content})
    blocks.extend(
        {"type": "tool_use", "id": u.id, "name": wire_tool_name(u.name), "input": u.arguments}
        for u in message.tool_uses
    )
    return blocks


def to_api_messages(messages: Sequence[Message]) -> list[dict[str, Any]]:
    """Map messages to Messages API turns.

    Tool results travel in user turns. Consecutive turns of the same role are
    merged, so all results of one parallel tool step arrive in one message.
    """
    turns: list[dict[str, Any]] = []
    for message in messages:
        role = "assistant" if message.role is MessageRole.ASSISTANT else "user"
        blocks = _blocks(message)
        if not blocks:
            continue
        if turns and turns[-1]["role"] == role:
            turns[-1]["content"].extend(blocks)
        else:
            turns.append({"role": role, "content": blocks})
    return turns


def check_model_id(model: str, allowed_geo_prefix: str | None) -> None:
    if not model_id_allowed(model, allowed_geo_prefix):
        raise ConfigurationError(
            f"model {model!r} is a cross-region profile outside the allowed geography"
        )


def build_request(
    request: LLMRequest, *, effort: Effort, allowed_geo_prefix: str | None
) -> dict[str, Any]:
    if not request.model:
        raise ConfigurationError("LLMRequest.model must be set by the LLM Gateway")
    check_model_id(request.model, allowed_geo_prefix)
    kwargs: dict[str, Any] = {
        "model": request.model,
        "max_tokens": request.max_tokens,
        "system": request.system,
        "messages": to_api_messages(request.messages),
        "thinking": {"type": "between_tools"},
        "output_config": {"effort": effort},
    }
    if request.tools:
        kwargs["tools"] = [
            {
                "name": wire_tool_name(t.name),
                "description": t.description,
                "input_schema": t.input_schema,
            }
            for t in request.tools
        ]
    return kwargs


def parse_response(raw: Any, model: str, tools: Sequence[ToolSpec]) -> LLMResponse:  # noqa: ANN401
    """Turn an SDK ``Message`` into an LLMResponse, reading blocks by type.

    The output is model text: untrusted. Tool uses are only proposals; the
    harness asks policy before any of them runs. ``thinking`` blocks (the
    progress notes ``between_tools`` returns) are not kept.
    """
    offered = {wire_tool_name(t.name): t.name for t in tools}
    texts: list[str] = []
    uses: list[ToolUse] = []
    for block in raw.content:
        kind = getattr(block, "type", None)
        if kind == "text":
            texts.append(str(block.text))
        elif kind == "tool_use":
            arguments: dict[str, JsonValue] = dict(block.input or {})
            name = our_tool_name(str(block.name), offered)
            uses.append(ToolUse(id=str(block.id), name=name, arguments=arguments))
    reason = str(raw.stop_reason or "")
    stop = _STOP_REASONS.get(reason)
    if stop is None:
        raise UpstreamUnavailableError(
            "unexpected stop reason", details={"stop_reason": reason[:100]}
        )
    if stop is StopReason.TOOL_USE and not uses:
        stop = StopReason.END_TURN
    if stop is not StopReason.TOOL_USE:
        # A truncated or refused turn can carry a partial tool use: never act on it.
        uses = []
    return LLMResponse(
        content="".join(texts),
        tool_uses=tuple(uses),
        stop_reason=stop,
        usage=Usage(
            input_tokens=int(raw.usage.input_tokens or 0),
            output_tokens=int(raw.usage.output_tokens or 0),
        ),
        model=model,
    )


def classify_error(exc: Exception, model: str) -> SecuradoError:
    """Sort an SDK error into our error types (ADR-0030). Order matters."""
    details = {"model": model, "error": type(exc).__name__}
    if isinstance(exc, anthropic.RateLimitError):
        return RateLimitedError("Bedrock throttled the request", details=details)
    if isinstance(exc, anthropic.APITimeoutError | anthropic.GatewayTimeoutError):
        return UpstreamTimeoutError("Bedrock call timed out", details=details)
    if isinstance(exc, anthropic.APIConnectionError | anthropic.InternalServerError):
        return UpstreamUnavailableError("Bedrock is unavailable", details=details)
    if isinstance(exc, anthropic.BadRequestError | anthropic.UnprocessableEntityError):
        return ValidationFailedError("Bedrock rejected the request", details=details)
    if isinstance(exc, anthropic.APIStatusError) and exc.status_code >= _SERVER_ERROR:
        return UpstreamUnavailableError("Bedrock is unavailable", details=details)
    # Auth, permission, model not enabled, unknown: terminal, needs a person.
    return ConfigurationError("Bedrock call failed", details=details)


class BedrockLLMClient:
    """LLMClient for Claude on Bedrock via the Anthropic SDK."""

    def __init__(
        self,
        messages: MessagesAPI,
        *,
        region: str,
        effort: Effort = "medium",
        allowed_geo_prefix: str | None = None,
    ) -> None:
        self._messages = messages
        self.region = region
        self._effort: Effort = effort
        self._geo = allowed_geo_prefix

    async def complete(self, request: LLMRequest) -> LLMResponse:
        kwargs = build_request(request, effort=self._effort, allowed_geo_prefix=self._geo)
        model = str(kwargs["model"])
        try:
            raw = await self._messages.create(**kwargs)
        except anthropic.AnthropicError as exc:
            raise classify_error(exc, model) from exc
        return parse_response(raw, model, request.tools)


class _SDKMessages:
    """Adapts the SDK's overloaded ``messages.create`` to MessagesAPI."""

    def __init__(self, sdk: anthropic.AsyncAnthropicBedrock) -> None:
        self._sdk = sdk

    async def create(self, **kwargs: Any) -> Any:  # noqa: ANN401
        return await self._sdk.messages.create(**kwargs)


def bedrock_client_from_settings(settings: Settings) -> BedrockLLMClient:
    """Build the adapter from validated Settings.

    AWS credentials come from the standard AWS chain (environment variables
    AWS_ACCESS_KEY_ID / AWS_SECRET_ACCESS_KEY / AWS_SESSION_TOKEN, an instance
    or task role, or ``aws_profile``). They are never read from config files.
    """
    if settings.llm_provider is not LLMProvider.BEDROCK or not settings.bedrock_region:
        raise ConfigurationError("Settings must select llm_provider=bedrock with a region")
    sdk = anthropic.AsyncAnthropicBedrock(
        aws_region=settings.bedrock_region,
        aws_profile=settings.aws_profile,
        max_retries=0,
    )
    return BedrockLLMClient(
        _SDKMessages(sdk),
        region=settings.bedrock_region,
        effort=settings.bedrock_effort,
        allowed_geo_prefix=settings.allowed_geo_prefix,
    )


BEDROCK_MODELS_FILE = "models.bedrock.yaml"


def bedrock_llm_config(settings: Settings, configs_dir: Path) -> LLMGatewayConfig:
    """Gateway routing for Bedrock, checked against the Settings residency rule."""
    return load_llm_config(
        configs_dir / "llm" / BEDROCK_MODELS_FILE, allowed_geo_prefix=settings.allowed_geo_prefix
    )
