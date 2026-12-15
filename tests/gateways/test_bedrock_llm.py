"""Bedrock LLMClient (B-202, ADR-0030): request mapping, response parsing,
error sorting, residency checks, and the gateway on top. No network: the SDK's
``messages.create`` is replaced by a recorder that returns real SDK types."""

import asyncio
import io
from datetime import UTC, datetime
from pathlib import Path

import anthropic
import httpx2
import pytest
from anthropic.types import Message as SDKMessage

from securado.common.clock import FrozenClock
from securado.common.errors import (
    ConfigurationError,
    RateLimitedError,
    UpstreamTimeoutError,
    UpstreamUnavailableError,
    ValidationFailedError,
)
from securado.common.settings import Settings
from securado.common.tenancy import ActorKind, TenantContext
from securado.gateways.llm.bedrock import (
    BedrockLLMClient,
    bedrock_client_from_settings,
    bedrock_llm_config,
    build_request,
    classify_error,
    to_api_messages,
    wire_tool_name,
)
from securado.gateways.llm.client import (
    LLMRequest,
    Message,
    MessageRole,
    StopReason,
    ToolSpec,
    ToolUse,
)
from securado.gateways.llm.gateway import LLMGateway, LLMGatewayDeps
from securado.gateways.tool.ratelimit import InMemoryRateLimiter
from securado.runtime.rp360_cli import bedrock_check

ROOT = Path(__file__).resolve().parents[2]
MODEL = "us.anthropic.claude-sonnet-5-5"
SETTINGS = {
    "llm_provider": "bedrock",
    "bedrock_region": "us-east-1",
    "bedrock_model_id": MODEL,
    "bedrock_allow_cross_region": True,
}
TOOL = ToolSpec(
    name="evidence.query",
    description="Query evidence",
    input_schema={"type": "object", "properties": {"q": {"type": "string"}}},
)
HTTP_REQUEST = httpx2.Request("POST", "https://bedrock-runtime.us-east-1.amazonaws.com")


def sdk_message(content, stop_reason="end_turn", usage=(120, 30)):
    return SDKMessage.model_validate(
        {
            "id": "msg_1",
            "type": "message",
            "role": "assistant",
            "model": MODEL,
            "content": content,
            "stop_reason": stop_reason,
            "stop_sequence": None,
            "usage": {"input_tokens": usage[0], "output_tokens": usage[1]},
        }
    )


class Recorder:
    def __init__(self, *outcomes):
        self.outcomes = list(outcomes)
        self.calls = []

    async def create(self, **kwargs):
        self.calls.append(kwargs)
        outcome = self.outcomes.pop(0)
        if isinstance(outcome, Exception):
            raise outcome
        return outcome


def request(**fields):
    base = {
        "tenant_id": "acme",
        "model": MODEL,
        "system": "You are a SOC analyst.",
        "messages": (Message(role=MessageRole.USER, content="Investigate alert 7"),),
        "tools": (TOOL,),
    }
    base.update(fields)
    return LLMRequest(**base)


def client(*outcomes, geo="us."):
    rec = Recorder(*outcomes)
    return BedrockLLMClient(rec, region="us-east-1", effort="medium", allowed_geo_prefix=geo), rec


def status_error(cls, status):
    return cls("boom", response=httpx2.Response(status, request=HTTP_REQUEST), body=None)


# --- request mapping --------------------------------------------------------


def test_request_shape_for_sonnet():
    kwargs = build_request(request(), effort="medium", allowed_geo_prefix="us.")
    assert kwargs["model"] == MODEL
    assert kwargs["system"] == "You are a SOC analyst."
    assert kwargs["thinking"] == {"type": "between_tools"}
    assert kwargs["output_config"] == {"effort": "medium"}
    assert "temperature" not in kwargs
    assert "tool_choice" not in kwargs
    assert kwargs["tools"] == [
        {
            "name": "evidence__query",
            "description": "Query evidence",
            "input_schema": TOOL.input_schema,
        }
    ]


def test_tool_results_merge_into_one_user_turn():
    use_a = ToolUse(id="t1", name="evidence.query", arguments={"q": "a"})
    use_b = ToolUse(id="t2", name="evidence.query", arguments={"q": "b"})
    turns = to_api_messages(
        (
            Message(role=MessageRole.USER, content="go"),
            Message(role=MessageRole.ASSISTANT, content="checking", tool_uses=(use_a, use_b)),
            Message(role=MessageRole.TOOL, content="r1", tool_use_id="t1"),
            Message(role=MessageRole.TOOL, content="", tool_use_id="t2"),
        )
    )
    assert [t["role"] for t in turns] == ["user", "assistant", "user"]
    assert turns[1]["content"][1] == {
        "type": "tool_use",
        "id": "t1",
        "name": "evidence__query",
        "input": {"q": "a"},
    }
    assert [b["tool_use_id"] for b in turns[2]["content"]] == ["t1", "t2"]
    assert turns[2]["content"][1]["content"] == "(empty)"


@pytest.mark.parametrize("model", ["global.anthropic.claude-sonnet-5-5", "eu.anthropic.x"])
def test_cross_geography_model_is_refused_before_any_call(model):
    llm, rec = client()
    with pytest.raises(ConfigurationError, match="cross-region"):
        asyncio.run(llm.complete(request(model=model)))
    assert rec.calls == []


def test_geo_profile_refused_when_not_allowed():
    llm, rec = client(geo=None)
    with pytest.raises(ConfigurationError):
        asyncio.run(llm.complete(request()))
    assert rec.calls == []


def test_model_must_be_routed_by_gateway():
    with pytest.raises(ConfigurationError, match="model"):
        build_request(request(model=None), effort="low", allowed_geo_prefix="us.")


def test_unsendable_tool_name_is_refused():
    with pytest.raises(ValidationFailedError):
        wire_tool_name("a." + "b" * 70)


# --- response parsing -------------------------------------------------------


def test_text_answer():
    llm, _ = client(sdk_message([{"type": "text", "text": "benign"}]))
    out = asyncio.run(llm.complete(request()))
    assert out.content == "benign"
    assert out.stop_reason is StopReason.END_TURN
    assert (out.usage.input_tokens, out.usage.output_tokens) == (120, 30)
    assert out.model == MODEL


def test_tool_use_maps_back_and_skips_thinking_notes():
    llm, _ = client(
        sdk_message(
            [
                {"type": "thinking", "thinking": "progress note", "signature": "sig"},
                {"type": "text", "text": "Querying."},
                {"type": "tool_use", "id": "tu_1", "name": "evidence__query", "input": {"q": "x"}},
            ],
            stop_reason="tool_use",
        )
    )
    out = asyncio.run(llm.complete(request()))
    assert out.stop_reason is StopReason.TOOL_USE
    assert out.tool_uses == (ToolUse(id="tu_1", name="evidence.query", arguments={"q": "x"}),)
    assert out.content == "Querying."


def test_unoffered_tool_is_passed_on_for_policy_to_deny():
    llm, _ = client(
        sdk_message(
            [{"type": "tool_use", "id": "tu_9", "name": "response__isolate_host", "input": {}}],
            stop_reason="tool_use",
        )
    )
    out = asyncio.run(llm.complete(request()))
    assert out.tool_uses[0].name == "response.isolate_host"


def test_invalid_tool_name_from_model_is_refused():
    llm, _ = client(
        sdk_message(
            [{"type": "tool_use", "id": "tu_9", "name": "Bash", "input": {}}],
            stop_reason="tool_use",
        )
    )
    with pytest.raises(ValidationFailedError):
        asyncio.run(llm.complete(request()))


@pytest.mark.parametrize(
    ("reason", "stop"),
    [("max_tokens", StopReason.MAX_TOKENS), ("refusal", StopReason.REFUSAL)],
)
def test_partial_tool_use_on_truncated_or_refused_turn_is_dropped(reason, stop):
    llm, _ = client(
        sdk_message(
            [{"type": "tool_use", "id": "tu_1", "name": "evidence__query", "input": {}}],
            stop_reason=reason,
        )
    )
    out = asyncio.run(llm.complete(request()))
    assert out.stop_reason is stop
    assert out.tool_uses == ()


def test_unknown_stop_reason_is_retryable_failure():
    llm, _ = client(sdk_message([], stop_reason="pause_turn"))
    with pytest.raises(UpstreamUnavailableError):
        asyncio.run(llm.complete(request()))


# --- error sorting ----------------------------------------------------------


@pytest.mark.parametrize(
    ("exc", "expected"),
    [
        (status_error(anthropic.RateLimitError, 429), RateLimitedError),
        (anthropic.APITimeoutError(request=HTTP_REQUEST), UpstreamTimeoutError),
        (anthropic.APIConnectionError(request=HTTP_REQUEST), UpstreamUnavailableError),
        (status_error(anthropic.InternalServerError, 500), UpstreamUnavailableError),
        (status_error(anthropic.OverloadedError, 529), UpstreamUnavailableError),
        (status_error(anthropic.BadRequestError, 400), ValidationFailedError),
        (status_error(anthropic.AuthenticationError, 401), ConfigurationError),
        (status_error(anthropic.PermissionDeniedError, 403), ConfigurationError),
        (status_error(anthropic.NotFoundError, 404), ConfigurationError),
    ],
)
def test_errors_are_sorted(exc, expected):
    err = classify_error(exc, MODEL)
    assert isinstance(err, expected)
    assert err.details["model"] == MODEL


def test_sdk_error_surfaces_as_ours():
    llm, _ = client(status_error(anthropic.RateLimitError, 429))
    with pytest.raises(RateLimitedError):
        asyncio.run(llm.complete(request()))


# --- settings, config and the gateway on top --------------------------------


def test_built_from_settings_without_network():
    llm = bedrock_client_from_settings(Settings(**SETTINGS))
    assert llm.region == "us-east-1"


def test_needs_bedrock_settings():
    with pytest.raises(ConfigurationError):
        bedrock_client_from_settings(Settings())


def test_bedrock_routing_loads_only_with_us_geography_allowed():
    cfg = bedrock_llm_config(Settings(**SETTINGS), ROOT / "configs")
    assert {r.primary for r in cfg.tiers.values()} == {MODEL}
    in_region = Settings(
        **{
            **SETTINGS,
            "bedrock_allow_cross_region": False,
            "bedrock_model_id": "anthropic.claude-sonnet-5-5",
        }
    )
    with pytest.raises(ConfigurationError, match="cross-region"):
        bedrock_llm_config(in_region, ROOT / "configs")


def test_gateway_retries_throttling_then_succeeds():
    cfg = bedrock_llm_config(Settings(**SETTINGS), ROOT / "configs")
    llm, rec = client(
        status_error(anthropic.RateLimitError, 429),
        sdk_message([{"type": "text", "text": "ok"}]),
    )
    clock = FrozenClock(datetime(2026, 12, 14, tzinfo=UTC))
    sleeps = []

    async def sleep(seconds):
        sleeps.append(seconds)

    gateway = LLMGateway(LLMGatewayDeps(llm, cfg, InMemoryRateLimiter(clock), clock, sleep))
    ctx = TenantContext(tenant_id="acme", actor_id="agent:w1", actor_kind=ActorKind.AGENT)
    out = asyncio.run(gateway.complete(ctx, request(model=None)))
    assert out.content == "ok"
    assert len(rec.calls) == 2
    assert sleeps == [cfg.backoff(1)]


# --- rp360_cli check ----------------------------------------------------------


def test_check_prints_the_provider_error():
    llm, _ = client(status_error(anthropic.PermissionDeniedError, 403))
    config = bedrock_llm_config(Settings(**SETTINGS), ROOT / "configs")
    out = io.StringIO()
    assert asyncio.run(bedrock_check(llm, config, out)) == 1
    text = out.getvalue()
    assert "FAILED: configuration: Bedrock call failed" in text
    assert "PermissionDeniedError (HTTP 403)" in text
    assert "message: boom" in text


def test_check_reports_ok():
    llm, rec = client(sdk_message([{"type": "text", "text": "OK"}]))
    config = bedrock_llm_config(Settings(**SETTINGS), ROOT / "configs")
    out = io.StringIO()
    assert asyncio.run(bedrock_check(llm, config, out)) == 0
    assert "OK: stop_reason=end_turn reply='OK'" in out.getvalue()
    assert rec.calls[0]["model"] == MODEL
