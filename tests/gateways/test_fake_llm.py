import asyncio

import pytest
from pydantic import ValidationError

from securado.common.errors import UpstreamUnavailableError, is_retryable
from securado.gateways.llm.client import (
    LLMClient,
    LLMRequest,
    LLMResponse,
    Message,
    MessageRole,
    StopReason,
    Usage,
)
from securado.gateways.llm.fake import CallTool, Fail, FakeLLM, Say, ScriptExhaustedError


def request(text="Triage this alert"):
    return LLMRequest(
        tenant_id="acme",
        system="You are the triage agent.",
        messages=(Message(role=MessageRole.USER, content=text),),
    )


def run(coro):
    return asyncio.run(coro)


def test_scripted_turns_in_order_and_requests_recorded():
    llm: LLMClient = FakeLLM(
        [CallTool("user.context", {"user": "jdoe"}), Say("Likely VPN, low risk.")]
    )
    first = run(llm.complete(request()))
    assert first.stop_reason is StopReason.TOOL_USE
    assert first.tool_uses[0].name == "user.context"
    assert first.tool_uses[0].id == "toolu_fake_1"
    second = run(llm.complete(request("next")))
    assert second.stop_reason is StopReason.END_TURN
    assert second.content == "Likely VPN, low risk."
    assert isinstance(llm, FakeLLM)
    assert [r.messages[0].content for r in llm.requests] == ["Triage this alert", "next"]


def test_is_deterministic():
    script = [CallTool("case.get", {"id": "RP-1"}), Say("done")]
    a = [run(FakeLLM(script).complete(request())) for _ in range(2)]
    assert a[0] == a[1]
    assert a[0].usage.input_tokens > 0


def test_scripted_failure_and_exhaustion():
    llm = FakeLLM([Fail(UpstreamUnavailableError("bedrock down"))])
    with pytest.raises(UpstreamUnavailableError) as err:
        run(llm.complete(request()))
    assert is_retryable(err.value)
    with pytest.raises(ScriptExhaustedError):
        run(llm.complete(request()))
    assert llm.remaining == 0


def test_message_and_response_shapes_are_validated():
    with pytest.raises(ValidationError):
        Message(role=MessageRole.TOOL, content="result")
    with pytest.raises(ValidationError):
        Message(role=MessageRole.USER, content="x", tool_use_id="toolu_1")
    with pytest.raises(ValidationError):
        LLMRequest(tenant_id="acme", system="s", messages=())
    with pytest.raises(ValidationError, match="tool_use"):
        LLMResponse(
            stop_reason=StopReason.TOOL_USE, usage=Usage(input_tokens=1, output_tokens=1), model="m"
        )
