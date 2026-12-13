import asyncio
from datetime import UTC, datetime
from decimal import Decimal
from pathlib import Path

import pytest

from securado.common.clock import FrozenClock
from securado.common.errors import (
    ConfigurationError,
    RateLimitedError,
    TenantIsolationError,
    UpstreamTimeoutError,
    UpstreamUnavailableError,
    ValidationFailedError,
)
from securado.common.logging import configure_logging
from securado.common.tenancy import ActorKind, TenantContext
from securado.gateways.llm.client import LLMRequest, Message, MessageRole, ModelTier, ToolUse
from securado.gateways.llm.config import LLMGatewayConfig, TierRoute, load_llm_config
from securado.gateways.llm.fake import Fail, FakeLLM, Say
from securado.gateways.llm.gateway import LLMGateway, LLMGatewayDeps, redact_request
from securado.gateways.tool.ratelimit import InMemoryRateLimiter
from securado.harness.budgets import ModelPrice

ROOT = Path(__file__).resolve().parents[2]
CTX = TenantContext(tenant_id="acme", actor_id="agent:w1", actor_kind=ActorKind.AGENT)
PRICE = ModelPrice(input_per_mtok=Decimal(3), output_per_mtok=Decimal(15))


def config(**overrides):
    fields = {
        "tiers": {t: TierRoute(primary="m-primary", fallback="m-fallback") for t in ModelTier},
        "prices": {"m-primary": PRICE, "m-fallback": PRICE},
        "max_attempts": 3,
        "backoff_base_seconds": 0.5,
        "backoff_max_seconds": 1.0,
        "requests_per_minute": 100,
    }
    fields.update(overrides)
    return LLMGatewayConfig(**fields)


class Rig:
    def __init__(self, script, cfg=None):
        self.clock = FrozenClock(datetime(2026, 6, 1, tzinfo=UTC))
        self.llm = FakeLLM(script)
        self.sleeps = []

        async def sleep(seconds):
            self.sleeps.append(seconds)

        deps = LLMGatewayDeps(
            self.llm, cfg or config(), InMemoryRateLimiter(self.clock), self.clock, sleep
        )
        self.gateway = LLMGateway(deps)

    def complete(self, request=None, ctx=CTX):
        return asyncio.run(self.gateway.complete(ctx, request or make_request()))


def make_request(text="hello", **fields):
    return LLMRequest(
        tenant_id="acme",
        system="You are a SOC analyst.",
        messages=(Message(role=MessageRole.USER, content=text),),
        **fields,
    )


def test_real_config_loads():
    cfg = load_llm_config(ROOT / "configs" / "llm" / "models.yaml")
    assert cfg.price_table().cost("fake-llm-1", 1_000_000, 0) == Decimal(3)


def test_routes_to_primary_model():
    rig = Rig([Say("ok")])
    assert rig.complete().model == "m-primary"
    assert rig.llm.requests[0].model == "m-primary"


def test_retries_with_backoff_then_succeeds():
    down = UpstreamUnavailableError("503")
    rig = Rig([Fail(down), Fail(down), Say("ok")])
    assert rig.complete().model == "m-primary"
    assert rig.sleeps == [0.5, 1.0]


def test_falls_back_after_primary_exhausted():
    down = UpstreamUnavailableError("503")
    rig = Rig([Fail(down)] * 3 + [Say("ok")])
    assert rig.complete().model == "m-fallback"


def test_all_attempts_fail_raises_last_retryable():
    rig = Rig([Fail(UpstreamUnavailableError("503"))] * 6)
    with pytest.raises(UpstreamUnavailableError):
        rig.complete()
    assert len(rig.llm.requests) == 6


def test_terminal_error_is_not_retried():
    rig = Rig([Fail(ValidationFailedError("bad request")), Say("never")])
    with pytest.raises(ValidationFailedError):
        rig.complete()
    assert len(rig.llm.requests) == 1


def test_timeout_is_retryable():
    class Hang:
        calls = 0

        async def complete(self, request):
            Hang.calls += 1
            await asyncio.sleep(5)

    clock = FrozenClock(datetime(2026, 6, 1, tzinfo=UTC))

    async def no_sleep(_s):
        return None

    cfg = config(
        timeout_seconds=0.01,
        max_attempts=1,
        tiers={t: TierRoute(primary="m-primary") for t in ModelTier},
    )
    gateway = LLMGateway(LLMGatewayDeps(Hang(), cfg, InMemoryRateLimiter(clock), clock, no_sleep))
    with pytest.raises(UpstreamTimeoutError):
        asyncio.run(gateway.complete(CTX, make_request()))
    assert Hang.calls == 1


def test_redacts_before_sending():
    leaky = "password=hunter2 mail bob@example.com key AKIAABCDEFGHIJKLMNOP"
    use = ToolUse(id="t1", name="evidence.query", arguments={"query": leaky, "api_key": "x"})
    request = LLMRequest(
        tenant_id="acme",
        system=f"context {leaky}",
        messages=(
            Message(role=MessageRole.USER, content=leaky),
            Message(role=MessageRole.ASSISTANT, tool_uses=(use,)),
        ),
    )
    rig = Rig([Say("ok")])
    rig.complete(request)
    sent = rig.llm.requests[0]
    dumped = sent.model_dump_json()
    for leak in ("hunter2", "bob@example.com", "AKIAABCDEFGHIJKLMNOP"):
        assert leak not in dumped
    assert sent.messages[1].tool_uses[0].arguments["api_key"] == "[REDACTED:key]"
    _, count = redact_request(request)
    assert count >= 6


def test_keeps_investigation_evidence():
    text = "alice logged in from 203.0.113.7 on ws-042"
    clean, count = redact_request(make_request(text))
    assert clean.messages[0].content == text
    assert count == 0


def test_tenant_mismatch_rejected():
    other = TenantContext(tenant_id="globex", actor_id="a", actor_kind=ActorKind.AGENT)
    with pytest.raises(TenantIsolationError):
        Rig([Say("ok")]).complete(ctx=other)


def test_tenant_rate_limit():
    rig = Rig([Say("ok")] * 3, cfg=config(requests_per_minute=2))
    rig.complete()
    rig.complete()
    with pytest.raises(RateLimitedError):
        rig.complete()


@pytest.mark.parametrize(
    "overrides",
    [
        {"tiers": {ModelTier.FAST: TierRoute(primary="m-primary")}},
        {"prices": {"m-primary": PRICE}},
        {
            "tiers": {t: TierRoute(primary="us.anthropic.claude") for t in ModelTier},
            "prices": {"us.anthropic.claude": PRICE},
        },
    ],
)
def test_bad_config_rejected(overrides):
    with pytest.raises(ValueError, match=r"tiers missing|no price|cross-region"):
        config(**overrides)


def test_bad_config_file(tmp_path):
    path = tmp_path / "models.yaml"
    path.write_text("tiers: {}\n", encoding="utf-8")
    with pytest.raises(ConfigurationError):
        load_llm_config(path)


def test_logs_hashes_not_text(capsys):
    configure_logging()
    Rig([Say("the verdict is secret-ish")]).complete(make_request("very private prompt"))
    out = capsys.readouterr().out
    assert "llm.completed" in out
    assert "prompt_sha256" in out
    assert "very private prompt" not in out
    assert "secret-ish" not in out
