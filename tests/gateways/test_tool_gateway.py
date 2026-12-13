import asyncio
from datetime import timedelta

import pytest
from tool_support import CTX, REGISTRY, ScriptedAdapter, invoke, make_call, make_rig

from securado.common.errors import (
    ConfigurationError,
    FencingTokenRejectedError,
    NotFoundError,
    TenantIsolationError,
    UpstreamUnavailableError,
    ValidationFailedError,
)
from securado.common.tenancy import ActorKind, TenantContext
from securado.contracts.task import Role
from securado.contracts.tool_call import RiskClass, ToolOutcome
from securado.gateways.tool import gateway as gw
from securado.gateways.tool.registry import ToolRegistry

QUERY = {"query": "signin user=alice"}
GOOD_QUERY_OUT = {"summary": "3 sign-ins", "result_count": 3}
NOTE = {"case_id": "case-1", "text": "suspicious travel"}


def adapters(**overrides):
    found = {name: ScriptedAdapter() for name in REGISTRY.names()}
    found["evidence.query"] = ScriptedAdapter(output=GOOD_QUERY_OUT)
    found["case.add_note"] = ScriptedAdapter(output={"note_id": "n1"})
    found.update(overrides)
    return found


def outcome(inv):
    return inv.result.outcome, inv.result.error_code


def test_read_success_and_audit():
    rig = make_rig(adapters=adapters())
    inv = invoke(rig, make_call(rig, "evidence.query", QUERY))
    assert outcome(inv) == (ToolOutcome.SUCCESS, None)
    assert inv.result.output == GOOD_QUERY_OUT
    events = [e for e in rig.audit.read(CTX) if e.action == "tool.gateway"]
    assert len(events) == 1


def test_describe_and_specs_only_tools_with_adapters():
    rig = make_rig(adapters={"evidence.query": ScriptedAdapter()})
    assert rig.gateway.describe(CTX, "evidence.query").risk_class is RiskClass.READ
    assert rig.gateway.describe(CTX, "case.get") is None
    assert [s.name for s in rig.gateway.specs(CTX)] == ["evidence.query"]


def test_adapter_without_manifest_rejected():
    with pytest.raises(ConfigurationError, match=r"shell\.exec"):
        make_rig(adapters={"shell.exec": ScriptedAdapter()})


# --- schema ---------------------------------------------------------------


@pytest.mark.parametrize(
    "args",
    [{}, {"query": ""}, {"query": "x", "limit": 9999}, {"query": "x", "rm": "-rf"}],
)
def test_bad_input_denied_without_running(args):
    rig = make_rig(adapters=adapters())
    inv = invoke(rig, make_call(rig, "evidence.query", args))
    assert outcome(inv) == (ToolOutcome.DENIED, gw.INPUT_INVALID)
    assert inv.result.output["errors"]
    assert rig.adapters["evidence.query"].calls == []


def test_bad_output_is_an_error():
    rig = make_rig(adapters=adapters(**{"evidence.query": ScriptedAdapter(output={"x": 1})}))
    inv = invoke(rig, make_call(rig, "evidence.query", QUERY))
    assert outcome(inv) == (ToolOutcome.ERROR, gw.OUTPUT_INVALID)


def test_oversized_output_truncated():
    big = {"summary": "x" * 100_000, "result_count": 1}
    rig = make_rig(adapters=adapters(**{"evidence.query": ScriptedAdapter(output=big)}))
    inv = invoke(rig, make_call(rig, "evidence.query", QUERY))
    assert inv.result.output_truncated
    assert inv.result.output["truncated"] is True


# --- authz ----------------------------------------------------------------


def test_unknown_tool_denied():
    rig = make_rig(adapters={"evidence.query": ScriptedAdapter()})
    inv = invoke(rig, make_call(rig, "evidence.query", QUERY, tool_name="shell.exec"))
    assert outcome(inv) == (ToolOutcome.DENIED, gw.UNKNOWN_TOOL)


def test_role_denied():
    rig = make_rig(role=Role.TRIAGE, adapters=adapters())
    args = {"host_id": "h1", "reason": "ransomware"}
    inv = invoke(rig, make_call(rig, "response.isolate_host", args))
    assert outcome(inv) == (ToolOutcome.DENIED, gw.ROLE_DENIED)
    assert rig.adapters["response.isolate_host"].calls == []


def test_scope_denied():
    rig = make_rig(adapters=adapters())
    weak = CTX.model_copy(update={"scopes": frozenset({"case:read"})})
    inv = invoke(rig, make_call(rig, "evidence.query", QUERY, ctx=weak), ctx=weak)
    assert outcome(inv) == (ToolOutcome.DENIED, gw.SCOPE_DENIED)


@pytest.mark.parametrize(
    ("override", "code"),
    [
        ({"tool_version": "9.9.9"}, gw.VERSION_MISMATCH),
        ({"risk_class": "low_write"}, gw.RISK_MISMATCH),
    ],
)
def test_descriptor_mismatch_denied(override, code):
    rig = make_rig(adapters=adapters())
    inv = invoke(rig, make_call(rig, "evidence.query", QUERY, **override))
    assert outcome(inv) == (ToolOutcome.DENIED, code)


def test_other_tenant_rejected():
    rig = make_rig(adapters=adapters())
    other = TenantContext(tenant_id="globex", actor_id="a", actor_kind=ActorKind.AGENT)
    with pytest.raises(TenantIsolationError):
        invoke(rig, make_call(rig, "evidence.query", QUERY), ctx=other)
    call = make_call(rig, "evidence.query", QUERY, ctx=other)
    with pytest.raises(NotFoundError):
        invoke(rig, call, ctx=other)


# --- fencing --------------------------------------------------------------


def test_stale_fencing_token_rejected():
    rig = make_rig(adapters=adapters())
    call = make_call(rig, "case.add_note", NOTE, fencing_token=rig.lease.fencing_token + 1)
    with pytest.raises(FencingTokenRejectedError):
        invoke(rig, call)
    assert rig.adapters["case.add_note"].calls == []


def test_cancelled_run_cannot_write():
    rig = make_rig(adapters=adapters())
    rig.executor.cancel(CTX, rig.lease.run_id, "analyst override")
    with pytest.raises(FencingTokenRejectedError):
        invoke(rig, make_call(rig, "case.add_note", NOTE))
    assert rig.adapters["case.add_note"].calls == []


# --- idempotency ----------------------------------------------------------


def test_write_replayed_once():
    rig = make_rig(adapters=adapters())
    first = invoke(rig, make_call(rig, "case.add_note", NOTE, key="a"))
    second = invoke(rig, make_call(rig, "case.add_note", NOTE, key="a"))
    assert second.result.id == first.result.id
    assert len(rig.adapters["case.add_note"].calls) == 1
    replays = [e for e in rig.audit.read(CTX) if e.action == "tool.gateway"]
    assert len(replays) == 2


def test_same_write_new_key_deduped_in_run():
    rig = make_rig(adapters=adapters())
    invoke(rig, make_call(rig, "case.add_note", NOTE, key="a"))
    invoke(rig, make_call(rig, "case.add_note", NOTE, key="b"))
    assert len(rig.adapters["case.add_note"].calls) == 1


def test_key_reuse_with_new_args_is_conflict():
    rig = make_rig(adapters=adapters())
    invoke(rig, make_call(rig, "case.add_note", NOTE, key="a"))
    other = {"case_id": "case-1", "text": "different"}
    with pytest.raises(ValidationFailedError, match="different arguments"):
        invoke(rig, make_call(rig, "case.add_note", other, key="a"))


def test_retryable_write_failure_can_retry():
    flaky = ScriptedAdapter(error=UpstreamUnavailableError("down"))
    rig = make_rig(adapters=adapters(**{"case.add_note": flaky}))
    first = invoke(rig, make_call(rig, "case.add_note", NOTE, key="a"))
    assert outcome(first) == (ToolOutcome.ERROR, "upstream_unavailable")
    assert first.result.retryable
    flaky.error = None
    flaky.output = {"note_id": "n1"}
    second = invoke(rig, make_call(rig, "case.add_note", NOTE, key="a"))
    assert outcome(second) == (ToolOutcome.SUCCESS, None)
    assert len(flaky.calls) == 2


def test_concurrent_duplicate_write_runs_once():
    slow = ScriptedAdapter(output={"note_id": "n1"}, delay=0.05)
    rig = make_rig(adapters=adapters(**{"case.add_note": slow}))

    async def both():
        calls = [make_call(rig, "case.add_note", NOTE, key="a") for _ in range(2)]
        return await asyncio.gather(
            *(rig.gateway.invoke(CTX, c) for c in calls), return_exceptions=True
        )

    results = asyncio.run(both())
    assert len(slow.calls) == 1
    assert any(isinstance(r, UpstreamUnavailableError) for r in results)


def test_reads_are_not_cached():
    rig = make_rig(adapters=adapters())
    invoke(rig, make_call(rig, "evidence.query", QUERY, key="a"))
    invoke(rig, make_call(rig, "evidence.query", QUERY, key="a"))
    assert len(rig.adapters["evidence.query"].calls) == 2


# --- errors, timeouts, rate limits ----------------------------------------


def test_timeout_is_retryable():
    slow = ScriptedAdapter(output={}, delay=5)
    fast = REGISTRY.get("user.context").model_copy(update={"timeout_seconds": 0.01})
    others = [REGISTRY.get(n) for n in REGISTRY.names() if n != "user.context"]
    rig = make_rig(adapters={"user.context": slow}, registry=ToolRegistry([*others, fast]))
    inv = invoke(rig, make_call(rig, "user.context", {"user": "alice"}))
    assert outcome(inv) == (ToolOutcome.TIMEOUT, gw.TIMEOUT)
    assert inv.result.retryable


def test_adapter_crash_is_terminal_error():
    rig = make_rig(adapters=adapters(**{"evidence.query": ScriptedAdapter(error=KeyError("x"))}))
    inv = invoke(rig, make_call(rig, "evidence.query", QUERY))
    assert outcome(inv) == (ToolOutcome.ERROR, gw.INTERNAL)
    assert not inv.result.retryable


def test_adapter_tenant_violation_propagates():
    bad = ScriptedAdapter(error=TenantIsolationError("leak"))
    rig = make_rig(adapters=adapters(**{"evidence.query": bad}))
    with pytest.raises(TenantIsolationError):
        invoke(rig, make_call(rig, "evidence.query", QUERY))


def test_rate_limit_then_refill():
    rig = make_rig(adapters=adapters())
    per_minute = REGISTRY.get("evidence.query").rate_limit_per_minute
    for _ in range(per_minute):
        assert (
            outcome(invoke(rig, make_call(rig, "evidence.query", QUERY)))[0] is ToolOutcome.SUCCESS
        )
    limited = invoke(rig, make_call(rig, "evidence.query", QUERY))
    assert outcome(limited) == (ToolOutcome.ERROR, gw.RATE_LIMITED)
    assert limited.result.retryable
    rig.clock.advance(timedelta(seconds=1))
    assert outcome(invoke(rig, make_call(rig, "evidence.query", QUERY)))[0] is ToolOutcome.SUCCESS
