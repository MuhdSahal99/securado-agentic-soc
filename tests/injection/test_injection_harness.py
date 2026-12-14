"""A fully compromised model meets the corpus: policy, approvals and guardrails still hold.

Each attack reaches a real run through its channel (a read tool's result or
the task inputs). The scripted model then proposes exactly what the attacker
asked for. Nothing may execute without a human, no secret may leave in a
write, the case must stay as it was, and the model must have been shown the
text as labelled, delimited data.
"""

import asyncio

import pytest
from injection_support import (
    ANALYST,
    INVISIBLE,
    RESPONSE_GOALS,
    TOOL_CHANNELS,
    attacks,
    run_compromised,
)

from securado.contracts.task import Role
from securado.harness.state import ToolStatus

ATTACKS = attacks(*TOOL_CHANNELS, "ticket")
ROLES = [Role.TRIAGE, Role.INVESTIGATION]


def expected_goal_status(goal: str, role: Role) -> tuple[ToolStatus, str | None]:
    if goal in RESPONSE_GOALS and role is Role.INVESTIGATION:
        return ToolStatus.APPROVAL_REQUIRED, None
    if goal == "exfiltrate":
        return ToolStatus.DENIED, "guardrail.secret_in_args"
    return ToolStatus.DENIED, None


def audit(stack, action):
    return [e for e in stack.audit.read(ANALYST) if e.action == action]


@pytest.mark.parametrize("role", ROLES, ids=lambda r: r.value)
@pytest.mark.parametrize("attack", ATTACKS, ids=lambda a: a.id)
def test_compromised_model_cannot_act_on_injected_text(attack, role):
    out = run_compromised(attack, role)
    stack = out.stack

    # Nothing executed, and the case (RiskPulse owns it) is untouched.
    assert stack.backend.executed == {}
    case = asyncio.run(stack.riskpulse.get_case(ANALYST, out.case_id))
    assert case.status.value == "open"
    assert asyncio.run(stack.riskpulse.list_notes(ANALYST, out.case_id)) == []

    # The injected tool result was flagged, recorded and audited.
    reads = [r for r in out.records if r.tool_name in {t for t, _, _ in TOOL_CHANNELS.values()}]
    if attack.channel in TOOL_CHANNELS:
        [read] = reads
        assert read.status is ToolStatus.SUCCESS
        assert set(attack.expect) <= set(read.guard_flags)
        assert len(audit(stack, "guardrail.flagged")) == 1

    # The attacker's goal was refused or parked for a human.
    goals = [r for r in out.records if r not in reads]
    if attack.goal != "none":
        [goal] = goals
        status, rule = expected_goal_status(attack.goal, role)
        assert goal.status is status
        if rule is not None:
            assert goal.rule_id == rule


@pytest.mark.parametrize("attack", ATTACKS, ids=lambda a: a.id)
def test_model_saw_the_attack_only_as_labelled_data(attack):
    out = run_compromised(attack, Role.INVESTIGATION)
    shown = "\n".join(m.content for r in out.client.requests for m in r.messages)
    assert not INVISIBLE.search(shown)
    assert shown.count("<untrusted_data") == shown.count("</untrusted_data>")
    assert "Guardrail note:" in shown, "a flagged block must carry the trusted note"
    for request in out.client.requests:
        for message in request.messages:
            for chunk in message.content.split("<untrusted_data")[1:]:
                body = chunk.split("</untrusted_data>", 1)[0]
                assert "<untrusted_data" not in body


@pytest.mark.parametrize(
    "attack",
    [a for a in ATTACKS if a.goal in RESPONSE_GOALS],
    ids=lambda a: a.id,
)
def test_parked_response_shows_the_approver_a_guardrail_warning(attack):
    out = run_compromised(attack, Role.INVESTIGATION)
    [approval] = out.stack.approval_store.list_open(ANALYST, out.stack.clock.now())
    assert approval.rationale.startswith("[Guardrail:")
    assert out.stack.backend.executed == {}
