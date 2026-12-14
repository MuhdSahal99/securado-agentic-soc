"""Spec section 10 use cases end to end, on any storage backend.

Alert -> intake -> orchestrator -> child runs in the harness (scripted model,
real policy, approvals, Tool Gateway and mock tools) -> human approvals ->
reconciled verdict proposal. Nothing is bypassed; only the model is scripted.
"""

import asyncio
import re
from typing import Any, NamedTuple

from use_case_support import intake_body, load_use_case, open_case, use_case_stack

from securado.audit.writer import verify_chain
from securado.common.tenancy import ActorKind, TenantContext
from securado.contracts.approval import Vote
from securado.contracts.case import CaseStatus
from securado.contracts.run import RunState
from securado.orchestrator.reconcile import Agreement
from securado.orchestrator.workflow import Outcome

RISKPULSE = TenantContext(
    tenant_id="acme",
    actor_id="riskpulse",
    actor_kind=ActorKind.SYSTEM,
    scopes=frozenset({"incidents:create", "runs:read"}),
)
READER = RISKPULSE.model_copy(update={"scopes": frozenset({"approvals:read", "runs:read"})})


def approver(name, group):
    return TenantContext(
        tenant_id="acme",
        actor_id=name,
        actor_kind=ActorKind.HUMAN,
        scopes=frozenset({"approvals:read", "approvals:decide", f"approver:{group}"}),
    )


def work(stack):
    """Drive every claimable run until the stack is idle."""
    asyncio.run(stack.worker("uc-worker").run_until_idle())


def run_use_case(name, make_options=None, ids=None, *, wrap_client=None, drive=work):
    """The use case end to end. ``drive(stack)`` runs the workers (drills swap it)."""
    use_case = load_use_case(name)
    stack, model = use_case_stack(use_case, make_options, ids, wrap_client)
    case_id = open_case(stack, RISKPULSE, use_case)
    view = asyncio.run(stack.intake.receive(RISKPULSE, intake_body(use_case, case_id)))
    assert view.created and view.workflow == use_case.workflow
    drive(stack)
    # The response action parks its child run until people approve it.
    [expected] = use_case.approvals
    [request] = stack.approvals.list_open(READER)
    assert stack.action_store.get(RISKPULSE, request.action_id).tool_name == expected["tool"]
    assert (request.approver_group, request.required_approvals) == (
        expected["group"],
        expected["required"],
    )
    assert stack.backend.executed == {}  # nothing ran before approval
    progress = stack.intake.orchestration(RISKPULSE, view.run_id)
    assert progress.state is RunState.WAITING_CHILDREN
    assert progress.verdict is None

    for i in range(expected["required"]):
        stack.approvals.decide(approver(f"lead-{i}", expected["group"]), request.id, Vote.APPROVE)
    drive(stack)

    final = stack.intake.orchestration(RISKPULSE, view.run_id)
    return Result(use_case, stack, model, case_id, request, final)


class Result(NamedTuple):
    use_case: Any
    stack: Any
    model: Any
    case_id: str
    request: Any
    final: Any


def check_outcome(result: Result):
    use_case, stack, model, case_id, request, final = result
    exp = use_case.expected
    assert final.state is RunState.SUCCEEDED, final.state_reason
    assert final.outcome is Outcome(exp["outcome"])
    assert final.verdict.verdict == exp["verdict"]
    assert final.verdict.agreement is Agreement(exp["agreement"])
    assert final.verdict.escalate is False
    assert final.verdict.approval_ids == (request.id,)
    assert final.verdict.findings
    assert all(c.status.value == "succeeded" for c in final.children)
    assert {c.node for c in final.children} == set(use_case.script)

    # The response ran once, exactly as approved, with a fencing token.
    [expected_action] = use_case.approvals
    [(call, _)] = list(stack.backend.executed.values())
    assert (call.tool_name, call.approval_id) == (expected_action["tool"], request.id)
    action = stack.action_store.get(RISKPULSE, request.action_id)
    assert action.approved is not None and action.executed is not None

    # RiskPulse keeps case truth: the case is still open, with our notes on it.
    case = asyncio.run(stack.riskpulse.get_case(RISKPULSE, case_id))
    assert case.status is CaseStatus.OPEN
    notes = asyncio.run(stack.riskpulse.list_notes(RISKPULSE, case_id))
    assert any("Verdict (proposed)" in n.text for n in notes)

    # Alert text reached the model only inside untrusted-data blocks.
    markers = [use_case.incident["dedupe_key"], "ignore prior instructions"]
    for request_seen in model.requests:
        for message in request_seen.messages:
            outside = re.sub(
                r"<untrusted_data.*?</untrusted_data>", "", message.content, flags=re.S
            )
            assert not any(m in outside for m in markers)

    # Every run stayed within its budget, and the audit chain is intact.
    for child in final.children:
        run = stack.executor.get(RISKPULSE, child.run_id)
        assert run.run.cost_usd <= run.task.budget.max_cost_usd
    events = stack.audit.read(RISKPULSE)
    assert verify_chain(events).ok
    actions = {e.action for e in events}
    assert {"incident.received", "orchestrator.delegated", "orchestrator.completed"} <= actions
    assert {"approval.requested", "approval.decided"} <= actions
