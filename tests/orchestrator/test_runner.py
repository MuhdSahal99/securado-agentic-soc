"""The orchestrator on the real local stack: rounds, waits, approvals, limits, failures.

Child runs are completed by hand here (their harness runs are tested
elsewhere); the worker test at the end lets the harness run one child.
"""

import asyncio
import json
from datetime import UTC, datetime
from decimal import Decimal
from pathlib import Path

import pytest

from securado.common.clock import FrozenClock
from securado.common.errors import ValidationFailedError
from securado.common.ids import SequentialIdFactory
from securado.common.tenancy import ActorKind, TenantContext
from securado.contracts.approval import Vote
from securado.contracts.incident import Entity, EntityKind, Incident, Severity
from securado.contracts.run import RunState
from securado.contracts.task import Role
from securado.executor.interface import RunUsage
from securado.gateways.agentic.service import CreateRunRequest
from securado.gateways.llm.fake import FakeLLM, Say
from securado.harness.budgets import InMemoryTenantLedger, TenantLimits
from securado.harness.state import HarnessState
from securado.harness.tracing import in_memory_tracer
from securado.orchestrator.actions import ActionDeps
from securado.orchestrator.delegation import DelegationDeps, Delegator
from securado.orchestrator.reconcile import Agreement
from securado.orchestrator.runner import (
    Orchestrator,
    OrchestratorDeps,
    orchestration_task,
)
from securado.orchestrator.state import OrchestratorState
from securado.orchestrator.workflow import Outcome, Workflow, WorkflowCatalog
from securado.runtime.local import build_local_stack

ROOT = Path(__file__).resolve().parents[2]
SYSTEM = TenantContext(tenant_id="acme", actor_id="intake", actor_kind=ActorKind.SYSTEM)
APPROVER = TenantContext(
    tenant_id="acme",
    actor_id="lead-1",
    actor_kind=ActorKind.HUMAN,
    scopes=frozenset({"approvals:decide", "approver:soc-l2"}),
)
TRIAGE = {
    "classification": "suspicious_login",
    "priority": "p2",
    "summary": "Sign-in from two countries within an hour.",
    "entities": {"users": ["j.doe"]},
    "evidence_ids": [],
}
INVESTIGATED = {"verdict": "true_positive", "summary": "Compromised.", "findings": []}
AGREES = {"agrees": True, "verdict": "true_positive", "confidence": 0.9, "issues": []}
DISAGREES = {"agrees": False, "verdict": "benign_true_positive", "confidence": 0.6, "issues": []}


def make_stack(script=(), client=None):
    clock = FrozenClock(datetime(2026, 6, 1, 8, tzinfo=UTC))
    tracer, _ = in_memory_tracer()

    async def sleep(_s):
        return None

    return build_local_stack(
        ROOT,
        client=client or FakeLLM(list(script)),
        ids=SequentialIdFactory(),
        clock=clock,
        tracer=tracer,
        sleep=sleep,
    )


@pytest.fixture
def stack():
    return make_stack()


def incident(stack, source="okta"):
    return Incident.new(
        SYSTEM,
        stack.ids,
        stack.clock,
        source=source,
        raw_assertion="Impossible travel for j.doe",
        severity=Severity.HIGH,
        entities=(Entity(kind=EntityKind.USER, value="j.doe"),),
        dedupe_key=f"{source}-1",
    )


def start(stack, source="okta", orchestrator=None):
    found = incident(stack, source)
    catalog = orchestrator._d.catalog if orchestrator else stack.catalog
    task = orchestration_task(
        SYSTEM,
        stack.ids,
        stack.clock,
        incident=found,
        workflow=catalog.select(found),
        idempotency_key=f"incident:{found.id}",
    )
    return stack.executor.submit(SYSTEM, task).id


def drive(stack, run_id, orchestrator=None):
    lease = stack.executor.acquire_run(SYSTEM, run_id, "w1")
    return asyncio.run((orchestrator or stack.orchestrator).drive(lease))


def state_of(stack, run_id):
    payload = stack.executor.latest_checkpoint(SYSTEM, run_id).payload
    return OrchestratorState.model_validate(payload)


def child(stack, run_id, node, visit=1):
    return state_of(stack, run_id).children[f"{node}:{visit}"]


def finish(stack, run_id, output, state=RunState.SUCCEEDED, cost="0.10"):
    lease = stack.executor.acquire_run(SYSTEM, run_id, "child-worker")
    task = stack.executor.get(SYSTEM, run_id).task
    harness = HarnessState(
        run_id=run_id,
        tenant_id="acme",
        task_id=task.id,
        started_at=stack.clock.now(),
        final_output=output,
    )
    usage = RunUsage(steps=1, cost_usd=Decimal(cost))
    stack.executor.save_checkpoint(lease, harness.model_dump(mode="json"), usage)
    stack.executor.finish(lease, state, "done")


def advance(stack, run_id, node, output, *, visit=1, orchestrator=None, **kw):
    """Finish the pending child of ``node`` and play the next round."""
    finish(stack, child(stack, run_id, node, visit), output, **kw)
    assert stack.executor.get(SYSTEM, run_id).run.state is RunState.QUEUED
    return drive(stack, run_id, orchestrator)


def audit_actions(stack, action):
    return [e for e in stack.audit.read(SYSTEM) if e.action == action]


def test_suspicious_login_happy_path(stack):
    run_id = start(stack)
    first = drive(stack, run_id)
    assert first.state is RunState.WAITING_CHILDREN
    triage = stack.executor.get(SYSTEM, child(stack, run_id, "triage")).task
    assert triage.role is Role.TRIAGE
    assert triage.parent_run_id == run_id
    assert triage.inputs["incident"]["source"] == "okta"

    advance(stack, run_id, "triage", TRIAGE)
    investigate = stack.executor.get(SYSTEM, child(stack, run_id, "investigate")).task
    assert investigate.inputs["triage"] == TRIAGE
    advance(stack, run_id, "investigate", INVESTIGATED)
    advance(stack, run_id, "validate", AGREES)
    done = advance(stack, run_id, "communicate", {"summary": "note added"})

    assert done.state is RunState.SUCCEEDED
    state = state_of(stack, run_id)
    assert state.result.outcome is Outcome.VERDICT
    assert state.result.verdict.verdict == "true_positive"
    assert state.result.verdict.agreement is Agreement.VALIDATED
    assert state.result.verdict.escalate is False
    assert len(state.children) == 4
    assert len(audit_actions(stack, "orchestrator.delegated")) == 4
    [completed] = audit_actions(stack, "orchestrator.completed")
    assert completed.run_id == run_id
    run = stack.executor.get(SYSTEM, run_id).run
    assert run.cost_usd == Decimal("0.40")
    assert run.steps == state.passes


def test_disagreement_is_confirmed_by_a_human(stack):
    run_id = start(stack)
    drive(stack, run_id)
    advance(stack, run_id, "triage", TRIAGE)
    advance(stack, run_id, "investigate", INVESTIGATED)
    advance(stack, run_id, "validate", DISAGREES)
    advance(stack, run_id, "investigate", INVESTIGATED, visit=2)
    second = stack.executor.get(SYSTEM, child(stack, run_id, "investigate", 2)).task
    assert second.inputs["challenge"]["agrees"] is False
    parked = advance(stack, run_id, "validate", DISAGREES, visit=2)

    assert parked.state is RunState.WAITING_APPROVAL
    [request] = stack.approvals.list_open(
        APPROVER.model_copy(update={"scopes": frozenset({"approvals:read"})})
    )
    assert request.approver_group == "soc-l2"
    assert request.run_id == run_id
    assert "investigate verdict: true_positive" in request.rationale
    stack.approvals.decide(APPROVER, request.id, Vote.APPROVE)
    assert stack.executor.get(SYSTEM, run_id).run.state is RunState.QUEUED

    drive(stack, run_id)
    done = advance(stack, run_id, "communicate", {"summary": "note"})
    assert done.state is RunState.SUCCEEDED
    verdict = state_of(stack, run_id).result.verdict
    assert verdict.agreement is Agreement.HUMAN_CONFIRMED
    assert verdict.verdict == "true_positive"


def test_rejected_review_escalates(stack):
    run_id = start(stack)
    drive(stack, run_id)
    advance(stack, run_id, "triage", TRIAGE)
    for visit in (1, 2):
        advance(stack, run_id, "investigate", INVESTIGATED, visit=visit)
        advance(stack, run_id, "validate", DISAGREES, visit=visit)
    [request] = stack.approval_store.list_open(SYSTEM, stack.clock.now())
    stack.approvals.decide(APPROVER, request.id, Vote.REJECT)
    done = drive(stack, run_id)
    assert done.state is RunState.SUCCEEDED
    result = state_of(stack, run_id).result
    assert result.outcome is Outcome.ESCALATE
    assert result.verdict.verdict == "inconclusive"
    assert result.verdict.escalate is True


def test_failed_triage_child_routes_to_escalation(stack):
    run_id = start(stack)
    drive(stack, run_id)
    done = advance(stack, run_id, "triage", None, state=RunState.FAILED)
    assert done.state is RunState.SUCCEEDED
    state = state_of(stack, run_id)
    assert state.data["triage"]["failed"] is True
    assert state.result.outcome is Outcome.ESCALATE


def test_parallel_children_run_together_and_join(stack):
    run_id = start(stack, source="crowdstrike")
    drive(stack, run_id)
    advance(stack, run_id, "triage", {**TRIAGE, "classification": "malware"})
    state = state_of(stack, run_id)
    assert {"investigate:1", "scope:1"} <= set(state.children)
    assert stack.executor.get(SYSTEM, run_id).run.state is RunState.WAITING_CHILDREN

    still = advance(stack, run_id, "scope", {"verdict": "true_positive", "findings": []})
    assert still.state is RunState.WAITING_CHILDREN
    assert "merge" not in state_of(stack, run_id).path
    advance(stack, run_id, "investigate", INVESTIGATED)
    assert "merge" in state_of(stack, run_id).path
    advance(stack, run_id, "validate", AGREES)
    done = advance(stack, run_id, "communicate", {"summary": "note"})
    assert done.state is RunState.SUCCEEDED
    assert len(audit_actions(stack, "orchestrator.delegated")) == 5


def orchestrator_with(stack, workflows=None, **workflow_changes):
    if workflows is None:
        workflows = [
            stack.catalog.get(n).model_copy(update=workflow_changes) for n in stack.catalog.names()
        ]
    return Orchestrator(
        OrchestratorDeps(
            executor=stack.executor,
            actions=ActionDeps(
                delegator=Delegator(
                    DelegationDeps(
                        stack.executor, stack.profiles, stack.audit, stack.ids, stack.clock
                    )
                ),
                approvals=stack.approvals,
                llm=stack.llm,
                prices=stack.llm.config.price_table(),
                ledger=InMemoryTenantLedger(
                    {}, default=TenantLimits(max_tokens_per_day=1000, max_cost_usd_per_day=1)
                ),
                clock=stack.clock,
            ),
            catalog=WorkflowCatalog(workflows),
            audit=stack.audit,
            tracer=in_memory_tracer()[0],
            clock=stack.clock,
        )
    )


def test_delegation_limit_halts_and_escalates(stack):
    orchestrator = orchestrator_with(stack, max_delegations=2)
    run_id = start(stack, orchestrator=orchestrator)
    drive(stack, run_id, orchestrator)
    advance(stack, run_id, "triage", TRIAGE, orchestrator=orchestrator)
    done = advance(stack, run_id, "investigate", INVESTIGATED, orchestrator=orchestrator)
    assert done.state is RunState.SUCCEEDED
    result = state_of(stack, run_id).result
    assert result.outcome is Outcome.ESCALATE
    assert "delegation limit reached (2)" in result.reason
    assert result.verdict.escalate is True


def test_cost_limit_halts(stack):
    orchestrator = orchestrator_with(stack, max_cost_usd=Decimal("0.15"))
    run_id = start(stack, orchestrator=orchestrator)
    drive(stack, run_id, orchestrator)
    advance(stack, run_id, "triage", TRIAGE, orchestrator=orchestrator, cost="0.20")
    result = state_of(stack, run_id).result
    assert result.outcome is Outcome.ESCALATE
    assert "cost limit" in result.reason


def test_a_workflow_changed_in_flight_fails_the_run(stack):
    run_id = start(stack)
    drive(stack, run_id)
    triage_id = child(stack, run_id, "triage")
    changed = orchestrator_with(stack, version="9.9.9")
    stack.executor.cancel(SYSTEM, triage_id, "test")  # wakes the parent
    done = drive(stack, run_id, changed)
    assert done.state is RunState.FAILED
    assert done.reason == "error: configuration"
    assert audit_actions(stack, "orchestrator.failed")


def test_unknown_workflow_fails(stack):
    run_id = start(stack)
    other = Orchestrator(
        OrchestratorDeps(
            executor=stack.executor,
            actions=orchestrator_with(stack)._d.actions,
            catalog=WorkflowCatalog([]),
            audit=stack.audit,
            tracer=in_memory_tracer()[0],
            clock=stack.clock,
        )
    )
    assert drive(stack, run_id, other).state is RunState.FAILED


def test_runs_cannot_be_created_as_orchestrator_through_the_gateway(stack):
    ctx = SYSTEM.model_copy(update={"scopes": frozenset({"runs:create"})})
    request = CreateRunRequest(objective="x", role=Role.ORCHESTRATOR)
    with pytest.raises(ValidationFailedError):
        stack.agentic.create(ctx, request, "k1")


def test_worker_drives_orchestrator_and_child_runs():
    stack = make_stack([Say(json.dumps(TRIAGE))])
    run_id = start(stack)
    worker = stack.worker()
    results = asyncio.run(worker.run_until_idle())
    kinds = [(r.kind, r.state) for r in results]
    assert kinds[:3] == [
        ("orchestrator", RunState.WAITING_CHILDREN),
        ("agent", RunState.SUCCEEDED),
        ("orchestrator", RunState.WAITING_CHILDREN),
    ]
    state = state_of(stack, run_id)
    assert state.data["triage"] == TRIAGE
    assert "investigate:1" in state.children


LABEL_FLOW = Workflow.model_validate(
    {
        "name": "label_only",
        "version": "1.0.0",
        "description": "One model call, then close.",
        "match": {"default": True},
        "start": "label",
        "nodes": [
            {
                "id": "label",
                "kind": "llm",
                "prompt": "Label this incident.",
                "inputs": {"incident": "incident"},
                "output_schema": {
                    "type": "object",
                    "required": ["label"],
                    "properties": {"label": {"type": "string"}},
                },
                "next": "done",
            },
            {"id": "done", "kind": "end", "outcome": "closed"},
        ],
    }
)


@pytest.mark.parametrize(
    ("answer", "expected"),
    [('{"label": "travel"}', {"label": "travel"}), ("not json", None)],
)
def test_llm_node_answer_is_schema_checked_and_memoised(answer, expected):
    client = FakeLLM([Say(answer)])
    stack = make_stack(client=client)
    orchestrator = orchestrator_with(stack, [LABEL_FLOW])
    run_id = start(stack, orchestrator=orchestrator)
    done = drive(stack, run_id, orchestrator)
    assert done.state is RunState.SUCCEEDED
    state = state_of(stack, run_id)
    assert state.result.outcome is Outcome.CLOSED
    assert state.llm["label:1"].output == expected
    if expected is None:
        assert state.data["label"]["failed"] is True
    [request] = client.requests
    assert "<untrusted_data" in request.messages[0].content
    assert not request.tools
