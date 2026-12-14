"""Incident intake: alert on a RiskPulse case -> one orchestrator run, over the API too."""

import asyncio
from datetime import UTC, datetime
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from securado.common.clock import FrozenClock
from securado.common.errors import NotFoundError, PolicyDeniedError, RateLimitedError
from securado.common.ids import SequentialIdFactory
from securado.common.tenancy import ActorKind, TenantContext
from securado.contracts.incident import Severity
from securado.contracts.run import RunState
from securado.contracts.task import Role
from securado.gateways.agentic.api import create_app
from securado.gateways.agentic.auth import StaticTokenAuthenticator, token_digest
from securado.gateways.agentic.service import AgenticQuotas, CreateRunRequest
from securado.gateways.llm.fake import FakeLLM
from securado.harness.tracing import in_memory_tracer
from securado.orchestrator.delegation import ChildStatus
from securado.orchestrator.intake import IncidentIntake
from securado.runtime.local import LocalOptions, build_local_stack

ROOT = Path(__file__).resolve().parents[2]


def caller(*scopes, tenant="acme", kind=ActorKind.SYSTEM):
    return TenantContext(
        tenant_id=tenant, actor_id="riskpulse", actor_kind=kind, scopes=frozenset(scopes)
    )


RISKPULSE = caller("incidents:create", "runs:read", "runs:create")


def make_stack(quotas=None):
    tracer, _ = in_memory_tracer()

    async def sleep(_s):
        return None

    return build_local_stack(
        ROOT,
        client=FakeLLM([]),
        ids=SequentialIdFactory(),
        clock=FrozenClock(datetime(2026, 6, 1, 8, tzinfo=UTC)),
        tracer=tracer,
        sleep=sleep,
        options=LocalOptions(quotas=quotas or AgenticQuotas()),
    )


@pytest.fixture
def stack():
    return make_stack()


def new_case(stack, ctx=RISKPULSE):
    case = stack.riskpulse.create_case(
        ctx, title="Impossible travel: alice", severity=Severity.HIGH, idempotency_key="c1"
    )
    return asyncio.run(case).riskpulse_case_id


def alert(case_id, source="okta", dedupe="travel:alice:1"):
    return IncidentIntake(
        riskpulse_case_id=case_id,
        source=source,
        raw_assertion='{"rule": "Impossible Travel", "user": "alice"}',
        severity=Severity.HIGH,
        entities=({"kind": "user", "value": "alice"},),
        dedupe_key=dedupe,
    )


def receive(stack, body, ctx=RISKPULSE):
    return asyncio.run(stack.intake.receive(ctx, body))


def test_alert_starts_one_orchestrator_run(stack):
    case_id = new_case(stack)
    view = receive(stack, alert(case_id))
    assert view.created is True
    assert view.workflow == "suspicious_login"
    assert view.state is RunState.QUEUED
    assert view.hypotheses == 2
    task = stack.executor.get(RISKPULSE, view.run_id).task
    assert task.role is Role.ORCHESTRATOR
    assert task.incident_id == view.incident_id
    assert task.inputs["case"]["riskpulse_case_id"] == case_id
    assert len(task.inputs["hypotheses"]) == 2
    received = [e for e in stack.audit.read(RISKPULSE) if e.action == "incident.received"]
    assert [e.run_id for e in received] == [view.run_id]


def test_repeated_alert_returns_the_same_run(stack):
    case_id = new_case(stack)
    first = receive(stack, alert(case_id))
    again = receive(stack, alert(case_id))
    assert again.created is False
    assert (again.run_id, again.incident_id) == (first.run_id, first.incident_id)
    other = receive(stack, alert(case_id, dedupe="travel:alice:2"))
    assert other.run_id != first.run_id


def test_endpoint_alerts_route_to_the_malware_workflow(stack):
    view = receive(stack, alert(new_case(stack), source="crowdstrike"))
    assert view.workflow == "malware_edr"


def test_unknown_or_foreign_case_is_refused(stack):
    with pytest.raises(NotFoundError):
        receive(stack, alert("RP-404"))
    globex = caller("incidents:create", tenant="globex")
    with pytest.raises(NotFoundError):
        receive(stack, alert(new_case(stack)), ctx=globex)


def test_scope_and_quota_are_enforced():
    stack = make_stack(AgenticQuotas(max_active_runs=1))
    case_id = new_case(stack)
    with pytest.raises(PolicyDeniedError):
        receive(stack, alert(case_id), ctx=caller("runs:read"))
    receive(stack, alert(case_id))
    with pytest.raises(RateLimitedError):
        receive(stack, alert(case_id, dedupe="travel:alice:2"))


def test_workflow_state_carries_case_and_hypotheses(stack):
    view = receive(stack, alert(new_case(stack)))
    lease = stack.executor.acquire_run(RISKPULSE, view.run_id, "w1")
    asyncio.run(stack.orchestrator.drive(lease))
    progress = stack.intake.orchestration(RISKPULSE, view.run_id)
    assert progress.state is RunState.WAITING_CHILDREN
    [triage] = progress.children
    assert (triage.node, triage.visit, triage.status) == ("triage", 1, ChildStatus.PENDING)
    inputs = stack.executor.get(RISKPULSE, triage.run_id).task.inputs
    assert set(inputs) == {"incident", "case", "hypotheses"}
    assert progress.verdict is None


def test_orchestration_view_only_for_orchestrator_runs(stack):
    run, _ = stack.agentic.create(
        RISKPULSE, CreateRunRequest(objective="x", role=Role.TRIAGE), "k1"
    )
    with pytest.raises(NotFoundError):
        stack.intake.orchestration(RISKPULSE, run.run_id)
    with pytest.raises(PolicyDeniedError):
        stack.intake.orchestration(caller("incidents:create"), run.run_id)


def test_intake_over_http(stack):
    auth = StaticTokenAuthenticator(
        {
            token_digest("t-rp"): RISKPULSE,
            token_digest("t-read"): caller("runs:read"),
            token_digest("t-other"): caller("incidents:create", "runs:read", tenant="globex"),
        }
    )
    client = TestClient(create_app(stack.agentic, auth, intake=stack.intake))
    body = alert(new_case(stack)).model_dump(mode="json")
    rp = {"Authorization": "Bearer t-rp"}

    created = client.post("/v1/incidents", json=body, headers=rp)
    assert created.status_code == 201
    run_id = created.json()["run_id"]
    assert client.post("/v1/incidents", json=body, headers=rp).status_code == 200
    denied = client.post("/v1/incidents", json=body, headers={"Authorization": "Bearer t-read"})
    assert denied.status_code == 403
    bad = client.post("/v1/incidents", json={**body, "riskpulse_case_id": "RP-404"}, headers=rp)
    assert bad.status_code == 404
    assert client.post("/v1/incidents", json={**body, "extra": 1}, headers=rp).status_code == 422

    view = client.get(f"/v1/orchestrations/{run_id}", headers={"Authorization": "Bearer t-read"})
    assert view.status_code == 200
    assert view.json()["workflow"] == "suspicious_login"
    foreign = client.get(
        f"/v1/orchestrations/{run_id}", headers={"Authorization": "Bearer t-other"}
    )
    assert foreign.status_code == 404
