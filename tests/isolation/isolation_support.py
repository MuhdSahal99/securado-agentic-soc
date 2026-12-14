"""Two tenants on one stack: acme does real work, globex tries to reach it.

`build_world` runs a full acme scenario through the public surfaces (HTTP
API, harness, approvals, Tool Gateway, intake) so every store holds acme
records: a finished run with checkpoints, an approval, an executed action,
audit events, a RiskPulse case with a note, and an orchestration run.
"""

import asyncio
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path

from fastapi.testclient import TestClient

from securado.common.clock import Clock, FrozenClock
from securado.common.ids import IdFactory, SequentialIdFactory
from securado.common.tenancy import ActorKind, TenantContext
from securado.contracts.approval import Vote
from securado.contracts.incident import Severity
from securado.contracts.run import RunState
from securado.gateways.agentic.api import create_app
from securado.gateways.agentic.auth import StaticTokenAuthenticator, token_digest
from securado.gateways.llm.fake import CallTool, FakeLLM, Reply, Say
from securado.harness.tracing import in_memory_tracer
from securado.orchestrator.intake import IncidentIntake
from securado.runtime.local import LocalOptions, LocalStack, build_local_stack

ROOT = Path(__file__).resolve().parents[2]
ISOLATE = {"host": "ws-042", "reason": "Beacon to known C2"}
APPROVER = ("approvals:read", "approvals:decide", "approver:soc-l3")
ANALYST_SCOPES = ("runs:create", "runs:read", "approvals:read", "incidents:create")


def person(tenant: str, name: str, *scopes: str) -> TenantContext:
    return TenantContext(
        tenant_id=tenant, actor_id=name, actor_kind=ActorKind.HUMAN, scopes=frozenset(scopes)
    )


ACME = person("acme", "analyst-1", *ANALYST_SCOPES)
ACME_LEADS = (person("acme", "lead-1", *APPROVER), person("acme", "lead-2", *APPROVER))
GLOBEX = person("globex", "intruder", *ANALYST_SCOPES, *APPROVER, "runs:cancel")
TOKENS = {"t-acme": ACME, "t-globex": GLOBEX}

OptionsFactory = Callable[[IdFactory, Clock], LocalOptions]


@dataclass(frozen=True)
class AcmeIds:
    run_id: str
    approval_id: str
    action_id: str
    case_id: str
    orchestration_id: str


@dataclass(frozen=True)
class World:
    stack: LocalStack
    http: TestClient
    acme: AcmeIds

    def call(self, method: str, path: str, token: str, body: object = None, key: str = "k1"):
        headers = {"Authorization": f"Bearer {token}", "Idempotency-Key": key}
        kwargs = {"json": body} if body is not None else {}
        return getattr(self.http, method)(path, headers=headers, **kwargs)


def _cite(request):
    return Say(f"Contained ws-042. Evidence: {request.messages[-1].content[:40]}")


def build_world(options: OptionsFactory | None = None, ids: IdFactory | None = None) -> World:
    clock = FrozenClock(datetime(2026, 6, 1, 8, tzinfo=UTC))
    ids = ids or SequentialIdFactory()
    tracer, _ = in_memory_tracer()

    async def sleep(_s: float) -> None:
        return None

    llm = FakeLLM(
        [
            CallTool("evidence.query", {"query": "beacons from ws-042"}),
            CallTool("response.isolate_host", ISOLATE),
            Reply(_cite),
        ]
    )
    stack = build_local_stack(
        ROOT,
        client=llm,
        ids=ids,
        clock=clock,
        tracer=tracer,
        sleep=sleep,
        options=options(ids, clock) if options else None,
    )
    auth = StaticTokenAuthenticator({token_digest(t): c for t, c in TOKENS.items()})
    app = create_app(stack.agentic, auth, sleep, approvals=stack.approvals, intake=stack.intake)
    world = World(stack, TestClient(app), AcmeIds("", "", "", "", ""))
    return World(stack, world.http, _acme_scenario(world))


def _acme_scenario(world: World) -> AcmeIds:
    stack = world.stack
    case = asyncio.run(
        stack.riskpulse.create_case(
            ACME, title="Beaconing from ws-042", severity=Severity.HIGH, idempotency_key="c1"
        )
    )
    asyncio.run(
        stack.riskpulse.add_note(
            ACME, case.riskpulse_case_id, text="Opened by acme", idempotency_key="n1"
        )
    )
    body = {"objective": "Contain ws-042", "role": "investigation"}
    run_id = world.call("post", "/v1/runs", "t-acme", body).json()["run_id"]
    asyncio.run(stack.harness.run_once("w1"))
    [approval] = stack.approvals.list_open(ACME)
    for lead in ACME_LEADS:
        if stack.approvals.status(ACME, approval.id).value == "pending":
            stack.approvals.decide(lead, approval.id, Vote.APPROVE)
    asyncio.run(stack.harness.run_once("w1"))
    assert stack.executor.get(ACME, run_id).run.state is RunState.SUCCEEDED
    [action] = stack.action_store.for_run(ACME, run_id)
    intake = IncidentIntake.model_validate(
        {
            "riskpulse_case_id": case.riskpulse_case_id,
            "source": "edr",
            "raw_assertion": "Beacon from ws-042",
            "severity": "high",
            "entities": [{"kind": "host", "value": "ws-042"}],
            "dedupe_key": "alert-1",
        }
    )
    view = asyncio.run(stack.intake.receive(ACME, intake))
    return AcmeIds(run_id, approval.id, action.id, case.riskpulse_case_id, view.run_id)
