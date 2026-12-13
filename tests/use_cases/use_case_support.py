"""Load the use-case fixtures in fixtures/use_cases/ (spec section 10)."""

import asyncio
import json
from collections.abc import Callable
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import yaml
from pydantic import BaseModel, ConfigDict

from securado.common.clock import FrozenClock
from securado.common.ids import IdFactory, SequentialIdFactory
from securado.common.tenancy import ActorKind, TenantContext
from securado.contracts.incident import Severity
from securado.gateways.llm.client import LLMRequest, LLMResponse
from securado.gateways.llm.fake import CallTool, FakeLLM, Reply, Say
from securado.harness.state import HarnessState
from securado.harness.tracing import in_memory_tracer
from securado.orchestrator.intake import IncidentIntake
from securado.runtime.local import LocalOptions, build_local_stack

ROOT = Path(__file__).resolve().parents[2]
USE_CASES = ROOT / "fixtures" / "use_cases"


class UseCase(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    name: str
    tenant: str
    workflow: str
    case: dict[str, Any]
    incident: dict[str, Any]
    expected: dict[str, Any]
    approvals: list[dict[str, Any]] = []
    script: dict[str, list[dict[str, Any]]] = {}


def load_use_case(name: str) -> UseCase:
    return UseCase.model_validate(yaml.safe_load((USE_CASES / f"{name}.yaml").read_text()))


def all_use_cases() -> list[UseCase]:
    return [load_use_case(p.stem) for p in sorted(USE_CASES.glob("*.yaml"))]


# --- scripted model per workflow node -------------------------------------


EVIDENCE = "$evidence"
CASE_ID = "$case_id"
APPROVALS = "$approvals"


class NodeScriptedLLM:
    """An LLMClient that answers each child run from the script of its workflow node.

    The node is found by the child's objective. Placeholders are filled from
    the run's own checkpoint (evidence it collected, approvals it got) and its
    task inputs (the case id), so citations are real and verifiable.
    """

    def __init__(self, use_case: UseCase) -> None:
        self.use_case = use_case
        self.stack: Any = None
        self.by_run: dict[str, FakeLLM] = {}
        self.nodes_seen: dict[str, str] = {}
        self.requests: list[LLMRequest] = []
        self.tenant_of: dict[str, str] = {}

    async def complete(self, request: LLMRequest) -> LLMResponse:
        self.requests.append(request)
        run_id = str(request.run_id)
        self.tenant_of[run_id] = request.tenant_id
        if run_id not in self.by_run:
            node = self._node_of(request)
            self.nodes_seen[run_id] = node
            steps = [Reply(self._step(run_id, s)) for s in self.use_case.script[node]]
            self.by_run[run_id] = FakeLLM(steps)
        return await self.by_run[run_id].complete(request)

    def _ctx(self, run_id: str) -> TenantContext:
        tenant = self.tenant_of.get(run_id, self.use_case.tenant)
        return TenantContext(tenant_id=tenant, actor_id="test", actor_kind=ActorKind.SYSTEM)

    def _node_of(self, request: LLMRequest) -> str:
        task = self.stack.executor.get(self._ctx(str(request.run_id)), request.run_id).task
        workflow = self.stack.catalog.get(self.use_case.workflow)
        return next(n.id for n in workflow.nodes if n.objective == task.objective)

    def _step(self, run_id: str, step: dict[str, Any]) -> Any:
        def build(_request: LLMRequest) -> Say | CallTool:
            if "tool" in step:
                return CallTool(step["tool"], self._fill(run_id, step.get("args", {})))
            return Say(json.dumps(self._fill(run_id, step["answer"])))

        return build

    def _fill(self, run_id: str, value: Any) -> Any:
        if isinstance(value, dict):
            return {k: self._fill(run_id, v) for k, v in value.items()}
        if isinstance(value, list):
            return [self._fill(run_id, v) for v in value]
        if value == CASE_ID:
            task = self.stack.executor.get(self._ctx(run_id), run_id).task
            return task.inputs["case"]["riskpulse_case_id"]
        if value in (EVIDENCE, APPROVALS):
            checkpoint = self.stack.executor.latest_checkpoint(self._ctx(run_id), run_id)
            state = HarnessState.model_validate(checkpoint.payload)
            if value == EVIDENCE:
                return list(state.evidence_ids)
            return [r.approval_id for s in state.steps for r in s.tool_results if r.approval_id]
        return value


def use_case_stack(
    use_case: UseCase,
    make_options: Callable[[Any, Any], LocalOptions] | None = None,
    ids: IdFactory | None = None,
    wrap_client: Callable[[Any], Any] | None = None,
) -> Any:
    """The local stack with a node-scripted model. ``make_options(ids, clock)``
    can swap in other stores (e.g. Postgres); ``wrap_client`` can put a
    fault-injecting client in front of the scripted model (drills)."""
    tracer, _ = in_memory_tracer()
    ids = ids or SequentialIdFactory()
    clock = FrozenClock(datetime(2026, 6, 1, 9, tzinfo=UTC))

    async def sleep(_s: float) -> None:
        return None

    client = NodeScriptedLLM(use_case)
    stack = build_local_stack(
        ROOT,
        client=wrap_client(client) if wrap_client else client,
        ids=ids,
        clock=clock,
        tracer=tracer,
        sleep=sleep,
        options=make_options(ids, clock) if make_options else None,
    )
    client.stack = stack
    return stack, client


def open_case(stack: Any, ctx: TenantContext, use_case: UseCase) -> str:
    case = stack.riskpulse.create_case(
        ctx,
        title=use_case.case["title"],
        severity=Severity(use_case.case["severity"]),
        idempotency_key=f"case:{use_case.name}",
    )
    return str(asyncio.run(case).riskpulse_case_id)


def intake_body(use_case: UseCase, case_id: str) -> IncidentIntake:
    return IncidentIntake.model_validate({**use_case.incident, "riskpulse_case_id": case_id})
