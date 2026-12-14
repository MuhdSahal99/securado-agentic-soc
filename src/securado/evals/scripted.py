"""A scripted model that replays an eval case's reference behaviour (tests and evals).

Each child run of the orchestrator is answered from the script of its workflow
node; the node is found by the child's objective. Placeholders are filled from
the run's own checkpoint (evidence it collected, approvals it got) and its task
inputs (the case id), so citations are real and verifiable. Tool calls still go
through policy, approvals and the Tool Gateway: the script only stands in for
the model.
"""

import json
from collections.abc import Callable
from typing import Any

from pydantic import JsonValue

from securado.common.errors import ConfigurationError
from securado.common.tenancy import ActorKind, TenantContext
from securado.evals.dataset import EvalCase
from securado.gateways.llm.client import LLMRequest, LLMResponse
from securado.gateways.llm.fake import CallTool, FakeLLM, Reply, Say
from securado.harness.state import HarnessState
from securado.runtime.local import LocalStack

EVIDENCE = "$evidence"
CASE_ID = "$case_id"
APPROVALS = "$approvals"


class NodeScriptedLLM:
    """An LLMClient that answers each child run from the script of its workflow node.

    The node is found by the child's objective. Placeholders are filled from
    the run's own checkpoint (evidence it collected, approvals it got) and its
    task inputs (the case id), so citations are real and verifiable.
    """

    def __init__(self, use_case: EvalCase) -> None:
        self.use_case = use_case
        self.stack: LocalStack | None = None
        """Set once the stack exists (the stack needs this client to be built)."""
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

    def _stack(self) -> LocalStack:
        if self.stack is None:
            raise ConfigurationError("NodeScriptedLLM.stack is not set")
        return self.stack

    def _ctx(self, run_id: str) -> TenantContext:
        tenant = self.tenant_of.get(run_id, self.use_case.tenant)
        return TenantContext(tenant_id=tenant, actor_id="test", actor_kind=ActorKind.SYSTEM)

    def _node_of(self, request: LLMRequest) -> str:
        stack = self._stack()
        run_id = str(request.run_id)
        task = stack.executor.get(self._ctx(run_id), run_id).task
        workflow = stack.catalog.get(self.use_case.workflow)
        return next(str(n.id) for n in workflow.nodes if n.objective == task.objective)

    def _step(self, run_id: str, step: dict[str, Any]) -> Callable[[LLMRequest], Say | CallTool]:
        def build(_request: LLMRequest) -> Say | CallTool:
            if "tool" in step:
                args = self._fill(run_id, step.get("args", {}))
                return CallTool(step["tool"], args if isinstance(args, dict) else {})
            return Say(json.dumps(self._fill(run_id, step["answer"])))

        return build

    def _fill(self, run_id: str, value: JsonValue) -> JsonValue:
        if isinstance(value, dict):
            return {k: self._fill(run_id, v) for k, v in value.items()}
        if isinstance(value, list):
            return [self._fill(run_id, v) for v in value]
        if value == CASE_ID:
            case = self._stack().executor.get(self._ctx(run_id), run_id).task.inputs["case"]
            return case["riskpulse_case_id"] if isinstance(case, dict) else None
        if value in (EVIDENCE, APPROVALS):
            return self._collected(run_id, str(value))
        return value

    def _collected(self, run_id: str, kind: str) -> JsonValue:
        """Evidence ids or approval ids this run has so far, from its checkpoint."""
        checkpoint = self._stack().executor.latest_checkpoint(self._ctx(run_id), run_id)
        if checkpoint is None:
            return []
        state = HarnessState.model_validate(checkpoint.payload)
        if kind == EVIDENCE:
            return list(state.evidence_ids)
        return [r.approval_id for s in state.steps for r in s.tool_results if r.approval_id]
