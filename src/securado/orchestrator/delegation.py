"""Delegation: turn an agent node into a bounded child run, and read it back.

Each delegated task is its own run with its role's budget (or a smaller one
from the workflow), ``parent_run_id`` set to the orchestrator's run, and an
idempotency key per node and visit, so a replayed orchestrator step returns
the same child instead of starting a second one. The orchestrator never calls
tools itself (spec section 7); the child runs through the harness.
"""

from collections.abc import Mapping
from dataclasses import dataclass
from decimal import Decimal
from enum import StrEnum
from typing import cast

from pydantic import Field, JsonValue

from securado.audit.writer import AuditSink
from securado.common.clock import Clock
from securado.common.errors import ConfigurationError
from securado.common.ids import IdFactory
from securado.common.tenancy import TenantContext
from securado.contracts.base import Contract, RunId
from securado.contracts.run import RunState
from securado.contracts.task import Role, Task
from securado.executor.interface import DurableExecutor, RunRecord
from securado.harness.context import RoleProfile
from securado.harness.state import HarnessState
from securado.orchestrator.conditions import MISSING, lookup
from securado.orchestrator.workflow import Node


class ChildStatus(StrEnum):
    PENDING = "pending"
    SUCCEEDED = "succeeded"
    FAILED = "failed"


class ChildResult(Contract):
    node_id: str
    run_id: RunId
    status: ChildStatus
    output: JsonValue = None
    """The child's verified JSON output (untrusted model output, schema-checked)."""
    cost_usd: Decimal = Field(default=Decimal(0), ge=0)
    reason: str | None = None


def resolve_inputs(
    paths: Mapping[str, str], state: Mapping[str, JsonValue]
) -> dict[str, JsonValue]:
    """Child inputs from the workflow state; missing paths are left out."""
    resolved: dict[str, JsonValue] = {}
    for name, path in paths.items():
        value = lookup(state, path)
        if value is not MISSING:
            resolved[name] = cast(JsonValue, value)
    return resolved


@dataclass(frozen=True)
class DelegationDeps:
    executor: DurableExecutor
    profiles: Mapping[Role, RoleProfile]
    audit: AuditSink
    ids: IdFactory
    clock: Clock


class Delegator:
    def __init__(self, deps: DelegationDeps) -> None:
        self._d = deps

    def delegate(
        self,
        ctx: TenantContext,
        parent: RunRecord,
        node: Node,
        visit: int,
        inputs: dict[str, JsonValue],
    ) -> RunId:
        """Submit (or find again) the child run for this node and visit."""
        if node.role is None or node.objective is None:
            raise ConfigurationError(f"node {node.id} is not an agent node")
        profile = self._d.profiles.get(node.role)
        if profile is None:
            raise ConfigurationError(f"no profile for role {node.role}")
        task = Task.new(
            ctx,
            self._d.ids,
            self._d.clock,
            objective=node.objective,
            role=node.role,
            inputs=inputs,
            budget=node.budget or profile.budget,
            parent_run_id=parent.run.id,
            incident_id=parent.task.incident_id,
            idempotency_key=f"{parent.run.id}:{node.id}:{visit}",
        )
        run = self._d.executor.submit(ctx, task)
        if run.task_id == task.id:  # a new child, not a replay
            self._d.audit.append(
                ctx,
                action="orchestrator.delegated",
                run_id=parent.run.id,
                payload={"node": node.id, "visit": visit, "role": node.role.value, "child": run.id},
            )
        return run.id

    def result(self, ctx: TenantContext, node_id: str, run_id: str) -> ChildResult:
        record = self._d.executor.get(ctx, run_id)
        run = record.run
        base = {"node_id": node_id, "run_id": run.id, "cost_usd": run.cost_usd}
        if not run.is_terminal:
            return ChildResult(**base, status=ChildStatus.PENDING)
        if run.state is not RunState.SUCCEEDED:
            return ChildResult(**base, status=ChildStatus.FAILED, reason=run.state_reason)
        checkpoint = self._d.executor.latest_checkpoint(ctx, run_id)
        output = None
        if checkpoint is not None:
            output = HarnessState.model_validate(checkpoint.payload).final_output
        if not isinstance(output, dict):
            reason = "child finished without verified output"
            return ChildResult(**base, status=ChildStatus.FAILED, reason=reason)
        return ChildResult(**base, status=ChildStatus.SUCCEEDED, output=output)

    def cancel(self, ctx: TenantContext, run_ids: list[str], reason: str) -> None:
        """Cancel children that are still running (e.g. the orchestrator was cancelled)."""
        for run_id in run_ids:
            if not self._d.executor.get(ctx, run_id).run.is_terminal:
                self._d.executor.cancel(ctx, run_id, reason)
