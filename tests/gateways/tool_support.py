"""Builds a real RegistryToolGateway over in-memory stores and scripted adapters."""

import asyncio
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from pathlib import Path

from securado.approvals.gate import ApprovalGate
from securado.approvals.memory import InMemoryActionStore, InMemoryApprovalStore
from securado.audit.writer import InMemoryAuditSink
from securado.common.canonical import sha256_hex
from securado.common.clock import FrozenClock
from securado.common.ids import SequentialIdFactory
from securado.common.tenancy import ActorKind, TenantContext
from securado.contracts.action import ActionRecord, Stamp
from securado.contracts.approval import ApprovalRequest, ApproverDecision, Vote
from securado.contracts.task import Role, Task
from securado.contracts.tool_call import ToolCall
from securado.executor.memory import InMemoryExecutor
from securado.gateways.tool.adapter import AdapterOutput
from securado.gateways.tool.gateway import RegistryToolGateway, ToolGatewayDeps
from securado.gateways.tool.idempotency import InMemoryIdempotencyStore
from securado.gateways.tool.ratelimit import InMemoryRateLimiter
from securado.gateways.tool.registry import load_registry

ROOT = Path(__file__).resolve().parents[2]
REGISTRY = load_registry(ROOT / "configs" / "tools")
ALL_SCOPES = frozenset(s for n in REGISTRY.names() for s in REGISTRY.get(n).required_scopes)
CTX = TenantContext(
    tenant_id="acme", actor_id="agent:w1", actor_kind=ActorKind.AGENT, scopes=ALL_SCOPES
)


@dataclass
class ScriptedAdapter:
    """Returns ``output`` (or raises ``error``) and counts calls."""

    output: object = field(default_factory=dict)
    error: BaseException | None = None
    delay: float = 0.0
    calls: list = field(default_factory=list)

    async def run(self, ctx, call):
        self.calls.append(call)
        if self.delay:
            await asyncio.sleep(self.delay)
        if self.error is not None:
            raise self.error
        return AdapterOutput(output=self.output, summary="ok")


@dataclass
class Rig:
    gateway: RegistryToolGateway
    executor: InMemoryExecutor
    audit: InMemoryAuditSink
    adapters: dict
    lease: object
    clock: FrozenClock
    ids: SequentialIdFactory
    approvals: InMemoryApprovalStore
    actions: InMemoryActionStore


def make_rig(role=Role.INVESTIGATION, adapters=None, registry=REGISTRY, adapters_factory=None):
    clock = FrozenClock(datetime(2026, 6, 1, 12, tzinfo=UTC))
    ids = SequentialIdFactory()
    executor = InMemoryExecutor(ids, clock)
    audit = InMemoryAuditSink(ids, clock)
    if adapters_factory is not None:
        adapters = adapters_factory(clock, ids)
    if adapters is None:
        adapters = {name: ScriptedAdapter() for name in REGISTRY.names()}
    task = Task.new(CTX, ids, clock, objective="investigate", role=role, idempotency_key="k1")
    executor.submit(CTX, task)
    lease = executor.acquire("w1")
    approvals, actions = InMemoryApprovalStore(), InMemoryActionStore()
    deps = ToolGatewayDeps(
        registry=registry,
        adapters=adapters,
        executor=executor,
        idempotency=InMemoryIdempotencyStore(),
        limiter=InMemoryRateLimiter(clock),
        audit=audit,
        clock=clock,
        ids=ids,
        approvals=ApprovalGate(approvals, actions, clock),
    )
    return Rig(
        RegistryToolGateway(deps), executor, audit, adapters, lease, clock, ids, approvals, actions
    )


def make_call(rig, name, args, *, key="k", ctx=CTX, **overrides):
    manifest = REGISTRY.get(name)
    fields = {
        "run_id": rig.lease.run_id,
        "tool_name": name,
        "tool_version": manifest.version,
        "args": args,
        "args_hash": sha256_hex(args),
        "risk_class": manifest.risk_class,
        "idempotency_key": key,
        "fencing_token": rig.lease.fencing_token,
    }
    fields.update(overrides)
    return ToolCall.new(ctx, rig.ids, rig.clock, **fields)


def invoke(rig, call, ctx=CTX):
    return asyncio.run(rig.gateway.invoke(ctx, call))


def grant(rig, name, args, approver="lead-1", registry=REGISTRY):
    """Record an approved action for this run, as a human approver would."""
    manifest = registry.get(name)
    now = rig.clock.now()
    action = rig.actions.record(
        CTX,
        ActionRecord.new(
            CTX,
            rig.ids,
            rig.clock,
            run_id=rig.lease.run_id,
            tool_name=name,
            args_hash=sha256_hex(args),
            risk_class=manifest.risk_class,
            idempotency_key=f"grant:{name}:{sha256_hex(args)}",
            requested=Stamp(actor_id=CTX.actor_id, actor_kind=CTX.actor_kind, at=now),
        ),
    )
    request = rig.approvals.create(
        CTX,
        ApprovalRequest.new(
            CTX,
            rig.ids,
            rig.clock,
            run_id=rig.lease.run_id,
            action_id=action.id,
            requested_by=CTX.actor_id,
            action_summary=name,
            rationale="test",
            risk_class=manifest.risk_class,
            approver_group="soc-l3",
            expires_at=now + timedelta(hours=1),
        ),
    )
    decision = ApproverDecision(approver_id=approver, vote=Vote.APPROVE, decided_at=now)
    rig.approvals.decide(CTX, request.id, decision)
    stamp = Stamp(actor_id=approver, actor_kind=ActorKind.HUMAN, at=now)
    rig.actions.update(CTX, action.evolve(approved=stamp, approval_id=request.id))
    return request.id
