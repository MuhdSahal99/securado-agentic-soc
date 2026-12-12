"""AuditSink protocol, in-memory sink and chain verification."""

import threading
from collections.abc import Sequence
from dataclasses import dataclass
from typing import Protocol

from pydantic import JsonValue

from securado.audit.hashing import GENESIS_PLACEHOLDER, event_hash, hash_payload, seal
from securado.common.clock import Clock
from securado.common.ids import IdFactory
from securado.common.tenancy import TenantContext
from securado.contracts.audit import AuditEvent


class AuditSink(Protocol):
    def append(
        self,
        ctx: TenantContext,
        *,
        action: str,
        payload: JsonValue,
        run_id: str | None = None,
    ) -> AuditEvent: ...

    def read(self, ctx: TenantContext) -> Sequence[AuditEvent]:
        """All events of ``ctx``'s tenant, in seq order. Never another tenant's."""
        ...


def build_event(
    ctx: TenantContext,
    ids: IdFactory,
    clock: Clock,
    *,
    previous: AuditEvent | None,
    action: str,
    payload: JsonValue,
    run_id: str | None,
) -> AuditEvent:
    """Create the next sealed event in ``ctx``'s chain after ``previous``."""
    if previous is not None:
        ctx.require_tenant(previous.tenant_id)
    draft = AuditEvent.new(
        ctx,
        ids,
        clock,
        seq=0 if previous is None else previous.seq + 1,
        prev_hash=None if previous is None else previous.hash,
        actor_id=ctx.actor_id,
        actor_kind=ctx.actor_kind,
        run_id=run_id,
        action=action,
        payload_sha256=hash_payload(payload),
        hash=GENESIS_PLACEHOLDER,
    )
    return seal(draft)


@dataclass(frozen=True)
class ChainVerification:
    ok: bool
    checked: int
    broken_at: int | None = None
    reason: str | None = None


def verify_chain(events: Sequence[AuditEvent]) -> ChainVerification:
    """Check one tenant's chain: genesis, contiguous seq, links and hashes."""
    for index, event in enumerate(events):
        problem = _link_problem(events, index, event)
        if problem:
            return ChainVerification(ok=False, checked=index, broken_at=index, reason=problem)
    return ChainVerification(ok=True, checked=len(events))


def _link_problem(events: Sequence[AuditEvent], index: int, event: AuditEvent) -> str | None:
    if event.tenant_id != events[0].tenant_id:
        return "event from another tenant in chain"
    if event.seq != index:
        return f"expected seq {index}, found {event.seq}"
    expected_prev = None if index == 0 else events[index - 1].hash
    if event.prev_hash != expected_prev:
        return "prev_hash does not match previous event"
    if event.hash != event_hash(event):
        return "hash does not match event contents"
    return None


class InMemoryAuditSink:
    """Test and dev sink. Per-tenant chains; append is serialized by a lock."""

    def __init__(self, ids: IdFactory, clock: Clock) -> None:
        self._ids = ids
        self._clock = clock
        self._chains: dict[str, list[AuditEvent]] = {}
        self._lock = threading.Lock()

    def append(
        self,
        ctx: TenantContext,
        *,
        action: str,
        payload: JsonValue,
        run_id: str | None = None,
    ) -> AuditEvent:
        with self._lock:
            chain = self._chains.setdefault(ctx.tenant_id, [])
            event = build_event(
                ctx,
                self._ids,
                self._clock,
                previous=chain[-1] if chain else None,
                action=action,
                payload=payload,
                run_id=run_id,
            )
            chain.append(event)
            return event

    def read(self, ctx: TenantContext) -> Sequence[AuditEvent]:
        with self._lock:
            return tuple(self._chains.get(ctx.tenant_id, ()))
