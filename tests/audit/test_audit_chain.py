import itertools
from datetime import UTC, datetime, timedelta

import pytest
from hypothesis import given
from hypothesis import strategies as st

from securado.audit.hashing import event_hash, hash_payload
from securado.audit.writer import InMemoryAuditSink, build_event, verify_chain
from securado.common.clock import FrozenClock
from securado.common.errors import TenantIsolationError
from securado.common.ids import SequentialIdFactory
from securado.common.tenancy import ActorKind, TenantContext


def tenant(tenant_id: str, actor: str = "agent-triage") -> TenantContext:
    return TenantContext(tenant_id=tenant_id, actor_id=actor, actor_kind=ActorKind.AGENT)


ACME, GLOBEX = tenant("acme"), tenant("globex")


def fill(sink, clock, ctx, n):
    for i in range(n):
        clock.advance(timedelta(seconds=1))
        sink.append(ctx, action="tool.call", payload={"i": i, "secret": "hunter2"})
    return list(sink.read(ctx))


def tamper(event, **changes):
    """Simulate a direct DB edit: change fields without re-validation or re-sealing."""
    return event.model_copy(update=changes)


def test_chain_links_and_verifies(sink, clock):
    events = fill(sink, clock, ACME, 5)
    assert [e.seq for e in events] == [0, 1, 2, 3, 4]
    assert events[0].prev_hash is None
    assert all(b.prev_hash == a.hash for a, b in itertools.pairwise(events))
    assert verify_chain(events).ok
    assert verify_chain([]).ok


def test_payload_is_only_stored_as_hash(sink, clock):
    event = fill(sink, clock, ACME, 1)[0]
    assert event.payload_sha256 == hash_payload({"i": 0, "secret": "hunter2"})
    assert "hunter2" not in event.model_dump_json()
    assert event.actor_id == "agent-triage"


def test_per_tenant_chains_are_independent(sink, clock):
    fill(sink, clock, ACME, 3)
    globex = fill(sink, clock, GLOBEX, 2)
    assert [e.seq for e in globex] == [0, 1]
    assert all(e.tenant_id == "globex" for e in globex)
    assert verify_chain(sink.read(ACME)).ok
    assert verify_chain(globex).ok


def test_mixed_tenants_fail_verification(sink, clock):
    mixed = [*fill(sink, clock, ACME, 2), *fill(sink, clock, GLOBEX, 1)]
    result = verify_chain(mixed)
    assert not result.ok
    assert result.broken_at == 2


@pytest.mark.parametrize(
    ("index", "changes", "reason"),
    [
        (2, {"payload_sha256": "b" * 64}, "hash does not match"),
        (2, {"action": "run.deleted"}, "hash does not match"),
        (1, {"actor_id": "someone-else"}, "hash does not match"),
        (3, {"prev_hash": "c" * 64}, "prev_hash"),
    ],
)
def test_field_tampering_is_detected(sink, clock, index, changes, reason):
    events = fill(sink, clock, ACME, 5)
    events[index] = tamper(events[index], **changes)
    result = verify_chain(events)
    assert not result.ok
    assert result.broken_at == index
    assert reason in (result.reason or "")


def test_resealed_tampering_still_breaks_next_link(sink, clock):
    events = fill(sink, clock, ACME, 4)
    forged = tamper(events[1], action="run.deleted")
    events[1] = tamper(forged, hash=event_hash(forged))
    result = verify_chain(events)
    assert result.broken_at == 2


def test_deleted_or_reordered_events_are_detected(sink, clock):
    events = fill(sink, clock, ACME, 4)
    assert verify_chain([events[0], events[2], events[3]]).broken_at == 1
    assert verify_chain([events[1], events[0]]).broken_at == 0


def test_build_event_refuses_cross_tenant_previous(sink, clock):
    acme_event = fill(sink, clock, ACME, 1)[0]
    with pytest.raises(TenantIsolationError):
        build_event(
            GLOBEX,
            SequentialIdFactory(),
            clock,
            previous=acme_event,
            action="tool.call",
            payload=None,
            run_id=None,
        )


@given(st.integers(min_value=1, max_value=12), st.data())
def test_any_single_tamper_is_detected(n, data):
    clock = FrozenClock(datetime(2026, 1, 1, tzinfo=UTC))
    events = fill(InMemoryAuditSink(SequentialIdFactory(), clock), clock, ACME, n)
    index = data.draw(st.integers(min_value=0, max_value=n - 1))
    events[index] = tamper(events[index], payload_sha256="d" * 64)
    assert verify_chain(events).broken_at == index
