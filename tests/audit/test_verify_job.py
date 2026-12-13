"""The audit verify job: incremental checks, full checks, alerts per tenant (ADR-0029)."""

from datetime import timedelta

import pytest

from securado.audit.verify_job import (
    ChainVerifier,
    InMemoryAnchorStore,
    LogAlertSink,
    VerifyDeps,
    any_broken,
)
from securado.audit.writer import ChainAnchor, verify_chain
from securado.common.tenancy import ActorKind, TenantContext


def tenant(tenant_id: str) -> TenantContext:
    return TenantContext(tenant_id=tenant_id, actor_id="agent", actor_kind=ActorKind.AGENT)


ACME, GLOBEX = tenant("acme"), tenant("globex")


def fill(sink, clock, ctx, n, start=0):
    for i in range(start, start + n):
        clock.advance(timedelta(seconds=1))
        sink.append(ctx, action="tool.call", payload={"i": i})


@pytest.fixture
def job(sink, clock):
    alerts = LogAlertSink()
    return ChainVerifier(VerifyDeps(sink, InMemoryAnchorStore(), alerts, clock)), alerts


def tamper(sink, ctx, seq, **changes):
    """Edit a stored event in place, as a direct database write would."""
    chain = sink._chains[ctx.tenant_id]
    chain[seq] = chain[seq].model_copy(update=changes)


def test_first_run_checks_everything_then_only_new_events(job, sink, clock):
    verifier, alerts = job
    fill(sink, clock, ACME, 5)
    fill(sink, clock, GLOBEX, 2)
    first = verifier.run_once()
    assert [(r.tenant_id, r.ok, r.checked) for r in first] == [
        ("acme", True, 5),
        ("globex", True, 2),
    ]
    fill(sink, clock, ACME, 3, start=5)
    second = {r.tenant_id: r for r in verifier.run_once()}
    assert second["acme"].checked == 4  # the anchor event plus three new ones
    assert second["globex"].checked == 1  # just the anchor
    assert alerts.raised == []


def test_a_changed_event_after_the_anchor_alerts_for_that_tenant_only(job, sink, clock):
    verifier, alerts = job
    fill(sink, clock, ACME, 3)
    fill(sink, clock, GLOBEX, 3)
    verifier.run_once()
    fill(sink, clock, ACME, 2, start=3)
    tamper(sink, ACME, 4, action="run.finished")
    results = {r.tenant_id: r for r in verifier.run_once()}
    assert not results["acme"].ok and results["acme"].broken_at == 4
    assert results["globex"].ok
    assert alerts.raised == [("acme", 4, "hash does not match event contents")]
    # The anchor did not move, so the alert repeats until someone acts.
    assert not {r.tenant_id: r for r in verifier.run_once()}["acme"].ok
    assert len(alerts.raised) == 2


def test_a_changed_anchor_event_is_caught(job, sink, clock):
    verifier, _ = job
    fill(sink, clock, ACME, 3)
    verifier.run_once()
    tamper(sink, ACME, 2, action="run.finished")
    [result] = verifier.run_once()
    assert result.reason == "a verified event was changed"


def test_deleted_events_are_caught(job, sink, clock):
    verifier, _ = job
    fill(sink, clock, ACME, 4)
    verifier.run_once()
    del sink._chains["acme"][2:]
    [result] = verifier.run_once()
    assert result.reason == "verified events are missing"


def test_old_tampering_needs_a_full_run(job, sink, clock):
    verifier, _ = job
    fill(sink, clock, ACME, 5)
    verifier.run_once()
    tamper(sink, ACME, 1, action="run.finished")
    assert verifier.run_once()[0].ok  # incremental runs trust what was accepted
    [full] = verifier.run_once(full=True)
    assert not full.ok and full.broken_at == 1
    assert any_broken([full])


def test_verify_chain_with_an_anchor_requires_the_anchor_first(sink, clock):
    fill(sink, clock, ACME, 3)
    events = sink.read(ACME)
    anchor = ChainAnchor(events[1].seq, events[1].hash)
    assert verify_chain(events[1:], anchor).ok
    assert not verify_chain(events[2:], anchor).ok
