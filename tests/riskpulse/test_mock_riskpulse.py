import asyncio
import json
from datetime import UTC, datetime
from pathlib import Path

import pytest

from securado.common.clock import FrozenClock
from securado.common.errors import NotFoundError, UpstreamTimeoutError, ValidationFailedError
from securado.common.ids import SequentialIdFactory
from securado.common.tenancy import ActorKind, TenantContext
from securado.contracts.case import CaseStatus
from securado.contracts.incident import Incident, Severity
from securado.riskpulse_client.interface import RiskPulseClient
from securado.riskpulse_client.mock import MockRiskPulse

FIXTURE = Path(__file__).parents[2] / "fixtures" / "incidents" / "impossible_travel.json"
ACME = TenantContext(tenant_id="acme", actor_id="agent-comm", actor_kind=ActorKind.AGENT)
GLOBEX = TenantContext(tenant_id="globex", actor_id="agent-comm", actor_kind=ActorKind.AGENT)


def run(coro):
    return asyncio.run(coro)


@pytest.fixture
def clock():
    return FrozenClock(datetime(2026, 1, 14, 7, tzinfo=UTC))


@pytest.fixture
def rp(clock) -> RiskPulseClient:
    return MockRiskPulse(clock)


def new_case(rp, ctx=ACME, key="k1", title="Impossible travel"):
    return run(rp.create_case(ctx, title=title, severity=Severity.HIGH, idempotency_key=key))


def test_create_and_get(rp):
    case = new_case(rp)
    assert case.status is CaseStatus.OPEN
    assert run(rp.get_case(ACME, case.riskpulse_case_id)) == case


def test_create_is_idempotent_and_detects_key_reuse(rp):
    assert new_case(rp) == new_case(rp)
    with pytest.raises(ValidationFailedError, match="idempotency"):
        new_case(rp, title="Different")


def test_other_tenant_sees_not_found(rp):
    case = new_case(rp)
    with pytest.raises(NotFoundError):
        run(rp.get_case(GLOBEX, case.riskpulse_case_id))
    with pytest.raises(NotFoundError):
        run(rp.add_note(GLOBEX, case.riskpulse_case_id, text="x", idempotency_key="n"))
    assert new_case(rp, ctx=GLOBEX).riskpulse_case_id != case.riskpulse_case_id


def test_notes_are_idempotent_and_update_case(rp):
    case = new_case(rp)
    cid = case.riskpulse_case_id
    first = run(rp.add_note(ACME, cid, text="Checked VPN logs", idempotency_key="n1"))
    again = run(rp.add_note(ACME, cid, text="Checked VPN logs", idempotency_key="n1"))
    assert first == again
    assert first.author == "agent-comm"
    assert run(rp.list_notes(ACME, cid)) == [first]
    assert run(rp.get_case(ACME, cid)).note_count == 1


def test_failure_injection(rp):
    rp.fail_next(UpstreamTimeoutError("riskpulse slow"))
    with pytest.raises(UpstreamTimeoutError):
        new_case(rp)
    assert new_case(rp).riskpulse_case_id


def test_impossible_travel_fixture_is_a_valid_incident(clock):
    data = json.loads(FIXTURE.read_text())
    incident = Incident.new(ACME, SequentialIdFactory(), clock, **data)
    assert incident.severity is Severity.HIGH
    assert incident.raw_assertion == data["raw_assertion"]
    assert json.loads(incident.raw_assertion)["minutes_between"] == 21
    assert {e.kind for e in incident.entities} == {"user", "ip", "host"}
