"""RP360 transport, client and RiskPulseClient adapter (B-601, ADR-0031),
run against the in-memory fake RP360 through the real HTTP code."""

import asyncio
from datetime import UTC, datetime

import httpx2
import pytest

from securado.common.clock import FrozenClock
from securado.common.errors import (
    ConfigurationError,
    NotFoundError,
    PolicyDeniedError,
    TenantIsolationError,
    UpstreamTimeoutError,
    UpstreamUnavailableError,
    ValidationFailedError,
)
from securado.common.settings import Settings
from securado.common.tenancy import ActorKind, TenantContext
from securado.contracts.case import CaseStatus
from securado.contracts.incident import Severity
from securado.riskpulse_client.rp360 import (
    Rp360Client,
    Rp360Config,
    Rp360Http,
    Rp360RiskPulse,
    rp360_client_from_settings,
)
from securado.riskpulse_client.rp360.fake import BASE_URL, FakeIncident, FakeRp360
from securado.riskpulse_client.rp360.http import (
    Rp360IdempotencyConflictError,
    Rp360IllegalTransitionError,
    Rp360VersionConflictError,
)

CTX = TenantContext(tenant_id="securado", actor_id="agent:w1", actor_kind=ActorKind.AGENT)
OTHER = TenantContext(tenant_id="globex", actor_id="agent:w1", actor_kind=ActorKind.AGENT)
CLOCK = FrozenClock(datetime(2026, 12, 14, 10, tzinfo=UTC))


def rig(*incidents, transport=None):
    fake = FakeRp360()
    for inc in incidents or (FakeIncident("SOC-0000001", "Impossible travel for dave"),):
        fake.add(inc)
    client = httpx2.AsyncClient(base_url=BASE_URL, transport=transport or fake.transport())
    rp = Rp360Client(Rp360Http(client), Rp360Config(tenant_id="securado", pipeline_id="securado"))
    return fake, rp


def run(coro):
    return asyncio.run(coro)


# --- reads and tenancy --------------------------------------------------------


def test_reads_incident_through_real_http_code():
    _, rp = rig()
    view = run(rp.incident(CTX, "SOC-0000001"))
    assert view["state"] == "unowned"
    assert view["version"] == 1


def test_other_tenant_is_refused_before_any_call():
    fake, rp = rig()
    with pytest.raises(TenantIsolationError):
        run(rp.incident(OTHER, "SOC-0000001"))
    assert fake.calls == []


@pytest.mark.parametrize("bad", ["../admin/flags", "SOC-1/../../x", "", "a b", "x" * 200])
def test_ids_are_checked_before_they_reach_a_url(bad):
    fake, rp = rig()
    with pytest.raises(ValidationFailedError):
        run(rp.incident(CTX, bad))
    assert fake.calls == []


def test_entity_type_is_checked():
    _, rp = rig()
    with pytest.raises(ValidationFailedError):
        run(rp.entity_context(CTX, "Device/../x", "g1"))


def test_missing_incident_is_not_found():
    _, rp = rig()
    with pytest.raises(NotFoundError):
        run(rp.incident(CTX, "SOC-9999999"))


def test_queue_lists_open_unowned():
    done = FakeIncident("SOC-0000002", "old", state="resolved")
    _, rp = rig(FakeIncident("SOC-0000001", "new"), done)
    ids = [row["id"] for row in run(rp.queue(CTX))["items"]]
    assert ids == ["SOC-0000001"]


# --- commands ----------------------------------------------------------------


def test_command_sends_version_and_key_and_replays():
    fake, rp = rig()
    first = run(rp.command(CTX, "SOC-0000001", "claim", {"kind": "self"}, idempotency_key="k1"))
    assert first["incident"]["state"] == "accepted"
    assert first["replayed"] is False
    key = "k1:v1"
    assert key in fake.idempotency


def test_command_rereads_after_version_conflict():
    fake, rp = rig()
    original = rp.http.write
    bumped = {"done": False}

    async def racing_write(method, path, body, *, idempotency_key, params=None):
        if not bumped["done"]:
            bumped["done"] = True
            fake.incidents["SOC-0000001"].version += 1  # someone else edited it
        return await original(method, path, body, idempotency_key=idempotency_key, params=params)

    object.__setattr__(rp.http, "write", racing_write)
    out = run(rp.command(CTX, "SOC-0000001", "note", {"text": "hello"}, idempotency_key="k2"))
    assert out["incident"]["version"] == 3


def test_version_conflict_gives_up_after_bounded_retries():
    fake, rp = rig()
    original = rp.http.write

    async def always_stale(method, path, body, *, idempotency_key, params=None):
        fake.incidents["SOC-0000001"].version += 1
        return await original(method, path, body, idempotency_key=idempotency_key, params=params)

    object.__setattr__(rp.http, "write", always_stale)
    with pytest.raises(Rp360VersionConflictError):
        run(rp.command(CTX, "SOC-0000001", "note", {"text": "x"}, idempotency_key="k3"))


def test_commands_disabled_is_a_configuration_error():
    fake, rp = rig()
    fake.commands_enabled = False
    with pytest.raises(ConfigurationError, match="commands_disabled"):
        run(rp.command(CTX, "SOC-0000001", "claim", {"kind": "self"}, idempotency_key="k4"))


def test_illegal_transition_carries_allowed_actions():
    _, rp = rig()
    with pytest.raises(Rp360IllegalTransitionError) as info:
        run(rp.command(CTX, "SOC-0000001", "start", {}, idempotency_key="k5"))
    assert "claim" in info.value.details["allowed"]


def test_not_assignee_is_a_policy_denial():
    inc = FakeIncident("SOC-0000001", "x", state="accepted", assignee="someone")
    _, rp = rig(inc)
    with pytest.raises(PolicyDeniedError):
        run(rp.command(CTX, "SOC-0000001", "start", {}, idempotency_key="k6"))


def test_reused_key_with_other_body_is_a_conflict():
    _, rp = rig()
    body = {"text": "a", "expected_version": 1}
    run(rp.http.write("POST", "/soc/incidents/SOC-0000001/note", body, idempotency_key="same"))
    with pytest.raises(Rp360IdempotencyConflictError):
        run(
            rp.http.write(
                "POST",
                "/soc/incidents/SOC-0000001/note",
                {"text": "b", "expected_version": 2},
                idempotency_key="same",
            )
        )


# --- transport failures -------------------------------------------------------


def test_server_error_is_retryable_unavailable():
    fake, rp = rig()
    fake.fail_next.append(502)
    with pytest.raises(UpstreamUnavailableError):
        run(rp.incident(CTX, "SOC-0000001"))


def test_bundle_feature_missing_is_terminal():
    fake, rp = rig()
    fake.fail_next.append(501)
    with pytest.raises(ConfigurationError):
        run(rp.incident(CTX, "SOC-0000001"))


def test_timeout_and_unreachable():
    def timeout(request):
        raise httpx2.ReadTimeout("slow", request=request)

    def refused(request):
        raise httpx2.ConnectError("down", request=request)

    _, rp = rig(transport=httpx2.MockTransport(timeout))
    with pytest.raises(UpstreamTimeoutError):
        run(rp.incident(CTX, "SOC-0000001"))
    _, rp = rig(transport=httpx2.MockTransport(refused))
    with pytest.raises(UpstreamUnavailableError):
        run(rp.incident(CTX, "SOC-0000001"))


def test_oversized_response_is_refused():
    def huge(_request):
        return httpx2.Response(200, content=b"x" * 2_100_000)

    _, rp = rig(transport=httpx2.MockTransport(huge))
    with pytest.raises(UpstreamUnavailableError, match="too large"):
        run(rp.incident(CTX, "SOC-0000001"))


# --- RiskPulseClient adapter ---------------------------------------------------


def test_case_view_maps_rp360_fields():
    inc = FakeIncident("SOC-0000001", "Malware on ws-117", severity="High")
    _, rp = rig(inc)
    case = run(Rp360RiskPulse(rp, CLOCK).get_case(CTX, "SOC-0000001"))
    assert case.riskpulse_case_id == "SOC-0000001"
    assert case.severity is Severity.HIGH
    assert case.status is CaseStatus.OPEN


def test_notes_round_trip_as_workflow_events():
    _, rp = rig()
    riskpulse = Rp360RiskPulse(rp, CLOCK)
    note = run(riskpulse.add_note(CTX, "SOC-0000001", text="Agent finding", idempotency_key="n1"))
    assert note.text == "Agent finding"
    notes = run(riskpulse.list_notes(CTX, "SOC-0000001"))
    assert [n.text for n in notes] == ["Agent finding"]


def test_long_note_is_clipped_to_rp360_limit():
    fake, rp = rig()
    run(
        Rp360RiskPulse(rp, CLOCK).add_note(
            CTX, "SOC-0000001", text="y" * 9000, idempotency_key="n2"
        )
    )
    assert len(fake.incidents["SOC-0000001"].events[-1]["payload"]["text"]) == 4000


def test_cases_are_never_created_by_the_agent_layer():
    _, rp = rig()
    with pytest.raises(ConfigurationError):
        run(
            Rp360RiskPulse(rp, CLOCK).create_case(
                CTX, title="t", severity=Severity.LOW, idempotency_key="c"
            )
        )


def test_client_built_from_settings():
    s = Settings(riskpulse_mode="real", riskpulse_base_url="http://127.0.0.1:8080/rp360/api/v1")
    client = rp360_client_from_settings(s)
    assert client.config.pipeline_id == "securado"
    with pytest.raises(ConfigurationError):
        rp360_client_from_settings(Settings())
