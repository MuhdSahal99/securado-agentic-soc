"""Every manifest tool, through the real RegistryToolGateway, backed by mocks."""

import asyncio

import pytest
from tool_support import CTX, REGISTRY, ROOT, grant, invoke, make_call, make_rig

from securado.common.errors import FencingTokenRejectedError, NotFoundError
from securado.common.tenancy import TenantContext
from securado.contracts.action import NEEDS_HUMAN
from securado.contracts.incident import Severity
from securado.contracts.task import Role
from securado.contracts.tool_call import ToolOutcome
from securado.riskpulse_client.mock import MockRiskPulse
from securado.tools.mock import MockActionBackend, build_mock_adapters, load_fixtures
from securado.tools.mock.writes import FINDING_PREFIX

FIXTURES = load_fixtures(ROOT / "configs" / "mock" / "fixtures.yaml")
EVD = "evd_01HZZZZZZZZZZZZZZZZZZZZZZZ"
ACT = "act_01HZZZZZZZZZZZZZZZZZZZZZZZ"
COMMS_ONLY = {"ticket.create", "notify.send"}

# rp360.* tools run against RP360 (tests/tools/test_rp360_tools.py), not mocks.
MOCK_NAMES = [n for n in REGISTRY.names() if not n.startswith("rp360.")]


class MockWorld:
    def __init__(self):
        self.backend = MockActionBackend()
        self.rig = None
        self.riskpulse = None

    def build(self, role=Role.INVESTIGATION):
        def adapters_for(rig_clock, rig_ids):
            self.riskpulse = MockRiskPulse(rig_clock)
            return build_mock_adapters(
                fixtures=FIXTURES,
                riskpulse=self.riskpulse,
                backend=self.backend,
                ids=rig_ids,
                clock=rig_clock,
            )

        self.rig = make_rig(role=role, adapters_factory=adapters_for)
        case = asyncio.run(
            self.riskpulse.create_case(
                CTX, title="Impossible travel", severity=Severity.HIGH, idempotency_key="c1"
            )
        )
        self.case_id = case.riskpulse_case_id
        return self


@pytest.fixture
def world():
    return MockWorld().build()


def call_args(world, name):
    case = world.case_id
    return {
        "evidence.query": {"query": "signin user=alice"},
        "entity.lookup": {"kind": "user", "value": "alice"},
        "cti.enrich": {"kind": "ip", "value": "203.0.113.7"},
        "graph.neighbors": {"kind": "user", "value": "alice"},
        "ml.score": {"kind": "host", "value": "ws-999"},
        "asset.context": {"host": "ws-042"},
        "user.context": {"user": "alice"},
        "case.get": {"case_id": case},
        "case.timeline": {"case_id": case},
        "case.add_note": {"case_id": case, "text": "Travel looks impossible"},
        "case.propose_finding": {
            "case_id": case,
            "statement": "Account likely compromised",
            "evidence_ids": [EVD],
            "confidence": 0.8,
        },
        "ticket.create": {"title": "Reset alice", "body": "Please reset"},
        "notify.send": {"channel": "soc-oncall", "message": "High case opened"},
        "response.verify_outcome": {"action_id": ACT},
        "response.disable_account": {"user": "alice", "reason": "compromise"},
        "response.block_indicator": {"kind": "ip", "value": "203.0.113.7", "reason": "c2"},
        "response.isolate_host": {"host": "ws-042", "reason": "malware"},
    }[name]


def test_every_manifest_has_a_mock(world):
    assert sorted(n for n in REGISTRY.names() if world.rig.gateway.describe(CTX, n)) == MOCK_NAMES


@pytest.mark.parametrize("name", MOCK_NAMES)
def test_every_tool_succeeds_and_matches_output_schema(name):
    world = MockWorld().build(Role.COMMUNICATION if name in COMMS_ONLY else Role.INVESTIGATION)
    args = call_args(world, name)
    approval = (
        grant(world.rig, name, args) if REGISTRY.get(name).risk_class in NEEDS_HUMAN else None
    )
    inv = invoke(world.rig, make_call(world.rig, name, args, key=f"k-{name}", approval_id=approval))
    assert inv.result.outcome is ToolOutcome.SUCCESS, inv.result.error_code


def test_reads_carry_tenant_evidence(world):
    inv = invoke(world.rig, make_call(world.rig, "asset.context", {"host": "ws-042"}))
    assert inv.result.output["criticality"] == "high"
    (evidence,) = inv.evidence
    assert evidence.tenant_id == "acme"
    assert evidence.content_sha256


def test_unknown_entity_is_not_found(world):
    inv = invoke(world.rig, make_call(world.rig, "asset.context", {"host": "nope"}))
    assert (inv.result.outcome, inv.result.error_code) == (ToolOutcome.ERROR, "not_found")


def test_fixtures_are_tenant_scoped():
    other = TenantContext(tenant_id="globex", actor_id="a", actor_kind=CTX.actor_kind)
    with pytest.raises(NotFoundError):
        FIXTURES.lookup(other, "asset.context", {"host": "ws-042"})


def test_finding_and_note_land_in_riskpulse_once(world):
    args = call_args(world, "case.propose_finding")
    for key in ("a", "b"):
        invoke(world.rig, make_call(world.rig, "case.propose_finding", args, key=key))
    notes = asyncio.run(world.riskpulse.list_notes(CTX, world.case_id))
    assert len(notes) == 1
    assert notes[0].text.startswith(FINDING_PREFIX)


def test_response_action_executes_once(world):
    args = call_args(world, "response.isolate_host")
    approval = grant(world.rig, "response.isolate_host", args)
    for key in ("a", "a", "b"):
        call = make_call(world.rig, "response.isolate_host", args, key=key, approval_id=approval)
        invoke(world.rig, call)
    assert len(world.backend.executed) == 1


def test_downstream_refuses_older_fencing_token(world):
    call = make_call(
        world.rig, "response.disable_account", call_args(world, "response.disable_account")
    )
    world.backend.execute(CTX, call.model_copy(update={"fencing_token": call.fencing_token + 5}))
    with pytest.raises(FencingTokenRejectedError):
        world.backend.execute(CTX, call.model_copy(update={"idempotency_key": "z"}))


def test_verify_outcome_reports_marked_actions(world):
    world.backend.mark_verified(CTX, ACT)
    inv = invoke(world.rig, make_call(world.rig, "response.verify_outcome", {"action_id": ACT}))
    assert inv.result.output["verified"] is True
