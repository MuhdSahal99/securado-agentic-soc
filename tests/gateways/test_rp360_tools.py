"""RP360 tools through the real Tool Gateway, against the fake RP360
(Phase 7 Batches 3 and 4, ADR-0032)."""

import json

import httpx2
import pytest
from tool_support import CTX, REGISTRY, grant, invoke, make_call, make_rig

from securado.contracts.task import Role
from securado.contracts.tool_call import RiskClass, ToolOutcome
from securado.riskpulse_client.rp360 import Rp360Client, Rp360Config, Rp360Http, Rp360RiskPulse
from securado.riskpulse_client.rp360.fake import BASE_URL, FakeIncident, FakeRp360
from securado.tools.rp360 import HIDDEN_KEYS, READS, WRITES, build_rp360_adapters, scrub

IID = "SOC-0000001"


def world(role=Role.INVESTIGATION, incident=None):
    fake = FakeRp360()
    fake.add(
        incident
        or FakeIncident(
            IID,
            "Impossible travel for dave",
            source_close_code="false_positive",
            source_close_attribution="soc",
            observables=[{"kind": "ip", "value": "203.0.113.7", "count": 3}],
        )
    )
    http = httpx2.AsyncClient(base_url=BASE_URL, transport=fake.transport())
    client = Rp360Client(Rp360Http(http), Rp360Config(tenant_id=CTX.tenant_id, pipeline_id="p1"))

    def factory(clock, ids):
        return build_rp360_adapters(
            client=client, riskpulse=Rp360RiskPulse(client, clock), ids=ids, clock=clock
        )

    return fake, make_rig(role, adapters_factory=factory)


def call(rig, name, args, key="k1", **kw):
    return invoke(rig, make_call(rig, name, args, key=key, **kw))


def test_every_rp360_manifest_has_an_adapter_and_back():
    names = {n for n in REGISTRY.names() if n.startswith("rp360.")}
    assert names == set(READS) | set(WRITES)


@pytest.mark.parametrize("name", sorted(READS))
def test_every_read_is_risk_class_read(name):
    assert REGISTRY.get(name).risk_class is RiskClass.READ


@pytest.mark.parametrize(
    ("name", "risk"),
    [
        ("rp360.incident.verdict", RiskClass.HIGH_WRITE),
        ("rp360.escalation.open", RiskClass.HIGH_WRITE),
        ("rp360.response.request", RiskClass.HIGH_WRITE),
        ("rp360.incident.note", RiskClass.LOW_WRITE),
        ("rp360.report.submit", RiskClass.LOW_WRITE),
    ],
)
def test_write_risk_classes(name, risk):
    assert REGISTRY.get(name).risk_class is risk


def test_incident_read_returns_evidence_and_hides_ground_truth():
    _, rig = world()
    result = invoke(rig, make_call(rig, "rp360.incident.get", {"incident_id": IID}))
    assert result.result.outcome is ToolOutcome.SUCCESS
    assert result.result.output["state"] == "unowned"
    text = json.dumps(result.result.output)
    assert "false_positive" not in text
    assert result.evidence


@pytest.mark.parametrize(
    "name",
    ["rp360.incident.brief", "rp360.incident.observables", "rp360.incident.events"],
)
def test_reads_never_leak_the_analyst_close_code(name):
    _, rig = world()
    result = call(rig, name, {"incident_id": IID})
    assert result.result.outcome is ToolOutcome.SUCCESS, result
    assert "false_positive" not in json.dumps(result.result.output)


def test_scrub_drops_hidden_keys_at_every_depth_and_clips():
    data = {"a": [{"close": 1, "b": {"comparison": 2, "c": "x" * 5000}}] * 100, "verdict": 3}
    out = scrub(data)
    assert len(out["a"]) == 40
    assert out["a"][0] == {"b": {"c": "x" * 2000}}
    assert not HIDDEN_KEYS & set(out)


def test_bad_incident_id_is_refused_by_the_manifest():
    fake, rig = world()
    result = call(rig, "rp360.incident.get", {"incident_id": "../admin/flags"})
    assert result.result.outcome is not ToolOutcome.SUCCESS
    assert fake.calls == []


def test_triage_claims_and_starts_then_notes():
    fake, rig = world(Role.TRIAGE)
    assert (
        call(rig, "rp360.incident.claim", {"incident_id": IID}, "c").result.outcome
        is ToolOutcome.SUCCESS
    )
    started = call(rig, "rp360.incident.start", {"incident_id": IID}, "s")
    assert started.result.outcome is ToolOutcome.SUCCESS, started
    assert started.result.output["incident"]["state"] == "in_progress"
    note = call(rig, "rp360.incident.note", {"incident_id": IID, "text": "Sign-in from a VPN."})
    assert note.result.outcome is ToolOutcome.SUCCESS
    assert fake.incidents[IID].state == "in_progress"


def test_a_retried_write_does_not_act_twice():
    fake, rig = world(Role.TRIAGE)
    first = call(rig, "rp360.incident.claim", {"incident_id": IID}, "same")
    again = call(rig, "rp360.incident.claim", {"incident_id": IID}, "same")
    assert first.result.outcome is again.result.outcome is ToolOutcome.SUCCESS
    claims = [e for e in fake.incidents[IID].events if e["type"] == "claim"]
    assert len(claims) <= 1


def _ready_for_verdict(role):
    fake, rig = world(role, FakeIncident(IID, "x", state="in_progress", assignee="standalone"))
    fake.incidents[IID].triaged = True
    return fake, rig


def test_verdict_without_approval_is_held():
    fake, rig = _ready_for_verdict(Role.VERDICT)
    args = {
        "incident_id": IID,
        "code": "false_positive",
        "attribution": "soc",
        "systemic_fp": False,
        "reason": "Internal scanner on its weekly schedule.",
    }
    result = call(rig, "rp360.incident.verdict", args)
    assert result.result.outcome is not ToolOutcome.SUCCESS
    assert fake.incidents[IID].verdicts == []


def test_approved_verdict_is_signed_and_comparison_is_not_returned():
    fake, rig = _ready_for_verdict(Role.VERDICT)
    fake.incidents[IID].source_close_code = "false_positive"
    args = {
        "incident_id": IID,
        "code": "false_positive",
        "attribution": "soc",
        "systemic_fp": False,
        "reason": "Internal scanner on its weekly schedule.",
    }
    approval = grant(rig, "rp360.incident.verdict", args)
    result = call(rig, "rp360.incident.verdict", args, approval_id=approval)
    assert result.result.outcome is ToolOutcome.SUCCESS, result
    assert result.result.output["code"] == "false_positive"
    assert "comparison" not in json.dumps(result.result.output)
    assert fake.incidents[IID].state == "resolved"


def test_false_positive_without_systemic_flag_is_refused_before_rp360():
    fake, rig = _ready_for_verdict(Role.VERDICT)
    args = {
        "incident_id": IID,
        "code": "false_positive",
        "attribution": "soc",
        "reason": "Internal scanner on its weekly schedule.",
    }
    approval = grant(rig, "rp360.incident.verdict", args)
    result = call(rig, "rp360.incident.verdict", args, approval_id=approval)
    assert result.result.outcome is ToolOutcome.ERROR
    assert fake.incidents[IID].verdicts == []


def test_report_is_drafted_validated_and_submitted():
    fake, rig = _ready_for_verdict(Role.COMMUNICATION)
    draft = call(
        rig,
        "rp360.report.draft",
        {
            "incident_id": IID,
            "summary": "Benign scanner.",
            "analysis": "Weekly scan.",
            "recommendations": "Tune the rule.",
        },
    )
    assert draft.result.outcome is ToolOutcome.SUCCESS, draft
    rid = draft.result.output["report_id"]
    again = call(rig, "rp360.report.draft", {"incident_id": IID, "summary": "Benign."}, "k2")
    assert again.result.output["report_id"] == rid
    submitted = call(rig, "rp360.report.submit", {"report_id": rid}, "k3")
    assert submitted.result.outcome is ToolOutcome.SUCCESS, submitted
    assert len(fake.reports) == 1


def test_rp360_outage_is_a_visible_failure():
    fake, rig = world()
    fake.fail_next.append(503)
    result = call(rig, "rp360.incident.get", {"incident_id": IID})
    assert result.result.outcome is ToolOutcome.ERROR
    assert result.result.error_code
