"""RP360 end to end (Phase 7 Batch 5, ADR-0033).

RP360 queue -> poller -> intake -> rp360_incident workflow -> five agents
(scripted model, real policy, approvals and Tool Gateway) against the fake
RP360 -> a human approves the verdict -> RP360 resolves it -> report submitted.
"""

import asyncio
import json
import re

import httpx2
from use_case_suite import READER, RISKPULSE, approver, work
from use_case_support import ROOT, use_case_stack

from securado.audit.writer import verify_chain
from securado.contracts.approval import Vote
from securado.contracts.run import RunState
from securado.evals.dataset import load_case
from securado.orchestrator.rp360_intake import Rp360Poller
from securado.orchestrator.workflow import Outcome
from securado.riskpulse_client.rp360 import Rp360Client, Rp360Config, Rp360Http
from securado.riskpulse_client.rp360.fake import BASE_URL, FakeIncident, FakeRp360
from securado.runtime.local import LocalOptions

CASE = load_case(ROOT / "fixtures" / "rp360" / "scanner_false_positive.yaml")
IID = "SOC-0000042"


def rp360_world():
    fake = FakeRp360()
    fake.add(FakeIncident(IID, **CASE.incident))
    http = httpx2.AsyncClient(base_url=BASE_URL, transport=fake.transport())
    client = Rp360Client(Rp360Http(http), Rp360Config(tenant_id=CASE.tenant, pipeline_id="p1"))
    stack, model = use_case_stack(CASE, lambda _ids, _clock: LocalOptions(rp360=client))
    return fake, client, stack, model


def test_rp360_incident_from_queue_to_submitted_report():
    fake, client, stack, model = rp360_world()
    poller = Rp360Poller(client, stack.intake)

    report = asyncio.run(poller.poll(RISKPULSE))
    assert report.failed == ()
    [view] = report.received
    assert view.created and view.workflow == "rp360_incident"
    again = asyncio.run(poller.poll(RISKPULSE))
    assert again.received == () or not again.received[0].created  # one run per episode

    work(stack)
    inc = fake.incidents[IID]
    # Triage claimed and started it; the verdict waits for a human.
    assert inc.state == "in_progress" and inc.triaged
    assert inc.verdicts == []
    [request] = stack.approvals.list_open(READER)
    action = stack.action_store.get(RISKPULSE, request.action_id)
    assert action.tool_name == "rp360.incident.verdict"
    assert (request.approver_group, request.required_approvals) == ("soc-l2", 1)

    stack.approvals.decide(approver("lead-0", "soc-l2"), request.id, Vote.APPROVE)
    work(stack)

    final = stack.intake.orchestration(RISKPULSE, view.run_id)
    assert final.state is RunState.SUCCEEDED, final.state_reason
    assert final.outcome is Outcome.VERDICT
    assert final.verdict.verdict == CASE.expected["verdict"]
    assert {c.node for c in final.children} == set(CASE.script)
    assert all(c.status.value == "succeeded" for c in final.children)

    # RP360 holds the truth: resolved with our code, scored against the analyst.
    assert inc.state == "resolved"
    [signed] = inc.verdicts
    assert signed["code"] == CASE.expected["rp360_code"]
    assert signed["comparison"]["result"] == CASE.expected["comparison"]
    assert [r.state for r in fake.reports.values()] == ["submitted"]
    notes = [e for e in inc.events if e["type"] == "note"]
    assert len(notes) >= 2
    assert inc.observable_verdicts

    # The analyst's close code never reached the model.
    for seen in model.requests:
        for message in seen.messages:
            text = message.content + json.dumps([u.model_dump() for u in message.tool_uses])
            assert not re.search(r"source_close|\"close\"|comparison", text)

    events = stack.audit.read(RISKPULSE)
    assert verify_chain(events).ok
    assert {"approval.requested", "approval.decided", "incident.received"} <= {
        e.action for e in events
    }


def test_rp360_outage_during_poll_is_reported_and_other_incidents_go_in():
    fake, _, stack, _ = rp360_world()
    fake.add(FakeIncident("SOC-0000043", "Second alert"))

    def flaky(request):
        if request.url.path.endswith(f"/{IID}/brief"):
            return httpx2.Response(503, json={"detail": {"code": "x", "message": "down"}})
        return fake.handle(request)

    http = httpx2.AsyncClient(base_url=BASE_URL, transport=httpx2.MockTransport(flaky))
    client = Rp360Client(Rp360Http(http), Rp360Config(tenant_id=CASE.tenant, pipeline_id="p1"))
    report = asyncio.run(Rp360Poller(client, stack.intake).poll(RISKPULSE))
    assert [(f.incident_id, f.error) for f in report.failed] == [(IID, "upstream_unavailable")]
    assert len(report.received) == 1
