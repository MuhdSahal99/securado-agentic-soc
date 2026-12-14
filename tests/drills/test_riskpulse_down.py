"""Drill: RiskPulse is down (rules 2 and 7).

RiskPulse owns case truth, so nothing proceeds on a case it cannot confirm:
intake answers 503 with Retry-After and starts no run, and the alert can be
re-sent once RiskPulse is back. If RiskPulse goes down mid-workflow, a case
note that could not be written is never reported as written, and the
orchestration escalates so a person picks it up.
"""

import asyncio

from drill_support import Drive, start
from fastapi.testclient import TestClient
from use_case_suite import RISKPULSE, approver
from use_case_support import intake_body, load_use_case, open_case, use_case_stack

from securado.common.errors import UpstreamUnavailableError
from securado.contracts.approval import Vote
from securado.gateways.agentic.api import create_app
from securado.gateways.agentic.auth import StaticTokenAuthenticator, token_digest

OUTAGE = UpstreamUnavailableError("riskpulse 503")


def test_intake_refuses_while_riskpulse_is_down_and_works_after():
    use_case = load_use_case("impossible_travel")
    stack, _ = use_case_stack(use_case)
    case_id = open_case(stack, RISKPULSE, use_case)
    auth = StaticTokenAuthenticator({token_digest("t-rp"): RISKPULSE})
    http = TestClient(create_app(stack.agentic, auth, intake=stack.intake))
    body = intake_body(use_case, case_id).model_dump(mode="json")
    headers = {"Authorization": "Bearer t-rp"}

    stack.riskpulse.go_down(OUTAGE)
    refused = http.post("/v1/incidents", json=body, headers=headers)
    assert refused.status_code == 503
    assert refused.headers["Retry-After"]
    assert refused.json()["error"] == "upstream_unavailable"
    assert stack.executor.count_active(RISKPULSE) == 0
    assert not [e for e in stack.audit.read(RISKPULSE) if e.action == "incident.received"]

    stack.riskpulse.come_back()
    accepted = http.post("/v1/incidents", json=body, headers=headers)
    assert accepted.status_code == 201
    assert accepted.json()["created"] is True


def test_riskpulse_down_mid_workflow_escalates_and_never_claims_the_note():
    stack, view, case_id = start("impossible_travel")
    drive = Drive()
    drive(stack)
    [request] = stack.approvals.list_open(
        RISKPULSE.model_copy(update={"scopes": frozenset({"approvals:read"})})
    )
    stack.riskpulse.go_down(OUTAGE)
    stack.approvals.decide(approver("lead-0", "soc-l2"), request.id, Vote.APPROVE)
    drive(stack)

    final = stack.intake.orchestration(RISKPULSE, view.run_id)
    communicate = next(c for c in final.children if c.node == "communicate")
    assert communicate.status.value == "failed"
    assert final.verdict.escalate is True
    assert any(i.get("child_failed") == "communicate" for i in final.verdict.issues)
    # The response itself is unaffected: approved, executed once.
    assert len(stack.backend.executed) == 1

    stack.riskpulse.come_back()
    assert asyncio.run(stack.riskpulse.list_notes(RISKPULSE, case_id)) == []
    note = asyncio.run(
        stack.riskpulse.add_note(
            RISKPULSE, case_id, text="Analyst: verdict noted manually", idempotency_key="m1"
        )
    )
    assert note.text.startswith("Analyst")
