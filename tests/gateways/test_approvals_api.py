"""Approval routes end to end: API -> approval service -> harness -> Tool Gateway."""

import asyncio
from datetime import UTC, datetime
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from securado.common.clock import FrozenClock
from securado.common.ids import SequentialIdFactory
from securado.common.tenancy import ActorKind, TenantContext
from securado.contracts.run import RunState
from securado.gateways.agentic.api import create_app
from securado.gateways.agentic.auth import StaticTokenAuthenticator, token_digest
from securado.gateways.llm.fake import CallTool, FakeLLM, Say
from securado.harness.tracing import in_memory_tracer
from securado.runtime.local import build_local_stack

ROOT = Path(__file__).resolve().parents[2]
ISOLATE = {"host": "ws-042", "reason": "Beacon to known C2"}


def human(name, *scopes, tenant="acme"):
    return TenantContext(
        tenant_id=tenant, actor_id=name, actor_kind=ActorKind.HUMAN, scopes=frozenset(scopes)
    )


DECIDE = ("approvals:read", "approvals:decide", "approver:soc-l3")
TOKENS = {
    "t-analyst": human("analyst-1", "runs:create", "runs:read", "approvals:read"),
    "t-lead1": human("lead-1", *DECIDE),
    "t-lead2": human("lead-2", *DECIDE),
    "t-l2": human("l2-only", "approvals:read", "approvals:decide", "approver:soc-l2"),
    "t-other": human("g", *DECIDE, tenant="globex"),
    "t-none": human("nobody"),
}


class Api:
    def __init__(self):
        clock = FrozenClock(datetime(2026, 6, 1, 8, tzinfo=UTC))
        self.llm = FakeLLM([CallTool("response.isolate_host", ISOLATE), Say("Isolated.")])
        tracer, _ = in_memory_tracer()

        async def sleep(_s):
            return None

        self.stack = build_local_stack(
            ROOT,
            client=self.llm,
            ids=SequentialIdFactory(),
            clock=clock,
            tracer=tracer,
            sleep=sleep,
        )
        auth = StaticTokenAuthenticator({token_digest(t): c for t, c in TOKENS.items()})
        app = create_app(self.stack.agentic, auth, sleep, approvals=self.stack.approvals)
        self.client = TestClient(app)
        created = self.call(
            "post",
            "/v1/runs",
            "t-analyst",
            {"objective": "Contain ws-042", "role": "investigation"},
        )
        self.run_id = created.json()["run_id"]

    def call(self, method, path, who, body=None):
        headers = {"Authorization": f"Bearer {who}", "Idempotency-Key": "k1"}
        return getattr(self.client, method)(
            path, headers=headers, **({"json": body} if body else {})
        )

    def work(self):
        return asyncio.run(self.stack.harness.run_once("w1"))

    def decide(self, approval_id, who, vote="approve", comment=""):
        return self.call(
            "post", f"/v1/approvals/{approval_id}/decision", who, {"vote": vote, "comment": comment}
        )


@pytest.fixture
def api():
    api = Api()
    assert api.work().state is RunState.WAITING_APPROVAL
    return api


def test_list_and_inspect(api):
    listed = api.call("get", "/v1/approvals", "t-analyst").json()
    assert len(listed) == 1
    item = listed[0]
    assert item["status"] == "pending"
    assert item["run_id"] == api.run_id
    assert item["risk_class"] == "destructive"
    assert item["required_approvals"] == 2
    assert "ws-042" in item["action_summary"]
    one = api.call("get", f"/v1/approvals/{item['approval_id']}", "t-analyst").json()
    assert one == item


def test_two_approvers_through_the_api_then_the_action_runs(api):
    approval_id = api.call("get", "/v1/approvals", "t-analyst").json()[0]["approval_id"]
    first = api.decide(approval_id, "t-lead1", comment="C2 confirmed")
    assert first.status_code == 200
    assert first.json()["status"] == "pending"
    assert api.decide(approval_id, "t-lead1").status_code == 422
    second = api.decide(approval_id, "t-lead2")
    assert second.json()["status"] == "approved"
    assert [d["approver_id"] for d in second.json()["decisions"]] == ["lead-1", "lead-2"]
    assert api.call("get", "/v1/approvals", "t-analyst").json() == []
    assert api.work().state is RunState.SUCCEEDED
    assert len(api.stack.backend.executed) == 1


def test_reject_through_the_api(api):
    approval_id = api.call("get", "/v1/approvals", "t-analyst").json()[0]["approval_id"]
    assert api.decide(approval_id, "t-lead1", vote="reject").json()["status"] == "rejected"
    assert api.work().state is RunState.SUCCEEDED
    assert api.stack.backend.executed == {}


@pytest.mark.parametrize(
    ("who", "status"), [("t-analyst", 403), ("t-l2", 403), ("t-none", 403), ("t-other", 404)]
)
def test_who_may_decide(api, who, status):
    approval_id = api.call("get", "/v1/approvals", "t-analyst").json()[0]["approval_id"]
    assert api.decide(approval_id, who).status_code == status


def test_reading_needs_scope_and_tenant(api):
    assert api.call("get", "/v1/approvals", "t-none").status_code == 403
    assert api.call("get", "/v1/approvals", "t-other").json() == []
    approval_id = api.call("get", "/v1/approvals", "t-analyst").json()[0]["approval_id"]
    assert api.call("get", f"/v1/approvals/{approval_id}", "t-other").status_code == 404


def test_unauthenticated(api):
    assert api.client.get("/v1/approvals").status_code == 401
