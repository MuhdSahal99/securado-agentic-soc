import json
from datetime import UTC, datetime, timedelta

import pytest
from fastapi.testclient import TestClient

from securado.audit.writer import InMemoryAuditSink
from securado.common.clock import FrozenClock
from securado.common.errors import UpstreamUnavailableError
from securado.common.ids import SequentialIdFactory
from securado.common.tenancy import ActorKind, TenantContext
from securado.contracts.run import RunState
from securado.executor.memory import InMemoryExecutor
from securado.gateways.agentic.api import create_app, status_for
from securado.gateways.agentic.auth import StaticTokenAuthenticator, token_digest
from securado.gateways.agentic.service import AgenticDeps, AgenticGateway, AgenticQuotas

ALL = frozenset({"runs:create", "runs:read", "runs:cancel"})
ANALYST = TenantContext(
    tenant_id="acme", actor_id="analyst-1", actor_kind=ActorKind.HUMAN, scopes=ALL
)
READER = ANALYST.model_copy(update={"actor_id": "viewer", "scopes": frozenset({"runs:read"})})
OTHER = TenantContext(tenant_id="globex", actor_id="g", actor_kind=ActorKind.HUMAN, scopes=ALL)
TOKENS = {"t-analyst": ANALYST, "t-reader": READER, "t-other": OTHER}
BODY = {"objective": "Investigate impossible travel for alice", "role": "investigation"}


class Rig:
    def __init__(self, **quotas):
        self.clock = FrozenClock(datetime(2026, 6, 1, tzinfo=UTC))
        self.ids = SequentialIdFactory()
        self.executor = InMemoryExecutor(self.ids, self.clock)
        self.audit = InMemoryAuditSink(self.ids, self.clock)
        deps = AgenticDeps(self.executor, self.audit, self.ids, self.clock, AgenticQuotas(**quotas))
        auth = StaticTokenAuthenticator({token_digest(t): c for t, c in TOKENS.items()})
        self.on_sleep = None

        async def sleep(seconds):
            self.clock.advance(timedelta(seconds=seconds))
            if self.on_sleep:
                self.on_sleep()

        self.client = TestClient(create_app(AgenticGateway(deps), auth, sleep))

    def post(self, path, body, who="t-analyst", key="k1"):
        headers = {"Authorization": f"Bearer {who}", "Idempotency-Key": key}
        return self.client.post(path, json=body, headers=headers)

    def get(self, path, who="t-analyst"):
        return self.client.get(path, headers={"Authorization": f"Bearer {who}"})


@pytest.fixture
def rig():
    return Rig()


def test_create_then_inspect(rig):
    created = rig.post("/v1/runs", BODY)
    assert created.status_code == 201
    run = created.json()
    assert run["state"] == "queued"
    assert run["role"] == "investigation"
    fetched = rig.get(f"/v1/runs/{run['run_id']}")
    assert fetched.json() == run
    assert [e.action for e in rig.audit.read(ANALYST)] == ["run.created"]


def test_create_is_idempotent(rig):
    first = rig.post("/v1/runs", BODY, key="same")
    second = rig.post("/v1/runs", BODY, key="same")
    assert second.status_code == 200
    assert second.json()["run_id"] == first.json()["run_id"]
    assert rig.executor.count_active(ANALYST) == 1
    assert len(rig.audit.read(ANALYST)) == 1


def test_idempotency_key_required(rig):
    response = rig.client.post("/v1/runs", json=BODY, headers={"Authorization": "Bearer t-analyst"})
    assert response.status_code == 422


@pytest.mark.parametrize("auth", [None, "Bearer nope", "Basic t-analyst"])
def test_unauthenticated(rig, auth):
    headers = {"Idempotency-Key": "k"} | ({"Authorization": auth} if auth else {})
    response = rig.client.post("/v1/runs", json=BODY, headers=headers)
    assert response.status_code == 401
    assert response.json()["error"] == "unauthenticated"


def test_scopes_enforced(rig):
    assert rig.post("/v1/runs", BODY, who="t-reader").status_code == 403
    run_id = rig.post("/v1/runs", BODY).json()["run_id"]
    assert rig.get(f"/v1/runs/{run_id}", who="t-reader").status_code == 200
    denied = rig.post(f"/v1/runs/{run_id}/cancel", {"reason": "x"}, who="t-reader")
    assert denied.status_code == 403


def test_other_tenant_sees_404(rig):
    run_id = rig.post("/v1/runs", BODY).json()["run_id"]
    assert rig.get(f"/v1/runs/{run_id}", who="t-other").status_code == 404
    cancel = rig.post(f"/v1/runs/{run_id}/cancel", {"reason": "x"}, who="t-other")
    assert cancel.status_code == 404
    assert rig.get(f"/v1/runs/{run_id}").json()["state"] == "queued"


def test_tenant_comes_from_token_not_body(rig):
    response = rig.post("/v1/runs", BODY | {"tenant_id": "globex"})
    assert response.status_code == 422


def test_cancel_fences_worker_and_is_audited(rig):
    run_id = rig.post("/v1/runs", BODY).json()["run_id"]
    lease = rig.executor.acquire("w1")
    cancelled = rig.post(f"/v1/runs/{run_id}/cancel", {"reason": "analyst took over"})
    assert cancelled.json()["state"] == "cancelled"
    assert rig.executor.get(ANALYST, run_id).run.fencing_token > lease.fencing_token
    again = rig.post(f"/v1/runs/{run_id}/cancel", {"reason": "again"})
    assert again.status_code == 409
    assert "run.cancelled" in [e.action for e in rig.audit.read(ANALYST)]


def test_active_run_quota():
    rig = Rig(max_active_runs=2)
    assert rig.post("/v1/runs", BODY, key="a").status_code == 201
    assert rig.post("/v1/runs", BODY, key="b").status_code == 201
    third = rig.post("/v1/runs", BODY, key="c")
    assert third.status_code == 429
    assert third.headers["Retry-After"]
    assert rig.post("/v1/runs", BODY, key="x", who="t-other").status_code == 201


def test_budget_ceiling(rig):
    body = BODY | {"budget": {"max_steps": 400}}
    response = rig.post("/v1/runs", body)
    assert response.status_code == 422
    assert response.json()["error"] == "validation_failed"


def events(response):
    return [
        json.loads(line[len("data: ") :])
        for line in response.text.splitlines()
        if line.startswith("data: ")
    ]


def test_sse_streams_until_terminal(rig):
    run_id = rig.post("/v1/runs", BODY).json()["run_id"]
    changes = iter(["acquire", "cancel"])

    def advance():
        step = next(changes, None)
        if step == "acquire":
            rig.executor.acquire("w1")
        elif step == "cancel":
            rig.executor.cancel(ANALYST, run_id, "stop")

    rig.on_sleep = advance
    response = rig.get(f"/v1/runs/{run_id}/events")
    assert response.headers["content-type"].startswith("text/event-stream")
    assert [e["state"] for e in events(response)] == ["queued", "running", "cancelled"]


def test_sse_stops_at_max_stream_time():
    rig = Rig(stream_poll_seconds=10, stream_max_seconds=30)
    run_id = rig.post("/v1/runs", BODY).json()["run_id"]
    response = rig.get(f"/v1/runs/{run_id}/events")
    assert [e["state"] for e in events(response)] == ["queued"]
    assert rig.executor.get(ANALYST, run_id).run.state is RunState.QUEUED


def test_sse_other_tenant_404(rig):
    run_id = rig.post("/v1/runs", BODY).json()["run_id"]
    assert rig.get(f"/v1/runs/{run_id}/events", who="t-other").status_code == 404


def test_retryable_maps_to_503():
    assert status_for(UpstreamUnavailableError("down")) == 503
