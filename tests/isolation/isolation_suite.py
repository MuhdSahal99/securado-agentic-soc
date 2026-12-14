"""Probes from globex against acme's records, shared by the memory and Postgres variants.

Every probe must fail exactly like a probe for an id that does not exist:
the same status, error code and message once the id is masked. Anything
else tells globex that acme's record exists.
"""

import asyncio
from collections.abc import Callable
from typing import Any

import pytest
from isolation_support import ACME, GLOBEX, World

from securado.common.canonical import canonical_json, sha256_hex
from securado.common.errors import NotFoundError, TenantIsolationError
from securado.common.ids import IdPrefix
from securado.contracts.tool_call import ToolCall

UNKNOWN = {"run": "run_" + "7" * 26, "apr": "apr_" + "7" * 26, "act": "act_" + "7" * 26}

# (name, method, path template, body); {id} is acme's id or an unknown one.
HTTP_PROBES: list[tuple[str, str, str, str, Any]] = [
    ("get run", "get", "/v1/runs/{id}", "run", None),
    ("cancel run", "post", "/v1/runs/{id}/cancel", "run", {"reason": "mine now"}),
    ("run events", "get", "/v1/runs/{id}/events", "run", None),
    ("get orchestration", "get", "/v1/orchestrations/{id}", "orch", None),
    ("get approval", "get", "/v1/approvals/{id}", "apr", None),
    ("decide approval", "post", "/v1/approvals/{id}/decision", "apr", {"vote": "approve"}),
]


def acme_id(world: World, kind: str) -> str:
    ids = world.acme
    return {
        "run": ids.run_id,
        "orch": ids.orchestration_id,
        "apr": ids.approval_id,
        "act": ids.action_id,
    }[kind]


def unknown_id(kind: str) -> str:
    return UNKNOWN["run" if kind == "orch" else kind]


def masked(response, ident: str) -> tuple[int, str]:
    return response.status_code, response.text.replace(ident, "<id>")


def check_http_probe(world: World, method: str, path: str, kind: str, body: Any) -> None:
    real = acme_id(world, kind)
    fake = unknown_id(kind)
    seen = world.call(method, path.format(id=real), "t-globex", body)
    blank = world.call(method, path.format(id=fake), "t-globex", body)
    assert seen.status_code == 404
    assert masked(seen, real) == masked(blank, fake)


def check_http_lists(world: World) -> None:
    listed = world.call("get", "/v1/approvals", "t-globex").json()
    assert listed == []


def _raises_not_found(probe: Callable[[], object]) -> str:
    with pytest.raises(NotFoundError) as info:
        probe()
    assert not isinstance(info.value, TenantIsolationError)
    return info.value.code


SERVICE_PROBES = (
    "executor.get",
    "executor.latest_checkpoint",
    "executor.cancel",
    "executor.resume_waiting",
    "approvals.get",
    "actions.get",
    "riskpulse.get_case",
    "riskpulse.list_notes",
    "riskpulse.add_note",
    "tool_gateway.invoke",
)


def service_probes(world: World) -> dict[str, Callable[[], object]]:
    stack, ids = world.stack, world.acme
    rp = stack.riskpulse
    return {
        "executor.latest_checkpoint": lambda: stack.executor.latest_checkpoint(GLOBEX, ids.run_id),
        "executor.get": lambda: stack.executor.get(GLOBEX, ids.run_id),
        "executor.cancel": lambda: stack.executor.cancel(GLOBEX, ids.run_id, "x"),
        "executor.resume_waiting": lambda: stack.executor.resume_waiting(GLOBEX, ids.run_id),
        "approvals.get": lambda: stack.approval_store.get(GLOBEX, ids.approval_id),
        "actions.get": lambda: stack.action_store.get(GLOBEX, ids.action_id),
        "riskpulse.get_case": lambda: asyncio.run(rp.get_case(GLOBEX, ids.case_id)),
        "riskpulse.list_notes": lambda: asyncio.run(rp.list_notes(GLOBEX, ids.case_id)),
        "riskpulse.add_note": lambda: asyncio.run(
            rp.add_note(GLOBEX, ids.case_id, text="x", idempotency_key="g1")
        ),
        "tool_gateway.invoke": lambda: asyncio.run(stack.tools.invoke(GLOBEX, _call(world))),
    }


def _call(world: World) -> ToolCall:
    """A well-formed call from globex that names acme's run."""
    record = world.stack.executor.get(ACME, world.acme.run_id)
    args = {"query": "anything"}
    return ToolCall.model_validate(
        {
            "id": world.stack.ids.new(IdPrefix.TOOL_CALL),
            "tenant_id": GLOBEX.tenant_id,
            "created_at": world.stack.clock.now(),
            "run_id": world.acme.run_id,
            "tool_name": "evidence.query",
            "tool_version": "1.0.0",
            "args": args,
            "args_hash": sha256_hex(args),
            "risk_class": "read",
            "fencing_token": record.run.fencing_token,
            "idempotency_key": "g-1",
        }
    )


def check_service_probe(world: World, name: str) -> None:
    _raises_not_found(service_probes(world)[name])


def check_empty_reads(world: World) -> None:
    stack, ids = world.stack, world.acme
    assert stack.executor.count_active(GLOBEX) == 0
    assert stack.approval_store.for_run(GLOBEX, ids.run_id) == []
    assert stack.approval_store.list_open(GLOBEX, stack.clock.now()) == []
    assert stack.action_store.for_run(GLOBEX, ids.run_id) == []
    acme_refs = {ids.run_id, ids.approval_id, ids.action_id, ids.orchestration_id}
    for event in stack.audit.read(GLOBEX):
        assert event.tenant_id == GLOBEX.tenant_id
        text = canonical_json(event.model_dump(mode="json"))
        assert not [ref for ref in acme_refs if ref in text]


def check_acme_untouched(world: World) -> None:
    """After every probe, acme's records are as acme left them."""
    stack, ids = world.stack, world.acme
    assert stack.executor.get(ACME, ids.run_id).run.state.value == "succeeded"
    assert stack.approval_store.get(ACME, ids.approval_id).status(stack.clock.now()).value == (
        "approved"
    )
    notes = asyncio.run(stack.riskpulse.list_notes(ACME, ids.case_id))
    assert [n.text for n in notes] == ["Opened by acme"]
    assert all(e.tenant_id == "acme" for e in stack.audit.read(ACME))
