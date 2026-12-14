"""The use-case fixtures are valid incidents, route to their workflow, and every
entity the roles may look up has a mock tool answer."""

from datetime import UTC, datetime

import pytest
from use_case_support import ROOT, all_use_cases

from securado.common.clock import FrozenClock
from securado.common.ids import SequentialIdFactory
from securado.common.tenancy import ActorKind, TenantContext
from securado.contracts.incident import Incident
from securado.harness.context import load_role_profile
from securado.orchestrator.functions import STEP_FUNCTIONS
from securado.orchestrator.workflow import load_workflows
from securado.tools.mock import load_fixtures

PROFILES = {
    p.role: p for p in (load_role_profile(f) for f in (ROOT / "configs" / "agents").glob("*"))
}
CATALOG = load_workflows(ROOT / "configs" / "workflows", PROFILES, set(STEP_FUNCTIONS))
MOCK = load_fixtures(ROOT / "configs" / "mock" / "fixtures.yaml")
LOOKUPS = {
    "user": [("entity.lookup", "user"), ("user.context", None)],
    "host": [("entity.lookup", "host"), ("asset.context", None), ("graph.neighbors", "host")],
    "ip": [("cti.enrich", "ip")],
    "file_hash": [("cti.enrich", "hash")],
    "domain": [("cti.enrich", "domain")],
}
CASES = all_use_cases()


def test_both_spec_use_cases_are_present():
    assert [u.name for u in CASES] == ["impossible_travel", "malware_on_host"]


@pytest.mark.parametrize("use_case", CASES, ids=lambda u: u.name)
def test_incident_is_valid_and_routes_to_its_workflow(use_case):
    ctx = TenantContext(tenant_id=use_case.tenant, actor_id="t", actor_kind=ActorKind.SYSTEM)
    clock = FrozenClock(datetime(2026, 6, 1, tzinfo=UTC))
    incident = Incident.new(ctx, SequentialIdFactory(), clock, **use_case.incident)
    assert CATALOG.select(incident).name == use_case.workflow


@pytest.mark.parametrize("use_case", CASES, ids=lambda u: u.name)
def test_every_entity_has_mock_answers(use_case):
    ctx = TenantContext(tenant_id=use_case.tenant, actor_id="t", actor_kind=ActorKind.SYSTEM)
    for entity in use_case.incident["entities"]:
        for tool, kind in LOOKUPS[entity["kind"]]:
            if kind is None:
                field = "user" if tool == "user.context" else "host"
                args = {field: entity["value"]}
            else:
                args = {"kind": kind, "value": entity["value"]}
            key = ":".join(str(v) for v in args.values())
            entries = MOCK.tenants[ctx.tenant_id][tool]
            assert key in entries, (use_case.name, tool, key)
