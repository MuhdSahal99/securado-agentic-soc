"""Workflow files: shape, graph checks, catalog checks and selection."""

from datetime import UTC, datetime
from pathlib import Path

import pytest
import yaml
from pydantic import ValidationError

from securado.common.clock import FrozenClock
from securado.common.errors import ConfigurationError, NotFoundError
from securado.common.ids import SequentialIdFactory
from securado.common.tenancy import ActorKind, TenantContext
from securado.contracts.incident import Incident, Severity
from securado.contracts.task import Budget, Role
from securado.harness.context import load_role_profile
from securado.orchestrator.workflow import NodeKind, Workflow, load_workflows

ROOT = Path(__file__).parents[2]
PROFILES = {
    p.role: p for p in (load_role_profile(f) for f in (ROOT / "configs" / "agents").glob("*"))
}
FUNCTIONS = {"intake"}
START = datetime(2026, 6, 1, tzinfo=UTC)
CTX = TenantContext(tenant_id="acme", actor_id="sys", actor_kind=ActorKind.SYSTEM)


def base(**extra):
    nodes = [
        {"id": "intake", "kind": "step", "function": "intake", "next": "triage"},
        {"id": "triage", "kind": "agent", "role": "triage", "objective": "t", "next": "done"},
        {"id": "done", "kind": "end", "outcome": "verdict"},
    ]
    return {
        "name": "w",
        "version": "1.0.0",
        "description": "d",
        "start": "intake",
        "nodes": nodes,
    } | extra


def with_nodes(*nodes):
    data = base(start=nodes[0]["id"])
    data["nodes"] = list(nodes)
    return data


def test_shipped_workflows_load_and_route_by_source():
    catalog = load_workflows(ROOT / "configs" / "workflows", PROFILES, FUNCTIONS)
    assert catalog.names() == ("malware_edr", "rp360_incident", "rp360_replay", "suspicious_login")
    ids, clock = SequentialIdFactory(), FrozenClock(START)

    def incident(source):
        return Incident.new(
            CTX,
            ids,
            clock,
            source=source,
            raw_assertion="x",
            severity=Severity.HIGH,
            dedupe_key=source,
        )

    assert catalog.select(incident("okta")).name == "suspicious_login"
    assert catalog.select(incident("crowdstrike")).name == "malware_edr"
    assert catalog.select(incident("unknown")).name == "malware_edr"  # the default
    assert catalog.select(incident("rp360")).name == "rp360_incident"
    assert catalog.select(incident("rp360_replay")).name == "rp360_replay"
    rp360 = catalog.get("rp360_incident")
    assert rp360.node("verdict").role is Role.VERDICT
    assert rp360.node("review").next == ("verdict",)
    login = catalog.get("suspicious_login")
    assert login.node("investigate").max_visits == 2
    edr = catalog.get("malware_edr")
    assert edr.node("triage").next == ("investigate", "scope")
    assert edr.node("merge").kind is NodeKind.JOIN


def test_minimal_workflow_is_valid():
    assert Workflow.model_validate(base()).node("triage").role is Role.TRIAGE


@pytest.mark.parametrize(
    ("nodes", "message"),
    [
        (
            [
                {"id": "a", "kind": "step", "function": "intake", "next": "ghost"},
                {"id": "done", "kind": "end", "outcome": "verdict"},
            ],
            "unknown ghost",
        ),
        (
            [
                {"id": "a", "kind": "step", "function": "intake", "next": "done"},
                {"id": "orphan", "kind": "step", "function": "intake", "next": "done"},
                {"id": "done", "kind": "end", "outcome": "verdict"},
            ],
            "unreachable: orphan",
        ),
        (
            [
                {"id": "a", "kind": "step", "function": "intake", "next": "b"},
                {
                    "id": "b",
                    "kind": "branch",
                    "cases": [{"when": {"path": "x", "value": 1}, "goto": "a"}],
                    "default": "done",
                },
                {"id": "done", "kind": "end", "outcome": "verdict"},
            ],
            "in a loop but max_visits is 1",
        ),
        (
            [
                {"id": "a", "kind": "step", "function": "intake", "next": ["b", "c"]},
                {"id": "b", "kind": "step", "function": "intake", "next": "j"},
                {"id": "c", "kind": "step", "function": "intake", "next": "done"},
                {"id": "j", "kind": "join", "after": ["b", "c"], "next": "done"},
                {"id": "done", "kind": "end", "outcome": "verdict"},
            ],
            "c does not lead to join j",
        ),
        (
            [
                {"id": "a", "kind": "step", "function": "intake", "next": "b"},
                {"id": "b", "kind": "step", "function": "intake", "next": "a", "max_visits": 2},
            ],
            "no end node",
        ),
        (
            [
                {"id": "a", "kind": "agent", "role": "triage", "next": "done"},
                {"id": "done", "kind": "end", "outcome": "verdict"},
            ],
            "needs: objective",
        ),
        (
            [
                {"id": "a", "kind": "end", "outcome": "verdict", "next": "a"},
                {"id": "b", "kind": "end", "outcome": "verdict"},
            ],
            "cannot have next",
        ),
        (
            [
                {"id": "visits", "kind": "step", "function": "intake", "next": "done"},
                {"id": "done", "kind": "end", "outcome": "verdict"},
            ],
            "reserved node ids: visits",
        ),
    ],
)
def test_bad_graphs_are_refused(nodes, message):
    with pytest.raises(ValidationError, match=message):
        Workflow.model_validate(with_nodes(*nodes))


def test_unknown_keys_and_bad_input_paths_are_refused():
    data = base()
    data["nodes"][1]["shell"] = "rm -rf /"
    with pytest.raises(ValidationError):
        Workflow.model_validate(data)
    data = base()
    data["nodes"][1]["inputs"] = {"x": "incident; drop"}
    with pytest.raises(ValidationError, match="bad input paths"):
        Workflow.model_validate(data)


def write(tmp_path, data, name="w.yaml"):
    (tmp_path / name).write_text(yaml.safe_dump(data))


def test_loader_checks_functions_roles_and_budgets(tmp_path):
    write(tmp_path, base())
    with pytest.raises(ConfigurationError, match="unknown function intake"):
        load_workflows(tmp_path, PROFILES, set())
    big = base()
    big["nodes"][1]["budget"] = Budget(max_steps=500).model_dump(mode="json")
    write(tmp_path, big)
    with pytest.raises(ConfigurationError, match="budget above the triage profile"):
        load_workflows(tmp_path, PROFILES, FUNCTIONS)
    write(tmp_path, base())
    with pytest.raises(ConfigurationError, match="no profile for role triage"):
        load_workflows(tmp_path, {}, FUNCTIONS)


def test_loader_refuses_duplicates_and_bad_files(tmp_path):
    write(tmp_path, base(), "a.yaml")
    write(tmp_path, base(), "b.yaml")
    with pytest.raises(ConfigurationError, match="duplicate"):
        load_workflows(tmp_path, PROFILES, FUNCTIONS)
    (tmp_path / "b.yaml").write_text("nodes: [")
    with pytest.raises(ConfigurationError, match=r"invalid workflow b\.yaml"):
        load_workflows(tmp_path, PROFILES, FUNCTIONS)


def test_no_matching_workflow(tmp_path):
    write(tmp_path, base())
    catalog = load_workflows(tmp_path, PROFILES, FUNCTIONS)
    ids, clock = SequentialIdFactory(), FrozenClock(START)
    incident = Incident.new(
        CTX, ids, clock, source="dlp", raw_assertion="x", severity=Severity.LOW, dedupe_key="d"
    )
    with pytest.raises(NotFoundError):
        catalog.select(incident)
    with pytest.raises(NotFoundError):
        catalog.get("nope")
