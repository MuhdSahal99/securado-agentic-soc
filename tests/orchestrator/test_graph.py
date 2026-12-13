"""The workflow graph on LangGraph: fan-out, joins, branches, loops, waits and halts.

NodeActions is scripted here, so these tests check orchestration only.
"""

import asyncio

import pytest
from orchestrator_support import CATALOG

from securado.orchestrator.functions import STEP_FUNCTIONS
from securado.orchestrator.graph import Status, Step, graph_name, run_pass
from securado.orchestrator.workflow import Outcome, Workflow

LOGIN = CATALOG.get("suspicious_login")
MALWARE = CATALOG.get("malware_edr")
INCIDENT = {"source": "okta", "severity": "high", "entities": [{"kind": "user", "value": "a"}]}


class Scripted:
    """Agent outputs by node id (a list gives one output per visit); None means pending."""

    def __init__(self, agents, approvals=None):
        self.agents = agents
        self.approvals = approvals or {}
        self.calls = []

    async def agent(self, node, visit, view):
        self.calls.append((node.id, visit))
        script = self.agents.get(node.id)
        output = script[visit - 1] if isinstance(script, list) else script
        if output is None:
            return Step(Status.WAIT)
        if output == "halt":
            return Step(Status.HALT, reason=f"{node.id}: limit")
        return Step(Status.OK, output)

    async def llm(self, node, visit, view):
        return Step(Status.OK, {"ok": True})

    async def approval(self, node, visit, view):
        self.calls.append((node.id, visit))
        status = self.approvals.get(node.id)
        if status is None:
            return Step(Status.WAIT)
        return Step(Status.OK, {"status": status, "approval_id": "apr_1"})


def play(workflow: Workflow, actions):
    return asyncio.run(run_pass(workflow, STEP_FUNCTIONS, actions, {"incident": INCIDENT}))


INVESTIGATED = {"verdict": "true_positive", "findings": []}
AGREES = {"agrees": True, "verdict": "true_positive"}
DISAGREES = {"agrees": False, "verdict": "benign"}


def test_happy_path_reaches_the_verdict_end():
    actions = Scripted(
        {
            "triage": {"classification": "suspicious_login"},
            "investigate": INVESTIGATED,
            "validate": AGREES,
            "communicate": {"summary": "s"},
        }
    )
    result = play(LOGIN, actions)
    assert result.outcomes == (Outcome.VERDICT,)
    assert result.path == (
        "intake",
        "triage",
        "route",
        "investigate",
        "validate",
        "decide",
        "communicate",
        "done",
    )
    assert result.data["intake"] == {"entities": {"user": ["a"]}, "severity": "high"}
    assert result.data["validate"] == AGREES


def test_branch_default_routes_to_escalate():
    result = play(LOGIN, Scripted({"triage": {"classification": "phishing"}}))
    assert result.outcomes == (Outcome.ESCALATE,)
    assert "investigate" not in result.path


def test_a_pending_child_stops_the_pass_without_an_outcome():
    actions = Scripted({"triage": {"classification": "suspicious_login"}, "investigate": None})
    result = play(LOGIN, actions)
    assert result.outcomes == ()
    assert result.halts == ()
    assert result.path[-1] == "route"
    assert "investigate" not in result.data


def test_disagreement_loops_back_once_then_asks_a_human():
    actions = Scripted(
        {
            "triage": {"classification": "suspicious_login"},
            "investigate": [INVESTIGATED, INVESTIGATED],
            "validate": [DISAGREES, DISAGREES],
            "communicate": {"summary": "s"},
        },
        approvals={"review": "approved"},
    )
    result = play(LOGIN, actions)
    assert ("investigate", 2) in actions.calls
    assert ("investigate", 3) not in actions.calls
    assert result.path.count("validate") == 2
    assert "review" in result.path
    assert result.outcomes == (Outcome.VERDICT,)


def test_rejected_review_goes_to_the_rejected_target():
    actions = Scripted(
        {
            "triage": {"classification": "suspicious_login"},
            "investigate": [INVESTIGATED, INVESTIGATED],
            "validate": [DISAGREES, DISAGREES],
        },
        approvals={"review": "rejected"},
    )
    result = play(LOGIN, actions)
    assert result.outcomes == (Outcome.ESCALATE,)
    assert result.data["review"] == {"status": "rejected", "approval_id": "apr_1"}


def test_pending_review_waits():
    actions = Scripted(
        {
            "triage": {"classification": "suspicious_login"},
            "investigate": [INVESTIGATED, INVESTIGATED],
            "validate": [DISAGREES, DISAGREES],
        }
    )
    result = play(LOGIN, actions)
    assert result.outcomes == ()
    assert ("review", 1) in actions.calls


def test_parallel_branches_join_only_when_both_are_done():
    scripted = {"triage": {"classification": "malware"}, "investigate": INVESTIGATED}
    waiting = play(MALWARE, Scripted({**scripted, "scope": None}))
    assert "investigate" in waiting.path
    assert "merge" not in waiting.path
    assert waiting.outcomes == ()

    actions = Scripted(
        {**scripted, "scope": {"spread": []}, "validate": AGREES, "communicate": {"s": 1}}
    )
    done = play(MALWARE, actions)
    assert done.path.count("merge") == 1
    assert set(done.path[2:4]) == {"investigate", "scope"}
    assert done.outcomes == (Outcome.VERDICT,)


def test_a_halt_stops_the_branch_and_is_reported():
    actions = Scripted({"triage": {"classification": "suspicious_login"}, "investigate": "halt"})
    result = play(LOGIN, actions)
    assert result.halts == ("investigate: limit",)
    assert result.outcomes == ()


def test_replays_are_deterministic():
    script = {
        "triage": {"classification": "suspicious_login"},
        "investigate": [INVESTIGATED, INVESTIGATED],
        "validate": [DISAGREES, AGREES],
        "communicate": {"summary": "s"},
    }
    first, second = play(LOGIN, Scripted(script)), play(LOGIN, Scripted(script))
    assert first == second


@pytest.mark.parametrize("node_id", ["data", "visits", "status"])
def test_graph_names_never_clash_with_state_keys(node_id):
    assert graph_name(node_id) != node_id
