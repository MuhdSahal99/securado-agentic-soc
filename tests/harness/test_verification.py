"""Verified structured output for delegated tasks, and the four role profiles."""

import json
from pathlib import Path

import pytest
from loop_support import CTX, make_rig, once, submit

from securado.common.errors import ConfigurationError
from securado.contracts.run import RunState
from securado.contracts.tool_call import RiskClass
from securado.executor.memory import InMemoryExecutor
from securado.gateways.llm.fake import CallTool, Reply, Say, shown_evidence_ids
from securado.gateways.tool.registry import load_registry
from securado.harness.context import build_system, load_role_profile
from securado.harness.state import HarnessState
from securado.harness.verification import parse_answer, verify_output

ROOT = Path(__file__).parents[2]
PARENT = "run_" + "0" * 24 + "99"
SCHEMA = {
    "type": "object",
    "required": ["verdict", "findings"],
    "properties": {
        "verdict": {"enum": ["benign", "malicious"]},
        "findings": {
            "type": "array",
            "items": {"type": "object", "properties": {"evidence_ids": {"type": "array"}}},
        },
    },
}
PROFILES = {p.stem: load_role_profile(p) for p in sorted((ROOT / "configs" / "agents").glob("*"))}


def investigation_answer(evidence_ids):
    return json.dumps(
        {
            "verdict": "false_positive",
            "summary": "Sign-in came from the corporate VPN egress.",
            "hypotheses": [
                {
                    "statement": "Travel via VPN",
                    "confidence": 0.8,
                    "status": "supported",
                    "supporting_evidence_ids": evidence_ids,
                }
            ],
            "findings": [
                {"statement": "VPN egress", "confidence": 0.8, "evidence_ids": evidence_ids}
            ],
        }
    )


CITE_SHOWN = Reply(lambda request: Say(investigation_answer(shown_evidence_ids(request))))


# --- verify_output -------------------------------------------------------


def test_valid_answer_is_accepted_even_in_a_code_fence():
    text = '```json\n{"verdict": "benign", "findings": [{"evidence_ids": ["evd_1"]}]}\n```'
    output, problems = verify_output(text, SCHEMA, {"evd_1"})
    assert problems == []
    assert output["verdict"] == "benign"


@pytest.mark.parametrize(
    ("text", "expected"),
    [
        ("The host is fine.", "not a JSON object"),
        ("[1, 2]", "not a JSON object"),
        ('{"verdict": "maybe", "findings": []}', "verdict"),
        ('{"findings": []}', "'verdict' is a required property"),
    ],
)
def test_invalid_answers_are_explained(text, expected):
    _, problems = verify_output(text, SCHEMA, set())
    assert any(expected in p for p in problems)


def test_citations_must_come_from_this_run():
    text = '{"verdict": "benign", "findings": [{"evidence_ids": ["evd_1", "evd_forged"]}]}'
    _, problems = verify_output(text, SCHEMA, {"evd_1"})
    assert problems == ["cites evidence ids not collected in this run: evd_forged"]


def test_parse_rejects_non_json():
    with pytest.raises(ValueError):
        parse_answer("not json")


# --- in the loop ---------------------------------------------------------


@pytest.fixture
def executor(ids, clock):
    return InMemoryExecutor(ids, clock)


def state_of(executor, run_id):
    return HarnessState.model_validate(executor.latest_checkpoint(CTX, run_id).payload)


def test_prose_is_sent_back_then_verified_json_is_kept(executor, ids, clock):
    record = submit(executor, ids, clock, parent=PARENT)
    script = [CallTool("evidence.query", {"query": "signin"}), Say("Benign, VPN."), CITE_SHOWN]
    rig = make_rig(executor, ids, clock, script)
    assert once(rig, "w1").state is RunState.SUCCEEDED
    state = state_of(executor, record.id)
    assert state.steps[1].output_errors == ("the answer is not a JSON object",)
    assert "not accepted" in rig.llm.requests[2].messages[-1].content
    assert state.final_output["verdict"] == "false_positive"
    assert state.final_output["findings"][0]["evidence_ids"] == list(state.evidence_ids)


def test_forged_citations_fail_the_run_after_two_tries(executor, ids, clock):
    record = submit(executor, ids, clock, parent=PARENT)
    forged = Say(investigation_answer(["evd_01J00000000000000000000000"]))
    rig = make_rig(executor, ids, clock, [forged, forged])
    outcome = once(rig, "w1")
    assert outcome.state is RunState.FAILED
    assert outcome.reason.startswith("final answer rejected 2 times")
    assert state_of(executor, record.id).final_answer is None


def test_direct_runs_keep_free_text_answers(executor, ids, clock):
    submit(executor, ids, clock)
    rig = make_rig(executor, ids, clock, [Say("Benign: VPN egress.")])
    assert once(rig, "w1").state is RunState.SUCCEEDED
    assert "Required output" not in rig.llm.requests[0].system


def test_delegated_prompt_carries_the_output_schema(executor, ids, clock):
    record = submit(executor, ids, clock, parent=PARENT)
    task = executor.get(CTX, record.id).task
    system = build_system(PROFILES["investigation"], task, "")
    assert "# Required output" in system and '"findings"' in system


# --- role profiles -------------------------------------------------------

REGISTRY = load_registry(ROOT / "configs" / "tools")


@pytest.mark.parametrize("name", sorted(PROFILES))
def test_profile_tools_exist_for_the_role_and_scopes_cover_them(name):
    profile = PROFILES[name]
    assert profile.output_schema is not None
    for tool in profile.allowed_tools:
        manifest = REGISTRY.get(tool)
        assert manifest is not None, tool
        assert profile.role in manifest.allowed_roles, tool
        assert manifest.required_scopes <= profile.scopes, tool


def test_only_investigation_may_propose_response_actions():
    for name, profile in PROFILES.items():
        responses = [
            t for t in profile.allowed_tools if REGISTRY.get(t).is_write and "response" in t
        ]
        assert bool(responses) == (name == "investigation"), name
    assert PROFILES["communication"].risk_ceiling is RiskClass.LOW_WRITE
    assert PROFILES["verdict_validation"].risk_ceiling is RiskClass.READ
    assert PROFILES["verdict_validation"].model_tier != PROFILES["investigation"].model_tier


CLAIM_SCHEMA = {
    "type": "object",
    "properties": {"note_added": {"type": "boolean"}, "summary": {"type": "string"}},
}


def test_a_claim_needs_a_successful_call_of_its_tool():
    answer = json.dumps({"summary": "done", "note_added": True})
    claims = {"note_added": "case.add_note"}
    _, problems = verify_output(answer, CLAIM_SCHEMA, (), claims, succeeded=())
    assert problems == ["note_added is claimed but case.add_note did not succeed in this run"]
    _, problems = verify_output(answer, CLAIM_SCHEMA, (), claims, succeeded={"case.add_note"})
    assert problems == []
    honest = json.dumps({"summary": "could not add the note", "note_added": False})
    assert verify_output(honest, CLAIM_SCHEMA, (), claims)[1] == []


def test_profile_claims_must_name_known_fields_and_allowed_tools(tmp_path):
    source = (ROOT / "configs" / "agents" / "communication.yaml").read_text()
    bad = tmp_path / "communication.yaml"
    bad.write_text(source + "  ticket_id_x: response.isolate_host\n")
    with pytest.raises(ConfigurationError, match="claims"):
        load_role_profile(bad)
    assert PROFILES["communication"].claims["note_added"] == "case.add_note"
