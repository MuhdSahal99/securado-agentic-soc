"""Replay of closed RP360 incidents and its scoring (Phase 7 Batch 6, ADR-0034)."""

import asyncio
import io
import json

import httpx2
import pytest
from test_rp360_flow import rp360_world
from use_case_suite import RISKPULSE
from use_case_support import ROOT, use_case_stack

from securado.evals import rp360_replay
from securado.evals.dataset import load_case
from securado.evals.rp360_replay import (
    ReplayItem,
    Score,
    replay,
    score,
    summarize,
    write_report,
)
from securado.riskpulse_client.rp360 import Rp360Client, Rp360Config, Rp360Http
from securado.riskpulse_client.rp360.fake import BASE_URL, FakeIncident, FakeRp360
from securado.riskpulse_client.rp360.replay import CloseLabel, close_label
from securado.runtime.local import LocalOptions
from securado.runtime.rp360_cli import run_live

CASE = load_case(ROOT / "fixtures" / "rp360" / "replay_scanner.yaml")


def replay_world(*incidents):
    fake = FakeRp360()
    for inc in incidents:
        fake.add(inc)
    http = httpx2.AsyncClient(base_url=BASE_URL, transport=fake.transport())
    client = Rp360Client(Rp360Http(http), Rp360Config(tenant_id=CASE.tenant, pipeline_id="p1"))
    options = LocalOptions(rp360=client, rp360_read_only=True)
    stack, model = use_case_stack(CASE, lambda _ids, _clock: options)
    return fake, client, stack, model


@pytest.mark.parametrize(
    ("proposed", "code", "expected"),
    [
        ("false_positive", "false_positive", Score.MATCH),
        ("true_positive", "false_positive", Score.MISMATCH),
        ("benign_true_positive", "approved_change", Score.MATCH),
        ("benign_true_positive", "true_positive", Score.MISMATCH),
        ("inconclusive", "true_positive", Score.ABSTAIN),
        (None, "true_positive", Score.ABSTAIN),
    ],
)
def test_score(proposed, code, expected):
    assert score(proposed, CloseLabel(code)) is expected


def test_close_label_needs_a_known_code():
    assert close_label({"source": {"close": {"code": "False_Positive", "attribution": "soc"}}}) == (
        CloseLabel("false_positive", "soc")
    )
    assert close_label({"source": {"close": {"code": "Resolved - misc"}}}) is None
    assert close_label({"source": {}}) is None


def test_summary_accuracy_counts_only_decided_items():
    items = [
        ReplayItem("a", "false_positive", "false_positive", Score.MATCH),
        ReplayItem("b", "true_positive", "false_positive", Score.MISMATCH),
        ReplayItem("c", "true_positive", None, Score.ABSTAIN),
    ]
    s = summarize(items)
    assert (s.match, s.mismatch, s.abstain, s.accuracy) == (1, 1, 1, 0.5)
    assert s.coverage == round(2 / 3, 4)
    assert s.confusion["false_positive -> true_positive"] == 1


def test_replay_scores_closed_incidents_read_only(tmp_path):
    incident = dict(CASE.incident)
    fake, client, stack, model = replay_world(
        FakeIncident("SOC-1", **incident),
        FakeIncident("SOC-2", **(incident | {"source_close_code": "true_positive"})),
        FakeIncident("SOC-3", **(incident | {"source_close_code": "Resolved - misc"})),
        FakeIncident("SOC-4", "Still open"),
    )
    assert stack.tools.describe(RISKPULSE, "rp360.incident.claim") is None
    assert stack.tools.describe(RISKPULSE, "case.add_note") is None

    items = asyncio.run(replay(stack, client, RISKPULSE, limit=10))
    by_id = {i.incident_id: i for i in items}
    assert set(by_id) == {"SOC-1", "SOC-2"}  # SOC-3 unlabelled, SOC-4 open
    assert by_id["SOC-1"].score is Score.MATCH
    assert by_id["SOC-2"].score is Score.MISMATCH

    # Nothing in RP360 changed, and the label never reached the model.
    assert all(m == "GET" for m, _ in fake.calls)
    for seen in model.requests:
        for message in seen.messages:
            text = message.content + json.dumps([u.model_dump() for u in message.tool_uses])
            assert "true_positive" not in text.replace("benign_true_positive", "")
            assert "source_close" not in text

    summary = write_report(tmp_path, items)
    assert summary.accuracy == 0.5
    assert json.loads((tmp_path / "report.json").read_text())["summary"]["total"] == 2


def test_replay_finishes_every_incident_in_a_batch():
    # 18 closed incidents need well over the worker's default 100 drives.
    incident = dict(CASE.incident)
    _, client, stack, _ = replay_world(*(FakeIncident(f"SOC-{n}", **incident) for n in range(18)))
    items = asyncio.run(replay(stack, client, RISKPULSE, limit=20))
    summary = summarize(items)
    assert summary.total == 18
    assert summary.match == 18
    assert summary.failed == 0
    assert summary.outcomes == {"verdict": 18}
    assert all(i.state == "succeeded" and i.reason == "verdict: reached done" for i in items)


def test_unfinished_runs_count_as_failed_not_silent_abstain(monkeypatch):
    monkeypatch.setattr(rp360_replay, "RUNS_PER_INCIDENT", 1)
    incident = dict(CASE.incident)
    _, client, stack, _ = replay_world(FakeIncident("SOC-1", **incident))
    [item] = asyncio.run(replay(stack, client, RISKPULSE, limit=5))
    assert item.score is Score.ABSTAIN
    assert item.error.startswith("unfinished: ")
    summary = summarize([item])
    assert summary.failed == 1
    assert summary.outcomes == {"unfinished": 1}


def test_cli_review_records_the_person_answer():
    fake, client, stack, _ = rp360_world()
    out = io.StringIO()
    code = asyncio.run(
        run_live(stack, client, limit=5, approver="lead-0", ask=lambda _q: "y", out=out)
    )
    assert code == 0
    assert "rp360.incident.verdict" in out.getvalue()
    [inc] = fake.incidents.values()
    assert inc.state == "resolved"
    assert json.loads(out.getvalue().strip().splitlines()[-1])["state"] == "succeeded"


def test_cli_without_approver_leaves_the_verdict_unsigned():
    fake, client, stack, _ = rp360_world()
    out = io.StringIO()
    asyncio.run(run_live(stack, client, limit=5, approver=None, ask=lambda _q: "y", out=out))
    [inc] = fake.incidents.values()
    assert inc.verdicts == [] and inc.state == "in_progress"
    assert "left open" in out.getvalue()
