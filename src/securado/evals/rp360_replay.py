"""Replay closed RP360 incidents and score the agents' verdicts (ADR-0034).

The agents run the read-only rp360_replay workflow. Their proposed verdict is
then compared with how the human analyst closed the incident. That label is
read here, never by an agent.
"""

import json
from collections import Counter
from collections.abc import Mapping, Sequence
from dataclasses import asdict, dataclass, field
from enum import StrEnum
from pathlib import Path

from securado.common.errors import SecuradoError
from securado.common.tenancy import TenantContext
from securado.contracts.run import TERMINAL_STATES
from securado.orchestrator.intake import IncidentIntake
from securado.orchestrator.workflow import Outcome
from securado.riskpulse_client.rp360.client import Rp360Client
from securado.riskpulse_client.rp360.intake import intake_fields
from securado.riskpulse_client.rp360.replay import (
    REPLAY_SOURCE,
    CloseLabel,
    close_label,
    resolved_rows,
)
from securado.runtime.local import LocalStack
from securado.runtime.worker import RUNS_PER_INCIDENT

ACCEPTS: Mapping[str, frozenset[str]] = {
    "true_positive": frozenset({"true_positive"}),
    "false_positive": frozenset({"false_positive"}),
    # Real activity that is expected or authorised: analysts close it as an
    # approved change, a client-attributed false positive, or other.
    "benign_true_positive": frozenset({"approved_change", "false_positive", "other"}),
}
"""Our verdict -> the RP360 close codes that count as agreeing with it."""


class Score(StrEnum):
    MATCH = "match"
    MISMATCH = "mismatch"
    ABSTAIN = "abstain"
    """Inconclusive, disputed, or the run did not finish: no verdict to score."""


def score(proposed: str | None, label: CloseLabel) -> Score:
    if proposed is None or proposed not in ACCEPTS:
        return Score.ABSTAIN
    return Score.MATCH if label.code in ACCEPTS[proposed] else Score.MISMATCH


@dataclass(frozen=True)
class ReplayItem:
    incident_id: str
    label: str
    proposed: str | None
    score: Score
    run_id: str = ""
    state: str = ""
    error: str = ""
    outcome: str = ""
    """verdict, escalate or closed; empty when the run did not finish."""
    reason: str = ""
    """Why the run ended where it did (the run's state reason)."""
    child_failures: tuple[str, ...] = ()
    """"node: reason" for each agent run that failed, e.g. a Bedrock error."""


@dataclass(frozen=True)
class ReplaySummary:
    total: int
    match: int
    mismatch: int
    abstain: int
    failed: int
    accuracy: float | None
    """match / (match + mismatch); None when nothing was decided."""
    coverage: float | None
    """Decided / total."""
    confusion: dict[str, int] = field(default_factory=dict)
    """"proposed -> label" counts."""
    outcomes: dict[str, int] = field(default_factory=dict)
    """How the runs ended: verdict, escalate, closed or unfinished."""
    child_failures: dict[str, int] = field(default_factory=dict)
    """Agent failures by reason, so a broken model call shows up here."""


def summarize(items: Sequence[ReplayItem]) -> ReplaySummary:
    counts = Counter(i.score for i in items)
    decided = counts[Score.MATCH] + counts[Score.MISMATCH]
    confusion = Counter(f"{i.proposed or 'none'} -> {i.label}" for i in items)
    outcomes = Counter(i.outcome or "unfinished" for i in items)
    failures = Counter(f.partition(": ")[2] or f for i in items for f in i.child_failures)
    return ReplaySummary(
        total=len(items),
        match=counts[Score.MATCH],
        mismatch=counts[Score.MISMATCH],
        abstain=counts[Score.ABSTAIN],
        failed=sum(1 for i in items if i.error),
        accuracy=round(counts[Score.MATCH] / decided, 4) if decided else None,
        coverage=round(decided / len(items), 4) if items else None,
        confusion=dict(sorted(confusion.items())),
        outcomes=dict(sorted(outcomes.items())),
        child_failures=dict(failures.most_common()),
    )


@dataclass
class _Pending:
    incident_id: str
    label: CloseLabel
    run_id: str = ""
    error: str = ""


async def replay(
    stack: LocalStack, client: Rp360Client, ctx: TenantContext, *, limit: int
) -> list[ReplayItem]:
    """Start one read-only run per labelled closed incident, drive them, score them."""
    pending: list[_Pending] = []
    for row in await resolved_rows(client, ctx, limit):
        incident_id = str(row["id"])
        try:
            label = close_label(await client.incident(ctx, incident_id))
            if label is None:
                continue
            item = _Pending(incident_id, label)
            pending.append(item)
            brief = await client.v3_incident(ctx, incident_id, "brief")
            observables = await client.v3_incident(ctx, incident_id, "observables")
            fields = intake_fields(
                row, brief, observables, client.config.pipeline_id, source=REPLAY_SOURCE
            )
            item.run_id = (await stack.intake.receive(ctx, IncidentIntake(**fields))).run_id
        except SecuradoError as exc:
            if pending and pending[-1].incident_id == incident_id:
                pending[-1].error = exc.code
    started = sum(1 for p in pending if p.run_id)
    await stack.worker("rp360-replay").run_until_idle(max_runs=RUNS_PER_INCIDENT * max(started, 1))
    return [_result(stack, ctx, p) for p in pending]


def _result(stack: LocalStack, ctx: TenantContext, p: _Pending) -> ReplayItem:
    if not p.run_id:
        return ReplayItem(p.incident_id, p.label.code, None, Score.ABSTAIN, error=p.error)
    view = stack.intake.orchestration(ctx, p.run_id)
    proposed = (
        view.verdict.verdict
        if view.verdict is not None and view.outcome is Outcome.VERDICT
        else None
    )
    issues = view.verdict.issues if view.verdict is not None else ()
    failures = tuple(
        f"{i.get('child_failed')}: {i.get('reason') or 'no reason'}"
        for i in issues
        if i.get("child_failed")
    )
    finished = view.state in TERMINAL_STATES
    return ReplayItem(
        p.incident_id,
        p.label.code,
        proposed,
        score(proposed, p.label),
        run_id=p.run_id,
        state=view.state.value,
        error="" if finished else f"unfinished: {view.state.value}",
        outcome=view.outcome.value if view.outcome is not None else "",
        reason=view.state_reason or "",
        child_failures=failures,
    )


def write_report(out: Path, items: Sequence[ReplayItem]) -> ReplaySummary:
    summary = summarize(items)
    out.mkdir(parents=True, exist_ok=True)
    body = {"summary": asdict(summary), "items": [asdict(i) for i in items]}
    (out / "report.json").write_text(json.dumps(body, indent=2, default=str), encoding="utf-8")
    return summary
