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


def summarize(items: Sequence[ReplayItem]) -> ReplaySummary:
    counts = Counter(i.score for i in items)
    decided = counts[Score.MATCH] + counts[Score.MISMATCH]
    confusion = Counter(f"{i.proposed or 'none'} -> {i.label}" for i in items)
    return ReplaySummary(
        total=len(items),
        match=counts[Score.MATCH],
        mismatch=counts[Score.MISMATCH],
        abstain=counts[Score.ABSTAIN],
        failed=sum(1 for i in items if i.error),
        accuracy=round(counts[Score.MATCH] / decided, 4) if decided else None,
        coverage=round(decided / len(items), 4) if items else None,
        confusion=dict(sorted(confusion.items())),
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
    await stack.worker("rp360-replay").run_until_idle()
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
    return ReplayItem(
        p.incident_id,
        p.label.code,
        proposed,
        score(proposed, p.label),
        run_id=p.run_id,
        state=view.state.value,
    )


def write_report(out: Path, items: Sequence[ReplayItem]) -> ReplaySummary:
    summary = summarize(items)
    out.mkdir(parents=True, exist_ok=True)
    body = {"summary": asdict(summary), "items": [asdict(i) for i in items]}
    (out / "report.json").write_text(json.dumps(body, indent=2, default=str), encoding="utf-8")
    return summary
