# ADR-0034: Replay scoring on closed RP360 incidents, and the RP360 run command

Status: accepted (2026-12-14)

## Context

RP360 holds thousands of incidents an analyst already closed in XSOAR, each
with the analyst's close code (`source.close.code`). That is a ground-truth
label for every agent verdict, if the agents never see it. RP360 also runs
only on the user's machine, so the live flow needs a command to run there.

## Decision

1. **Replay is read-only.** `LocalOptions(rp360_read_only=True)` offers only
   RP360 read tools (and case reads); no write tool exists in that stack. The
   `rp360_replay` workflow runs triage, investigation and validation, and ends
   with the reconciled verdict proposal (or `escalate` if still disputed).
2. **The label stays out of reach.** `riskpulse_client/rp360/replay.py` and
   the scorer are the only code that reads `source.close`; read tools scrub it
   (ADR-0032) and intake never copies it.
3. **Scoring** (`evals/rp360_replay.py`): our verdict matches when the close
   code is in its accepted set: true_positive → {true_positive};
   false_positive → {false_positive}; benign_true_positive →
   {approved_change, false_positive, other}. Inconclusive, disputed or failed
   runs abstain. Accuracy = match / (match + mismatch); coverage = decided /
   total. Incidents whose close code is not a known RP360 code are skipped.
   Report: `build/rp360-replay/report.json`. Each item carries the run's
   outcome, its state reason and any failed agent runs with their reason;
   the summary counts outcomes and agent failures, and a run that did not
   finish counts as failed, not only as abstain. The worker gets
   `RUNS_PER_INCIDENT` drives per incident (one incident takes about 7 or
   more), so a batch is driven to the end.
4. **`python -m securado.runtime.rp360_cli`** (`make rp360-run`,
   `make rp360-replay`): builds the local stack with Claude Sonnet on Bedrock
   and the real RP360 from settings. `run` polls the queue, works the
   incidents, and shows each open approval to the person running it, who
   approves or rejects it as the SOC L2 approver (`--approver`); without it,
   nothing is approved. State is in memory for now. `check`
   (`make rp360-check`) sends one short request to Bedrock and prints the
   provider's own error, since the gateway logs only an error class.

## Consequences

- The first live replay gives a real accuracy baseline before any agent
  writes to an open incident.
- Runs parked on an approval do not survive the command; a durable setup uses
  the Postgres stores and the approvals API (B-607).
