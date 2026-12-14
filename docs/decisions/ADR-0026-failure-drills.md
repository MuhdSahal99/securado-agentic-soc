# ADR-0026: Failure drills, and what failure must look like

- Status: Accepted
- Date: 2026-12-13

## Context
Rules 6 to 8 say everything is bounded, failure is explicit and visible,
manual case work keeps working, and side effects are idempotent and fenced.
Phase 6 drills check this by breaking things in the use-case runs
(`tests/drills/`): a worker dies, the model provider fails, tools time out,
RiskPulse goes down. Faults are injected behind the real interfaces: a
fault-injecting LLMClient, a crashing mock action backend, and wrapped tool
adapters (`LocalOptions.backend`, `LocalOptions.wrap_adapter`). Crashes are a
BaseException, so none of our handlers run, and a lease is simply left
behind until it expires.

## Findings and decisions
1. **Worker crash at any model call** (every call of both use cases) and a
   crash right after the approved response ran: the next worker resumes from
   the checkpoint, the outcome matches a clean run, the response runs once
   (same idempotency key, backend dedupes), and the dead lease is fenced off.
   No change needed.
2. **An approved action that fails retryably was silently dropped.** The
   harness recorded it as a tool error, the model read past it, and the
   orchestration reported a verdict with escalate false while the action was
   approved but never executed. Now `ActionIncompleteError` (retryable)
   leaves the approval pending in the checkpoint and the executor retries
   the run; the same idempotency key makes a repeat safe even when the first
   attempt did happen. When retries run out the run fails and the
   orchestration escalates. `ToolRecord.retryable` records the flag.
3. **A failed write could be reported as done.** With RiskPulse down the
   communication role's note failed, yet its answer said `note_added: true`.
   Role profiles now declare `claims` (output field -> tool that must have
   succeeded in this run); verification rejects an unbacked claim.
4. **A failed child now escalates the case.** The verdict may still stand,
   but any failed child sets `escalate` and adds a `child_failed` issue, and
   `orchestrator.completed` lists the failed child runs.
5. **Retryable failures are audited.** Each one writes `run.attempt_failed`
   (code, attempt, max attempts, exhausted), so a run the executor later
   fails for exhausted retries has a visible trail.
6. **Model outage**: blips are absorbed by the LLM Gateway (3 attempts x
   primary and fallback); a failed call is retried by the executor; a long
   outage ends each run after `max_retries + 1` attempts and the
   orchestration escalates with an inconclusive verdict. Nothing executes.
7. **RiskPulse down**: intake answers 503 with Retry-After and starts no
   run; the alert can be re-sent. Manual notes work as soon as it is back.

## Consequences
- The escalation reaches people through the orchestration view and audit,
  not yet as a note in RiskPulse when RiskPulse itself or the communication
  role failed (B-557).
