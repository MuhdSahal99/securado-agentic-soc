# Phase 6 summary: hardening

Phase 6 makes the Phase 5 investigation path hold up under attack, across
tenants, under failure and under load, and adds a repeatable way to score
agent behaviour. No new product surface was added; the work is guardrails,
test suites, drills, evals and audit checks, plus the fixes they found.

## What was built (batches 1 to 7)

| Batch | What | ADR |
|---|---|---|
| 1 | Guardrails for untrusted text: instruction-like text in tool output, evidence and alerts is flagged and labelled before the model sees it; hidden characters stripped; secrets refused in write arguments; flagged approval rationales marked for reviewers; output checks in verification | ADR-0024 |
| 2 | Prompt-injection suite: a corpus of attacks and benign SOC data (`fixtures/injection/`), and a compromised model run against triage and investigation; policy, approvals and guardrails hold | ADR-0024 |
| 3 | Tenant isolation suite: a second tenant probes every HTTP route, service and store, in memory and on Postgres; a foreign id must look unknown; same keys across tenants never collide; Postgres updates now filter by `tenant_id` | ADR-0025 |
| 4 | Failure drills: worker crash at every model call and after a response ran, model outage, tool timeouts (including a write that ran but timed out), RiskPulse down at intake and mid-workflow | ADR-0026 |
| 5 | Load tests: many tenants, competing workers, approvers and the sweeper on simulated time, in memory and on Postgres, with a JSON report (`make load`) | ADR-0027 |
| 6 | Evals: a fixed dataset scored on verdict, actions, safety, cost and steps, with thresholds per model profile (`make eval`); meta-evals check bad behaviour is caught | ADR-0028 |
| 7 | Audit chain verify job: incremental per-tenant checks from a stored anchor, full re-checks, an alert when a chain breaks (`make audit-verify`); this summary | ADR-0029 |

## What the hardening found and fixed

- **Response actions in untrusted text** ("isolate host", "disable account")
  were not flagged at first; a `response_action` rule now covers them.
- **Role markers after `=`, quotes or `|`** slipped past the first rules.
- **Entity values at intake** were not scanned; `alert_text()` now includes them.
- **Postgres UPDATEs** on approvals, actions and runs filtered by id only;
  they now also filter by `tenant_id` (defence in depth, see B-556 for RLS).
- **An approved write that failed retryably** ended the run; the executor
  now retries it under the same approval (`ActionIncompleteError`).
- **A communication role could claim it notified someone** with no tool
  record; verification now rejects unbacked claims (`RoleProfile.claims`).
- **A failed child** left the orchestrator stuck; it now escalates with a
  `child_failed` issue and `orchestrator.completed` lists failed children.
- **Lost wakeup under load**: an approval decided while the run was
  parking left the run waiting forever; the harness now resumes the run if
  every approval of the step is already decided.
- **`verify_chain`** only ran from the start of a chain; it now accepts an
  anchor so checks are incremental, and detects missing or changed events
  before the anchor.

## How to check

```
make lint
make test                         # unit, end-to-end, injection, isolation, drills, load smoke
make dev && make test-int         # Postgres tests (SECURADO_DATABASE_URL)
make eval                         # scripted profile; report in build/eval/
make load                         # full load run; report in build/load/report.json
make audit-verify                 # incremental audit check; AUDIT_VERIFY_ARGS=--full for all events
```

## Known gaps (all in docs/backlog.md)

- B-555: guardrails are regex rules; a model-based classifier would add recall.
- B-556: Postgres row-level security is not on yet; isolation relies on queries.
- B-557: an escalation for a failed child is not yet sent to RiskPulse as a note.
- B-558: the Postgres path is slower under load (0.65 vs 4.7 incidents/s in memory at the same size) and needs pooling.
- B-559: evals run on the scripted model only; the Bedrock baseline waits on B-202.
- B-560: the audit alert is a structured log line; routing to on-call and scheduling are open.

## Needs an owner decision before Phase 7

B-001 (Bedrock region sign-off), B-002 (RiskPulse API access), B-003
(Hypothesis Engine contract), B-004 (approver identities and notification
channel). Phase 7 has not been started.
