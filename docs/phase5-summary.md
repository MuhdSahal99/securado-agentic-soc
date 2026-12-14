# Phase 5 summary: orchestrator and roles

Phase 5 turns single governed runs into governed investigations. An alert on
a RiskPulse case starts one orchestrator run; the orchestrator follows a
reviewed workflow, delegates bounded tasks to four roles, waits for people
where policy or disagreement requires it, and ends with a **proposed**
verdict. RiskPulse and the analyst keep case truth.

## What was built (batches 1 to 7)

| Batch | What | ADR |
|---|---|---|
| 1 | Role profiles for triage, verdict validation and communication; delegated tasks must end with JSON that matches the role's output schema and cites only evidence collected in that run | ADR-0018 |
| 2 | Workflows as YAML (`configs/workflows/`), with load-time checks: no dangling or unreachable nodes, loops bounded, roles and functions known, budgets within profiles | ADR-0019 |
| 3 | Parent runs park in WAITING_CHILDREN; a child that ends requeues its parent | ADR-0020 |
| 4 | Delegation (child run per node and visit, idempotent), delegation and cost caps, reconciliation into one verdict | ADR-0021 |
| 5 | Orchestrator on LangGraph (routing only) replayed over our executor; worker that runs both orchestrator and agent runs | ADR-0022 |
| 6 | `POST /v1/incidents`, `GET /v1/orchestrations/{id}`, Hypothesis Engine stub, use-case fixtures | ADR-0023 |
| 7 | Use cases 1 and 2 end to end with mocks, in memory and on Postgres; docs | |

## How a case flows

```
RiskPulse alert + case id
  -> POST /v1/incidents          checks the case (read only), picks the workflow,
                                 seeds hypotheses, one run per dedupe key
  -> orchestrator run            each lease replays the LangGraph graph over
                                 memoised results in our checkpoint
       -> agent nodes            child runs in the harness: context, policy,
                                 approvals, budgets, Tool Gateway, verified JSON
       -> approval nodes         a human confirms when validation disagrees
       -> branch / join / loop   declarative, bounded
  -> end node                    reconciled verdict proposal, audit
                                 `orchestrator.completed`
  -> GET /v1/orchestrations/{id} progress, children, verdict proposal
```

The orchestrator never calls tools. LangGraph has no checkpointer and no
retry policy; our `DurableExecutor` is the only retry owner (ADR-0005).

## Use cases (spec section 10)

Both run end to end in `tests/use_cases/` with only the model scripted
(`fixtures/use_cases/*.yaml`); policy, approvals, the Tool Gateway, mock
tools, the executor and audit are the real code.

- **Impossible travel** (`suspicious_login`): triage, investigation tests
  compromise vs travel, proposes disabling the account; policy parks the
  child until a SOC L2 approver agrees; the account is disabled once, as
  approved; validation agrees; communication adds the case note. Verdict
  `true_positive`, validated.
- **Malware on host** (`malware_edr`): triage, then host investigation and
  spread scoping in parallel, joined; isolation is destructive and needs two
  SOC L3 approvers; validation agrees; note added. The alert's command line
  carries a prompt-injection attempt; the test checks alert text only ever
  reaches the model inside `<untrusted_data>` blocks.

Each run checks: case still open in RiskPulse, the response ran exactly once
with its approval id, every child within budget, audit chain intact.

## How to check

```
make lint
make test                         # 495 unit and end-to-end tests
make dev && make test-int         # 47 Postgres tests (SECURADO_DATABASE_URL)
```

## Known gaps (all in docs/backlog.md)

- B-116: the loop sends no asset criticality or confidence to policy, so
  destructive actions always need two approvers and `case.propose_finding`
  (min confidence 0.5) is denied. The use cases record findings in the role
  output instead.
- B-552: cancelling an orchestrator does not cancel its children at once.
- B-553: a review decided while children are pending is picked up by the sweeper.
- B-554 / B-208: a replay at the active-run quota gets 429.
- B-003: the Hypothesis Engine is a stub with reviewed seeds.
- B-551: workflows are selected by alert source only.

## Needs an owner decision before Phase 6

B-001 (Bedrock region sign-off), B-002 (RiskPulse API access), B-003
(Hypothesis Engine contract), B-004 (approver identities and notification
channel). Phase 6 (hardening, evals, guardrails) has not been started.
