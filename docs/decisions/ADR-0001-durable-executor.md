# ADR-0001: Durable execution on our own Postgres state machine

- Status: Accepted
- Date: 2026-12-12

## Context
Runs must survive worker crashes, wait for approvals without holding a worker
or model, and be replayable. The spec allows LangGraph or Temporal later, and
forbids two retry owners.

## Decision
- Define a `DurableExecutor` interface (Phase 2). The first implementation is a
  thin state machine on PostgreSQL: checkpoints plus task leases.
- The run lifecycle is the explicit `TRANSITIONS` table in
  `contracts/run.py`. Terminal states have no exits.
- Every transition increments `Run.fencing_token`. Writes must present the
  current token (`Run.check_fencing`), so a cancelled, superseded or
  lease-lost worker loses mutation authority.
- The executor is the **only** retry owner. Gateways classify errors
  (`is_retryable`) but do not retry across a run boundary on their own.

## Consequences
- No external workflow engine to operate in early phases.
- Swapping in Temporal or LangGraph later means a new `DurableExecutor`
  adapter; contracts and harness code stay the same.
- We own lease expiry, scheduling and recovery logic, which needs careful
  crash tests in Phase 2.
