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

## Update (Phase 2)
- Lease and fencing rules live once, as pure functions in `executor/core.py`.
  Every adapter (in-memory, Postgres, a later LangGraph or Temporal one)
  applies them, so the rules can't drift between implementations.
- A run whose lease expires is reclaimed by the next `acquire`
  (RUNNING -> QUEUED -> RUNNING, two fencing bumps). Each claim is an attempt;
  after `Budget.max_retries + 1` attempts the run fails with
  "retries exhausted after lease expiry".
- A worker write needs the current fencing token, the same lease owner and an
  unexpired lease. Cancel is a human override that needs no lease.
- `WAITING_APPROVAL -> QUEUED` is now a legal transition: a decided approval
  puts the run back in the queue for any worker, and no worker waits.
