# ADR-0020: Parent and child runs for delegation

- Status: Accepted
- Date: 2026-12-13

## Context
The orchestrator (spec section 7) delegates bounded tasks to roles. Each
delegated task is its own run (own budget, lease, fencing, audit), with
`Task.parent_run_id` pointing at the orchestrator's run. The orchestrator
must wait for children without holding a lease or polling, and must never
miss a child that ends while it is going to sleep.

## Decision
1. New run state `waiting_children`: `running -> waiting_children ->
   queued`, and it can be cancelled or failed like any waiting run. It is
   not claimable and counts as active for quotas.
2. `DurableExecutor.wait_for_children(lease, child_run_ids, reason)` parks
   the leased parent and releases its lease, unless one of the listed
   children has already ended, in which case nothing changes and the
   parent keeps its lease. Only the parent's own children (same tenant,
   `parent_run_id` = parent) can be awaited.
3. Any change that ends a child (finish, cancel, lease attempts used up)
   requeues its parent if it is waiting, in the same transaction, with
   attempts reset (waiting is not a failed attempt).
4. Postgres lock order: parking locks the parent row and then reads the
   children; ending a child locks the child row and then the parent row.
   Either the child's end is committed before the parent reads it (no
   park), or the child waits for the parent's lock and then wakes it. A
   race test runs this many times.
5. Delegated tasks show their `inputs` to the model inside an untrusted-data
   block, never in the system prompt (incident text is attacker-controlled).

## Consequences
- The executor stays the only retry owner; the orchestrator just resumes.
- Cancelling a parent does not cancel its children yet; the orchestrator
  does that (Phase 5 batch 5).
