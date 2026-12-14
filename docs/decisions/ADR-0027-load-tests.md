# ADR-0027: Load tests check correctness under concurrency; a fast approval wakes its run

- Status: Accepted
- Date: 2026-12-13

## Context
Phase 6 needs to know the platform stays correct with many tenants,
many incidents and workers competing for leases, and how fast it is without
model latency. A real model would dominate wall time, so the model stays
scripted and the numbers measure platform overhead.

## Decision
1. **One driver** (`tests/load/load_driver.py`): N tenants (each with its own
   copy of the mock fixtures), incidents of both use cases sent through
   intake, W worker threads leasing and driving runs, simulated approvers,
   and the approval sweeper running as it would when deployed (B-402). Time
   is simulated: when every worker is idle but work remains (a lease to
   expire, a rate-limit bucket to refill), the driver moves the clock on.
2. **Correctness is the gate.** Every incident must reach its expected
   verdict with no escalation, exactly one executed response per incident,
   every tenant's audit chain must verify, no worker may crash, and a
   flooding tenant must not delay any other tenant (simulated latency of the
   quiet tenants stays 0). Speed floors are opt-in
   (`LOAD_MIN_INCIDENTS_PER_SECOND`, `LOAD_MAX_P95_MS`) because wall time
   depends on the machine.
3. **Three sizes.** A small smoke run in `make test`; a Postgres run in the
   integration job (workers really compete via `FOR UPDATE SKIP LOCKED`);
   `make load` for the full size, with a JSON report in
   `build/load/report.json`.
4. **Fix: an approval decided before its run parks.** The load run found
   an incident stuck forever: an approver decided while the run was still
   RUNNING, so `ApprovalService` left it for the sweeper, and nothing woke
   the run once it parked. After parking, the harness now checks its
   step's approvals once more and resumes the run if none is pending.

## Baseline (2026-12-13, CI-class container, fake model, 8 workers)
| Backend  | Tenants x incidents (+ noisy) | Incidents | Incidents/s | p95 latency | Problems |
|----------|-------------------------------|-----------|-------------|-------------|----------|
| memory   | 25 x 4 (+20)                  | 120       | 4.2         | 28.4 s      | none     |
| memory   | 10 x 2 (+10)                  | 30        | 4.7         | 6.3 s       | none     |
| postgres | 10 x 2 (+10)                  | 30        | 0.65        | 44.8 s      | none     |

Latency is from intake to a final verdict with every incident sent at once,
so it mostly measures queueing. Each incident is about 13 model calls,
9 tool calls and 11 leases. The noisy tenant hit its own LLM and tool rate
limits and waited one or two simulated minutes; every other tenant finished
without waiting.

## Consequences
- Postgres is about 7 times slower than memory with the same work. One
  connection per call (B-502) is the likely cause; B-558 tracks profiling it.
- Per-tenant rate limits (LLM 120/min) cap one tenant at roughly 9
  incidents a minute with this script; that is the intended isolation, and
  the limits are per tenant in configs.
