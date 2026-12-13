# ADR-0022: Orchestrator on LangGraph, replayed over our executor

- Status: Accepted
- Date: 2026-12-13

## Context
ADR-0005 brings LangGraph in for the orchestration graph only and leaves one
choice to Phase 5: LangGraph either sits behind `DurableExecutor`, or uses an
in-memory checkpointer driven by it. Either way our executor must stay the
only owner of leases, retries and resumption, and every node that needs a
model, a tool or a person must call into our code.

## Decision
1. **No LangGraph checkpointer and no retry policy.** A workflow
   (ADR-0019) compiles to a LangGraph `StateGraph` (`orchestrator/graph.py`)
   with fan-out from `next`, joins, declarative branch conditions and loops
   bounded by `max_visits`. LangGraph only routes.
2. **Rounds replay from the start.** An orchestrator run is a normal run with
   role `orchestrator`. On each lease the Orchestrator (`runner.py`) plays a
   round: it runs the graph from its start node. Nodes call back into
   `RoundActions` (`actions.py`), which memoises each result per node and
   visit in **our** checkpoint (`OrchestratorState`): child run ids and
   results, approval ids, `llm` node answers. A replay reads them back; it
   never delegates twice, never opens a second approval and never asks the
   model again. A node whose child or approval is still pending stops its
   branch for this round; a join waits until all its branches arrived.
3. **The executor decides what happens next.** After a round:
   an end node or a halt finishes the run (SUCCEEDED, with a reconciled
   verdict proposal, ADR-0021); pending children park it with
   `wait_for_children` (a child that ends requeues it); a pending review alone
   parks it in WAITING_APPROVAL (the ApprovalService requeues it). Up to ten
   rounds run under one lease when a child ended meanwhile.
4. **Node calls go through our layers.** Agent nodes become child runs that
   the harness drives (tools, policy, approvals, budgets). Approval nodes open
   a request with the ApprovalService (action `orchestrator.review`, high
   write, rationale built from verdict values and counts, never model prose).
   `llm` nodes make one tool-less call through the LLM Gateway, inputs
   wrapped as untrusted data, answer checked against the node schema, cost
   charged to the tenant ledger.
5. **Halts escalate.** Reaching the delegation or cost cap, or a loop bound,
   halts the workflow; the run ends with outcome `escalate`. A failed child
   is recorded as `{failed: true, reason}` and the workflow routes on.
6. **Failures are explicit.** Unknown workflow, a workflow whose version
   changed while a run was in flight, or a round that ends without an end
   node and without anything pending fails the run, cancels running children
   and audits `orchestrator.failed`. A retryable error leaves the lease to
   expire, so the executor retries and counts the attempt.
7. **A worker dispatches by role** (`runtime/worker.py`): orchestrator runs to
   the Orchestrator, all others to the harness. The Agentic Gateway refuses
   to create orchestrator runs; they start from an incident (Batch 6).

## Consequences
- One retry owner, one source of execution state; LangGraph upgrades cannot
  change retry or resume behaviour.
- Replaying from the start costs a little CPU per round (no I/O for memoised
  nodes); workflows are small and bounded.
- Children of a cancelled orchestrator are cancelled only if the cancel
  lands while a round is running; a direct cascade on cancel is backlog B-552.
