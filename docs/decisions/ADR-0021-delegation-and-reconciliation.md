# ADR-0021: Delegation and reconciliation rules

- Status: Accepted
- Date: 2026-12-13

## Context
Spec section 7: the orchestrator delegates bounded tasks, reconciles their
results and decides: another bounded round, escalate to a human, or propose
a verdict. It never calls tools itself.

## Decision
1. An agent node becomes a child run: objective from the workflow, inputs
   from state paths, budget from the node (if set) or the role profile,
   `parent_run_id` set, and idempotency key `parent:node:visit`, so a
   replayed orchestrator step finds the same child. New delegations are
   audited as `orchestrator.delegated`.
2. A child counts as succeeded only if it finished SUCCEEDED with verified
   JSON output (ADR-0018). Anything else is a failure with a reason.
3. Each workflow caps delegations and total child cost; reaching either cap
   stops delegating.
4. Reconciliation: the first investigation node (workflow order) with a
   verdict is primary; findings of all investigation nodes are merged and
   deduplicated; approval ids are collected. The verdict is proposed only
   if the latest validation agrees on the same verdict, or a human approved
   it at an approval node. Otherwise the verdict is `inconclusive` and the
   case escalates.
5. Deterministic steps are pure functions over the workflow state
   (`orchestrator/functions.py`), registered by name.

## Consequences
- Every verdict the system proposes was either independently validated or
  confirmed by a person.
- The verdict is a proposal to RiskPulse and the analyst, not case truth.
