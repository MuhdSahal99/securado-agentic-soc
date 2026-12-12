# ADR-0005: Own harness and executor now; LangGraph only for orchestration in Phase 5

- Status: Accepted (owner agreed, 2026-12-12)
- Date: 2026-12-12

## Context
The harness holds the controls a security product must trust most: the policy
engine, approvals, fencing tokens, budgets and audit. LangGraph was proposed
as the runtime. LangGraph has its own checkpointer and retry behaviour, and
the spec forbids two retry owners (duplicate side effects such as isolating a
host twice). Phase 2 needs one loop, budgets and a policy check.

## Decision
1. Phase 2 builds our own agent loop (`harness/loop.py`) and our own
   `DurableExecutor` on Postgres (ADR-0001). No LangGraph dependency in
   Phase 2 to Phase 4.
2. LangGraph is planned for **Phase 5, for the orchestration graph only**
   (Triage, Investigation, Verdict Validation, Communication, with branches,
   joins and human-in-the-loop nodes).
3. When it arrives, every LangGraph node that needs a model or a tool calls
   **into our harness**, which calls the LLM Gateway and Tool Gateway. The
   policy engine, approvals, fencing, budgets and audit stay our code.
4. LangGraph's checkpointer must not retry steps. Our executor stays the only
   retry owner; LangGraph either sits behind `DurableExecutor` or uses an
   in-memory checkpointer driven by it. The Phase 5 ADR picks one.

## Consequences
- Safety controls are explicit, small and unit-tested, and do not change when
  a framework is upgraded.
- We maintain the loop and executor ourselves (about a few hundred lines).
- Adding LangGraph in Phase 5 is an adapter behind the orchestrator and
  `DurableExecutor` interfaces, not a rewrite.
