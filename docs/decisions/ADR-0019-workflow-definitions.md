# ADR-0019: Workflow definitions in YAML

- Status: Accepted
- Date: 2026-12-13

## Context
Spec section 7: workflows are YAML with nodes for deterministic steps, LLM
steps, agent steps, human approval, branch and join, so use cases can be
added without code changes. Workflows must stay bounded and reviewable.

## Decision
1. `configs/workflows/*.yaml`, loaded by `orchestrator/workflow.py`. Node
   kinds: `step` (a named deterministic function from a code registry, no
   code in YAML), `llm` (one model call, no tools, output schema),
   `agent` (a bounded task delegated to a role), `approval` (human decision,
   with a `rejected` route), `branch`, `join`, `end` (verdict, escalate or
   closed). A node with several `next` entries fans out; a `join` waits for
   the nodes it lists.
2. Agent nodes pass data to the child as `inputs` (dotted paths into the
   workflow state), never by pasting text into the objective, so incident
   text stays untrusted data and out of the system prompt.
3. Branch conditions are declarative (`path`, `op`, `value`, `all`, `any`);
   no expression evaluation. Missing values never match except `ne` and
   `exists: false`.
4. Load-time checks: unknown keys, dangling references, unreachable nodes,
   joins whose inputs don't lead to them, no end node, unknown roles or
   functions, node budgets above the role profile. Any node in a loop
   needs `max_visits` of 2 to 5, so every loop is bounded ("another
   bounded round"). The workflow also caps delegations and total cost.
5. Selection is deterministic: the first workflow (by name) listing the
   incident's source, else the single default workflow.

## Consequences
- A new use case is a reviewed YAML file; a broken one stops startup.
- AI-assisted or adaptive workflow selection is not in the MVP (B-551).
