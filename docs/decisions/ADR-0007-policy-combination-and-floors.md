# ADR-0007: Policy rules combine most-restrictive-first, with code floors

- Status: Accepted
- Date: 2026-12-12

## Context
Spec section 9 wants a default-deny policy engine with YAML rules by tenant,
role, tool, risk class, asset criticality, time and confidence, decisions
logged with the matched rule, and exhaustive and property tests. First-match
rule lists are easy to break by reordering a file.

## Decision
1. Every matching rule counts. The result is the most restrictive:
   DENY, then REQUIRE_APPROVAL (the rule needing most approvers; ties break
   on rule id), then ALLOW. No match means DENY (`default.deny`). Rule order
   in the file never changes a decision.
2. Two floors are enforced in code after combination, whatever the YAML says:
   `high_write` and `destructive` are never auto-allowed
   (`floor.high_risk_requires_approval`), and `destructive` on a `critical`
   or `unknown` asset needs at least two approvers.
3. Loading also rejects an `allow` rule that does not limit itself to `read`
   or `low_write`, so a bad file fails at startup, not at runtime.
4. Facts in `PolicyInput` (role, risk class, asset criticality, confidence)
   come from the harness and the tool registry, never from the model's text.
   Unknown asset criticality is treated like critical.
5. Each `PolicyDecision` carries the policy version, the deciding rule id and
   all matched rule ids, for audit and traces.

## Consequences
- A broad DENY rule always wins, which makes "block X for tenant Y" simple and
  safe. Granting an exception means narrowing the DENY rule, not adding an
  ALLOW rule above it.
- Property tests cover order independence, deny monotonicity, tenant scoping
  and both floors.
