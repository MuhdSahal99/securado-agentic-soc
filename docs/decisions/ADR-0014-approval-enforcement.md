# ADR-0014: Approvals are enforced in the harness and again in the Tool Gateway

- Status: Accepted
- Date: 2026-12-13

## Context
Phase 4 acceptance: a destructive tool can't run without approval in any
test path. The harness asks the policy engine before each call, but a
check that lives only in the loop is bypassed by anything that calls the
Tool Gateway another way (a bug, a future workflow step, an MCP client).

## Decision
1. Harness: on REQUIRE_APPROVAL it opens an approval through
   `ApprovalService` (action record plus request, idempotent on run, tool
   and args hash), stores the approval id on the tool record, checkpoints
   with `parked_at`, and parks the run.
2. On resume, before the next model call, the harness resolves each parked
   record. Approved: it runs the exact stored call (args from the
   checkpoint, hash re-checked) with the approval id attached. Rejected or
   expired: the record becomes DENIED with rule `approval.rejected` or
   `approval.expired`, and the model is told it was not granted. Still
   pending: nothing runs and the model is told it is still waiting.
3. Tool Gateway: `ApprovalGate` runs after schema and rate checks. A
   high_write or destructive call without an approval id is denied
   (`tool.approval_required`). Any call carrying an approval id must match
   an APPROVED request in the same tenant and run whose action has the same
   tool and args hash, else `tool.approval_invalid`. After a non-retryable
   result the action record gets its `executed` stamp.
4. Time parked for approval is not charged to the run's wall-time budget;
   the approval TTL bounds the wait instead.

## Consequences
- An approval authorizes one tool with one exact argument set in one run.
  Changing anything needs a new approval.
- `ToolCall` and `ToolRecord` gain an optional `approval_id`.
