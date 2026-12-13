# ADR-0015: Approvals API on the Agentic Gateway

- Status: Accepted
- Date: 2026-12-13

## Context
Approvers need to see pending requests and decide them. The decision logic
lives in `ApprovalService` (ADR-0013); this is its HTTP surface.

## Decision
1. Routes under `/v1/approvals` on the same FastAPI app and the same bearer
   authentication as runs: list open requests of the caller's tenant, read
   one with its votes, and post a decision (`approve` or `reject` plus an
   optional comment).
2. Reading needs `approvals:read`. Deciding needs a human caller with
   `approvals:decide` and `approver:<group>`; the service enforces this, the
   route only maps errors (403 without rights, 404 for another tenant, 422
   when no longer pending or the approver already voted).
3. The view shows status, risk class, approver group, required and given
   approvals, expiry, the agent's action summary and rationale, and
   evidence ids. Summary and rationale come from the agent's proposal and
   are shown as data, never rendered as instructions or HTML.
4. A decision that resolves the request wakes the run in the same call;
   the worker then runs the approved call or records the refusal.

## Consequences
- An approval UI can be built on these routes alone.
- Notifications to approvers (chat, email) are not sent yet (B-403).
