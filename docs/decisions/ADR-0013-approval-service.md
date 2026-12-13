# ADR-0013: Approval service: who decides, expiry and resume

- Status: Accepted
- Date: 2026-12-13

## Context
Spec section 9: high_write and destructive actions need a named approver
group, destructive on critical assets needs two approvers. Spec section 12
Phase 4: persisted waits, resume and expiry.

## Decision
1. `harness/approvals.py` holds `ApprovalService` with `open`, `decide` and
   `sweep`, over the stores from ADR-0012 and the durable executor.
2. `open` records the requested action (agent stamp) and an approval
   request with the policy's approver group and required approvals. TTL
   comes from config by risk class (destructive 30 min, high_write 60,
   low_write 240). Both writes are idempotent, so a retried step is safe.
3. Only a human may decide, holding `approvals:decide` and
   `approver:<group>` scopes, in the request's tenant. The requester can
   never decide (contract rule), even with scopes. Each approver votes
   once; any reject rejects.
4. When a request resolves, an approval stamps the action record (human
   actor, approval id) and the run goes from WAITING_APPROVAL back to the
   queue. A rejection or expiry also resumes the run without a stamp, so the
   model learns the outcome and the run can finish or change course.
5. If the run has not parked yet, the request stays due and `sweep` resumes
   it later. A terminal run (e.g. cancelled) is just closed out. `sweep`
   also turns timeouts into `approval.expired` audit events.
6. Every step is audited: `approval.requested`, `approval.decided`,
   `approval.expired`.

## Consequences
- Group membership is carried as scopes on the caller's token for now;
  a directory lookup comes with OIDC (B-503).
- The sweep needs a scheduler; local runs call it directly (B-402).
