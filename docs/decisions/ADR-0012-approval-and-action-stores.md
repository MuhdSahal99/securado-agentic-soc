# ADR-0012: Approval and action stores

- Status: Accepted
- Date: 2026-12-13

## Context
Phase 4 (spec sections 9 and 12) needs persisted approval waits, resume and
expiry, and CLAUDE.md rule 4 wants separate records for a response being
requested, approved, executed and verified. The contracts (`ApprovalRequest`,
`ActionRecord`) exist since Phase 1; they need durable storage.

## Decision
1. New package `securado.approvals` with `ApprovalStore` and `ActionStore`
   protocols, in-memory and Postgres implementations, and one shared
   contract test suite run against both.
2. Approval creation is idempotent per action (`UNIQUE (tenant_id,
   action_id)`), so a retried harness step never opens a second request.
3. Decisions are applied inside the store, under a row lock in Postgres,
   by the contract's own rules: one vote per approver, the requester can't
   approve, no votes after expiry or once resolved. Concurrent approvers
   are serialized; exactly one wins a single-approver request.
4. Expiry is computed from `expires_at`, not stored, so an expired request
   needs no background write to become expired. `due(now)` lists resolved
   requests (approved, rejected or expired) not yet handled, across tenants,
   for the resumer; `mark_handled` is called after the run is resumed, so a
   crash between the two only causes a harmless second resume attempt.
5. Action records are idempotent per idempotency key, and an update may only
   add stages: identity fields and any filled stage are final.
6. Every read is tenant-scoped; another tenant's approval or action is
   NotFound.

## Consequences
- RiskPulse still owns case truth; these tables hold execution and
  governance state only.
- Retention and archival of resolved approvals is not handled yet (B-401).
