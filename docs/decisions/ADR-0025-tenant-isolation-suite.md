# ADR-0025: Tenant isolation is tested as one suite, and a foreign id looks unknown

- Status: Accepted
- Date: 2026-12-13

## Context
Rule 5 puts tenant_id in every request, key, queue, store and credential
scope. Each component already had its own tenant tests, but nothing checked
the platform as a whole, or that a refusal does not reveal that another
tenant's record exists.

## Decision
1. **One two-tenant world.** `tests/isolation/` runs a full acme scenario
   through the public surfaces (HTTP API, harness, approvals, Tool Gateway,
   intake, RiskPulse), then probes every record from globex. The same probes
   run on the in-memory stack and on the Postgres stores.
2. **A foreign id is indistinguishable from an unknown id.** Each HTTP probe
   is compared with a probe for a well-formed id that does not exist: same
   status, error code and message once the id is masked. Service probes must
   raise `NotFoundError`, never `TenantIsolationError`, whose distinct error
   code would confirm the record exists. `TenantIsolationError` stays for
   checks where the caller supplies the tenant itself (for example a
   ToolCall whose tenant_id differs from the caller's).
3. **Keys collide safely.** The same run idempotency key, intake dedupe key,
   tool idempotency key, rate-limit bucket, daily budget and active-run quota
   are separate per tenant. A property test drives random submissions from
   three tenants and checks no read crosses over.
4. **Tenant first, by signature.** Every public method of the stores and
   gateways takes a TenantContext, tenant_id or Lease first. The exceptions
   are the system loops that bind each item to its own tenant straight away:
   `DurableExecutor.acquire`/`acquire_run` (the Lease carries the tenant),
   `ApprovalStore.due` and `ApprovalService.sweep` (each request resolved
   under its own tenant), and `ApprovalService.status_of` (pure). Adding a
   method without a tenant fails the suite.
5. **Every Postgres table has a required tenant_id**, and every UPDATE now
   filters by tenant_id as well as id (defence in depth; the rows were
   already read under the tenant inside the same transaction).

## Consequences
- New stores and routes get isolation coverage by adding a probe, not a new
  test file.
- Row-level security in Postgres is still open (B-556); the suite would catch
  a query that forgot the tenant, but RLS would stop it at the database.
