# ADR-0029: A periodic job verifies every audit chain and alerts on a break

- Status: Accepted
- Date: 2026-12-13

## Context
The audit log is hash-chained per tenant (ADR-0003) and the database refuses
UPDATE, DELETE and TRUNCATE. Someone with owner rights can still switch the
guard off, and nothing re-checked the chains after writing them (B-503).

## Decision
1. **Incremental by default.** `ChainVerifier` lists the tenants with a
   chain, and for each reads from the last accepted event (the anchor)
   onward. The anchor event must still carry its accepted hash and match its
   contents; everything after it must link and hash correctly. Then the
   anchor moves to the newest event.
2. **Full runs** (`--full`) re-check every chain from genesis, which also
   catches an edit to an event before the anchor that left later hashes
   alone. Run them less often, for example daily.
3. **Alert and stay put.** A break raises an alert for that tenant (a
   structured error log, `alert.audit_chain_broken`, which log routing turns
   into a page or ticket; B-560) and leaves the anchor where it was, so the
   alert repeats every run until someone acts. Other tenants are unaffected.
4. **Anchors are stored** per tenant in `audit_verifications` (Postgres) or
   in memory. An anchor never moves backwards.
5. **Cross-tenant listing** (`AuditSink.tenants`) exists only for this job,
   which then reads each chain under that tenant's own context; it is on the
   reviewed list of system loops in the tenant-first signature check.
6. **Running it**: `make audit-verify` or `python -m
   securado.audit.verify_job [--full] [--interval SECONDS]`. One-shot mode
   exits 2 on any break, for cron.

## Consequences
- Detection, not prevention: the chain shows that something changed and
  where, not who did it. Database audit logging covers the who (deployment).
- A full run reads every event; at large volume it should page by seq.
