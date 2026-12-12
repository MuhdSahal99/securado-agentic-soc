# ADR-0003: Per-tenant hash-chained audit log

- Status: Accepted
- Date: 2026-12-12

## Context
Audit must be append-only, tamper-evident, tenant-scoped, exportable, and must
never contain secrets.

## Decision
- One chain per tenant, not a global chain, so tenants can be exported or
  verified independently and one tenant's volume never blocks another.
- Each `AuditEvent` stores `seq`, `prev_hash` and `hash`. The hash is SHA-256
  over canonical JSON of every field except `hash` itself.
- Payloads are stored only as `payload_sha256`. The payload stays in its own
  store (or nowhere), so secrets cannot leak into the audit log.
- `verify_chain` checks genesis, contiguous seq, links and recomputed hashes,
  and reports the first broken index.
- In Postgres, triggers reject `UPDATE`, `DELETE` and `TRUNCATE`; appends take
  a per-tenant advisory lock, and `(tenant_id, seq)` is the primary key.

## Consequences
- Edits, deletions, reordering and re-sealed forgeries are detected.
- A superuser can still drop triggers. Real immutability needs external
  anchoring or WORM export (backlog B-007, B-503).
- Appends for one tenant are serialized; fine for expected volumes, to be
  load-tested in Phase 6.
