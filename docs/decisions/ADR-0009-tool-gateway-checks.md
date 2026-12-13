# ADR-0009: Tool Gateway check order, idempotency and failure shape

- Status: Accepted
- Date: 2026-12-13

## Context
Spec sections 8 and 12 require the Tool Gateway to validate schemas,
authorize, enforce idempotency and fencing, limit output, normalize results
and separate retryable from terminal errors. The order of checks decides
what a stale, foreign or confused caller can still do.

## Decision
1. Check order per call: tenant, run lookup plus fencing token (every call,
   reads included), manifest exists and has an adapter, version and risk
   class match the manifest, role allowed, scopes held, input schema, rate
   limit, then idempotency reservation for writes, then the adapter.
2. Two failure shapes:
   - Raised: tenant mismatch and fencing rejection (also when the adapter
     raises them). The worker must stop; nothing is written.
   - Returned as a `ToolResult`: everything the model or a retry can act on.
     Authz and schema problems are `denied`; adapter errors are `error` with
     the error code and `retryable` from the error taxonomy; timeouts are
     `timeout` and retryable; any unexpected adapter exception is a terminal
     `tool.internal_error`.
3. Writes reserve two keys: the harness's idempotency key and
   `run_id:tool:args_hash` (B-117), so a crash replay with a new tool-use id
   still runs the write once. Completed keys replay the stored invocation; a
   key reused with other args is a conflict; a key in flight is a retryable
   error. Retryable failures release the reservation; terminal ones are kept.
4. Reads are not cached: they always return fresh data.
5. Output larger than the manifest limit is replaced by a truncation marker
   (`output_truncated=true`); smaller output must match the output schema.
   Evidence from an adapter must carry the caller's tenant.
6. Every call, including denials and replays, writes one `tool.gateway`
   audit event with the args hash, never the args.

## Consequences
- The policy engine still decides allow / approve / deny before the gateway;
  the gateway is a second, independent line (defense in depth).
- Gateway-side fencing alone has a gap between check and side effect; B-207
  pushes the token downstream.
- In-memory idempotency and rate limiting are single-process (B-204, B-205).
