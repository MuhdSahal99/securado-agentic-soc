# ADR-0017: MCP client for allow-listed external servers

- Status: Accepted
- Date: 2026-12-13

## Context
Spec §8: the MCP Gateway acts as a client to allow-listed external servers,
treats every external tool as untrusted, wraps it with the same registry and
policy, and allows no dynamic tool discovery into production without
manifest approval.

## Decision
1. An external tool is a normal Tool Gateway tool. It needs a reviewed
   manifest in `configs/tools/` (risk class, schemas, scopes, roles, limits)
   and a binding in `configs/mcp/servers.yaml` that maps it to one remote
   tool on one named server, for a fixed set of tenants.
2. Each binding pins the sha256 of the remote tool's input schema.
   `verify_allow_list` runs at startup: a missing manifest, a missing remote
   tool or a changed schema refuses the whole allow-list. Remote tools that
   are not bound are never listed or callable.
3. `McpToolAdapter` runs behind `RegistryToolGateway`, so authz, input
   schema, rate limit, approvals (a destructive external tool needs human
   approval like any other), idempotency, timeouts, output size and output
   schema all apply. It sends tenant, idempotency key and fencing token in
   the MCP request `_meta`, refuses tenants outside the server's list, and
   turns a remote `isError` into an explicit `mcp.remote_error` failure.
4. Remote output and text are untrusted: output that doesn't match the
   manifest's output schema is refused; the summary is labelled untrusted.
5. Transports are injected through `McpConnector`. The shipped allow-list is
   empty; real stdio/HTTP connectors with per-server credentials are B-407.

## Consequences
- Adding an external tool is a reviewed change (manifest + pinned binding).
- A provider silently changing its tool schema stops startup, not a run.
