# ADR-0016: MCP server over the Tool Gateway

- Status: Accepted
- Date: 2026-12-13

## Context
Spec §8 asks the MCP Gateway to expose approved Tool Gateway tools as an MCP
server with tenant-scoped auth. An MCP caller must get no shortcut around the
policy engine, the approval flow, budgets, fencing or audit.

## Decision
1. An MCP session is a run. Opening one authenticates the bearer token
   (same auth as the Agentic Gateway), requires scope `mcp:connect`, submits
   a task marked `driver=mcp` and leases that exact run with the new
   `DurableExecutor.acquire_run`. Every tool call carries the run's tenant,
   run id and fencing token; closing the session finishes the run.
2. The harness worker refuses `driver=mcp` runs and fails them with
   "mcp session lost", so a dropped session never gets silently driven by a
   model loop.
3. Tools are listed and called through a `GovernedDispatcher`: the agent
   profile allow-list and permission ceiling decide what is visible, the
   policy engine decides each call, `REQUIRE_APPROVAL` opens (or reuses) an
   approval request, and execution goes through the Tool Gateway with its
   `ApprovalGate`. Changed arguments need a new approval.
4. The session context acts with the human caller's actor id, so the caller
   cannot approve their own request (separation of duties).
5. Results go back as JSON text plus structured content; anything other than
   a successful run is returned with `isError`.

## Consequences
- MCP and harness paths share one enforcement chain at the gateway.
- Sessions are built in-process; mounting on streamable HTTP is B-404.
- Policy/approval/invoke steps exist in both harness and dispatcher (B-405).
