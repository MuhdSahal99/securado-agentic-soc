# ADR-0031: RP360 is the RiskPulse system of record; the agent layer talks HTTP to it

- Status: Accepted
- Date: 2026-12-14

## Context
The owner supplied the RP360 standalone bundle's API (closing B-002 for the
sandbox): `SOC-AGENT-ENDPOINTS.md`, `response-shapes.md`, `endpoints.md` and
`openapi.json`, kept in the project files under `rp360/`. RP360 holds the SOC
incident queue (synced from XSOAR), its workflow state machine, verdicts,
escalations, response actions and reports. The agent layer must pick up
incidents there and work them through to a report.

## Decision
1. **RP360 is RiskPulse.** An RP360 SOC incident (`SOC-0005783`) is our
   RiskPulse case. `riskpulse_client/rp360/` is the only code that knows
   RP360 paths, fields and states, and it maps them onto our types.
2. **Transport.** `Rp360Http` (httpx2, now a runtime dependency) sends JSON
   and maps RP360's `{"detail": {"code"}}` errors onto our error types by
   `code`, never by message: `version_conflict`, `illegal_transition` and
   `idempotency_conflict` get their own classes; `not_assignee`,
   `not_signer`, `senior_required` are policy denials; `commands_disabled`
   and other switched-off features are configuration errors; 5xx and
   transport failures are retryable; 501 and `source_unavailable` (features
   missing from the bundle) are terminal. Responses over 2 MB are refused.
3. **Tenancy.** One of our tenants maps to one RP360 pipeline
   (`SECURADO_RP360_TENANT_ID` -> `SECURADO_RP360_PIPELINE_ID`, both
   `securado` by default). Any other tenant is refused before a request.
4. **Ids in paths are checked.** Every id or path segment that goes into a
   URL must match a strict pattern first; tool arguments come from the model.
5. **Commands.** RP360 needs `expected_version` and an `Idempotency-Key` on
   every incident command. `Rp360Client.command` reads the version, sends
   the command keyed `<our idempotency key>:v<version>`, and re-reads and
   retries on `version_conflict` (at most 3 tries). A retry of our call
   against an unchanged incident replays RP360's answer. RP360 has no
   fencing token, so a cancelled run is stopped at the Tool Gateway only
   (B-207 stays open for RP360).
6. **Case creation** stays with RP360's own sync: `create_case` is refused.
7. **Auth.** The standalone bundle has none; every call runs as RP360 user
   `standalone`. `SECURADO_RISKPULSE_TOKEN` is optional and sent as a bearer
   token when set, for a future authenticated RP360.
8. **Testing.** `riskpulse_client/rp360/fake.py` is an in-memory RP360 that
   follows the documented contract (state machine, versions, idempotency,
   verdict rules, error shape). Tests run the real HTTP client against it.
   It is not RP360: the first run against the real bundle may show gaps
   (B-605).

## Consequences
- Writes change only the standalone bundle's own database; its XSOAR
  write-back is a dry run.
- The agents need `soc.commands` (and `soc.assign_others`, `soc.reports`)
  switched on in the bundle once; until then commands fail visibly as
  configuration errors.
