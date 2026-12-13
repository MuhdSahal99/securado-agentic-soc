# ADR-0023: Incident intake and the Hypothesis Engine stub

- Status: Accepted
- Date: 2026-12-13

## Context
Phase 5 needs a way in: an alert arrives and an orchestrator run (ADR-0022)
must start for it, once. RiskPulse owns the case (rule 2). The Hypothesis
Engine contract is still open (B-003), but investigation needs competing
starting hypotheses to test.

## Decision
1. **Intake reads the case, never writes it.** `POST /v1/incidents` takes the
   alert plus the RiskPulse case id. Intake checks the case exists in the
   caller's tenant with a read (`get_case`), so a foreign or unknown case is a
   404. The case reference (id, title, severity) becomes workflow state as
   `case`; roles that write notes or proposed findings do so through the Tool
   Gateway.
2. **One run per tenant and dedupe key.** The orchestrator task's idempotency
   key is `incident:<dedupe_key>` (executor keys are per tenant). A repeated
   alert returns the existing run with 200; a new one returns 201 and audits
   `incident.received`. The active-run quota of the Agentic Gateway applies.
3. **Workflow selection** stays by source (`WorkflowCatalog.select`, B-551).
4. **Hypothesis Engine stub.** `StubHypothesisEngine` returns reviewed seed
   hypotheses per alert family from `configs/hypotheses/seeds.yaml` (identity:
   compromise vs legitimate travel or VPN; endpoint: malware vs benign
   detection; a default pair). It never reads the alert text, so untrusted
   alert content cannot shape the proposals. Hypotheses are proposals with
   status `proposed`; they reach the roles as `hypotheses` in workflow state.
5. **Progress view.** `GET /v1/orchestrations/{run_id}` (`runs:read`) shows
   the run state, rounds, cost, child runs per node and visit, approval ids
   and, once finished, the outcome and the proposed verdict (ADR-0021). It is
   404 for other tenants and for runs that are not orchestrations.
6. `incident`, `case`, `hypotheses` and `visits` are reserved node ids.

## Consequences
- RiskPulse stays the only place a case is created or changed; intake cannot
  start work on a case the tenant does not have.
- Swapping the stub for the real engine is a new `HypothesisEngine`
  implementation; the workflow input stays the same.
