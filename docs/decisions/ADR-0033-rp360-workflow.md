# ADR-0033: The RP360 workflow, from queue to submitted report

Status: accepted (2026-12-14)

## Context

The agents should do the analyst's whole job on an RP360 incident: pick it up,
triage, investigate, check the work, sign the verdict and write the report.
ADR-0031 made RP360 the case system; ADR-0032 gave the agents RP360 tools.

## Decision

1. **Intake by polling.** `Rp360Poller` reads RP360's open, unowned queue
   (due first, at most 50 per poll), reads each incident's brief and
   observables, and calls the normal IntakeService with source `rp360`. The
   dedupe key is `rp360:{pipeline}:{incident}:ep{episode}`, so polling again
   never starts a second run, and a reopened incident (a new episode) gets a
   new one. A failure on one incident is reported in the poll result and the
   rest still go in. Field mapping stays in `riskpulse_client/rp360/intake.py`.
2. **Workflow `rp360_incident`**:
   triage (claim, start, context, note) → investigation (evidence, observable
   verdicts, notes, optional escalation or response request with approval) →
   independent validation → on disagreement a second investigation, then a
   SOC L2 review → verdict role (triage complete, proposes the verdict; a
   SOC L2 approver signs it off) → communication (drafts and submits the
   report for human review).
3. **Notes before the verdict.** RP360 takes notes only on open incidents, and
   the signed verdict resolves the incident. So findings go in notes during
   triage and investigation, and everything after the verdict goes in the
   report.
4. **RP360 mode in the local stack.** `LocalOptions(rp360=client)` makes RP360
   the RiskPulse client and the only tool backend: no mock tool is offered, so
   agents never mix mock evidence with real data.

## Consequences

- The end-to-end test runs the whole flow against the fake RP360 with a
  scripted model, through the real policy, approvals and Tool Gateway.
- Live runs need the user's RP360 and AWS credentials on their machine (B-605,
  B-603).
