# ADR-0032: RP360 agent tools, the verdict role, and human-approved verdicts

Status: accepted (2026-12-14)

## Context

RP360 (ADR-0031) is where incidents arrive, get triaged and get closed. The
agents must do that work through RP360 itself: read the incident and its
evidence, claim and start it, write notes, confirm triage, sign the verdict
and draft the incident report. RP360 resolved incidents also carry the
analyst's own close code, which is the ground truth used to score the agents
(Batch 6), so agents must never see it.

## Decision

1. **27 `rp360.*` tools** with reviewed manifests in `configs/tools/rp360.yaml`
   and adapters in `src/securado/tools/rp360/`. They run only through the Tool
   Gateway, like every other tool.
2. **Reads are evidence.** Each read returns a bounded view with an
   EvidenceRef (`rp360://pipeline/tool/target`). `scrub()` removes `close`,
   `closure`, `comparison`, `verdict`, `close_reason` and `closed_by` at every
   depth, clips strings to 2,000 characters and lists to 40 items. The verdict
   tool does not return RP360's comparison either.
3. **Risk classes.**
   - read: every read tool.
   - low_write: claim, start, note, severity, hold, release hold, triage
     complete, observable verdict, report draft, report submit.
   - high_write: sign the verdict, open an escalation, request a response
     action. These always need a SOC L2 approval (policy floor).
4. **Verdicts need a human.** The user chose this on 2026-12-14: an agent
   proposes the RP360 verdict; it is signed only after a SOC L2 approver
   agrees. Report submit only puts the report into RP360's review workflow; no
   agent publishes or sends a report.
5. **A new `verdict` role** (`configs/agents/verdict.yaml`) records triage
   complete and proposes the signed verdict, after investigation and its
   independent validation. Existing roles gain the RP360 tools that fit them.
   Policy rules allow each role's low_write RP360 tools by name; anything
   else stays default deny. Triage is denied `rp360.response.*` and
   `rp360.escalation.*`.
6. **Idempotency.** Writes carry our call's idempotency key to RP360, with
   the incident version appended for commands. The report tool derives one key
   per step from the call key, so a retried call reuses the same draft.

## Consequences

- In mock mode the RP360 tools have no adapters, so the gateway does not offer
  them and existing workflows are unchanged.
- A live run needs RP360's `soc.commands`, `soc.assign_others` and
  `soc.reports` flags on, on the user's machine (B-605).
