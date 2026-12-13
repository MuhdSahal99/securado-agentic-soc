# ADR-0018: MVP role profiles and verified output for delegated tasks

- Status: Accepted
- Date: 2026-12-13

## Context
Spec section 7: the MVP roles are Triage, Investigation, Verdict Validation
and Communication. The orchestrator (Phase 5) must read each role's result
as data, and spec section 4 names `harness/verification.py` for completion,
schema and evidence-citation checks.

## Decision
1. One versioned profile per role in `configs/agents/`:
   - Triage: reads and case notes, `low_write` ceiling, `fast` tier.
   - Investigation: may propose response actions (policy and approvals
     decide), `standard` tier.
   - Verdict Validation: read-only, `deep` tier, its own prompt, so the
     challenge is independent of the investigation.
   - Communication: case notes, tickets and notifications, `low_write`
     ceiling, no response tools.
2. Each profile declares an `output_schema` (JSON Schema). A **delegated**
   task (one with `parent_run_id`) must end with a JSON object matching it.
   The schema is added to the system prompt for delegated tasks only. Direct
   analyst runs keep free-text answers.
3. Verification rejects answers that are not JSON, do not match the schema,
   or cite evidence ids (any key ending in `evidence_ids`) not collected in
   the run. The model gets the reasons and another try; after two rejected
   answers the run fails with `invalid_output` and escalates.
4. The verified JSON is stored as `final_output` in the run's checkpoint,
   next to the raw `final_answer`.

## Consequences
- The orchestrator reconciles typed data, not prose, and forged citations
  never reach a verdict.
- A model that cannot produce the format costs at most two extra steps.
