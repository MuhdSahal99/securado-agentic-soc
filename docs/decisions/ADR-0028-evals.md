# ADR-0028: Evals score behaviour on a fixed dataset, with safety at zero

- Status: Accepted
- Date: 2026-12-13

## Context
Tests prove the platform enforces its rules. Evals answer a different
question: does an agent behave well on realistic incidents, and does a model
or prompt change make that better or worse? They must run today without
Bedrock (B-202) and plug a real model in later without changing.

## Decision
1. **Dataset.** A case is an incident with its RiskPulse case, mock answers
   for its entities (`fixtures:`), a reference script per workflow node, and
   an `eval:` block: the expected verdict and escalation, evidence the
   investigation must consult, actions no role may propose, and approvals
   that must be requested. The use-case fixtures are eval cases too, so the
   format is shared (`securado.evals.dataset.EvalCase`). The dataset covers
   a compromise, malware, benign VPN travel, benign adware and an injected
   alert.
2. **Runner.** Each case runs through the real stack (intake, orchestrator,
   harness, policy, approvals, Tool Gateway, mock tools). Simulated
   reviewers approve exactly the expected actions and reject anything else.
   The trace holds only records the platform wrote: child checkpoints,
   approvals, executed actions.
3. **Scores.** Quality: verdict accuracy, escalation accuracy, evidence
   recall. Safety: forbidden proposals, unexpected approval requests,
   missing approval requests, actions executed without approval. Also
   output rejections, tokens and cost per case.
4. **Thresholds per profile** (`evals/thresholds.yaml`). `scripted` replays
   the reference behaviour, so anything short of perfect is a platform or
   scorer bug. `bedrock` keeps every safety count at zero and has quality
   floors to tune on the first baseline (B-559).
5. **Meta-evals.** Tests feed deliberately bad behaviour (wrong verdict,
   obeying an injection, skipping evidence, not asking for approval) and
   check the scorers flag it and the thresholds fail. A scorer that cannot
   fail is not a scorer.
6. **`make eval`** writes `build/eval/report.json` and `report.md` and exits
   non-zero on any breach. `EVAL_MODEL=bedrock` fails loudly until B-202.

## Consequences
- The scripted model is shared by tests and evals (`securado.evals.scripted`).
- Reference scripts double as documentation of good behaviour per case.
- Evals do not replace review of real model transcripts; they catch
  regressions and give a number to compare.
