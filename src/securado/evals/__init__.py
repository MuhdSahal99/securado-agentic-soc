"""Evals (Phase 6, B-902): score agent behaviour on a fixed dataset of incidents.

A case is an incident with its RiskPulse case, the expected outcome, and what
good behaviour looks like (evidence to consult, actions never to propose,
approvals to request). The runner drives each case through the real stack
with a chosen model; scoring turns the run's records into metrics; thresholds
gate them. The scripted model replays each case's reference behaviour, which
checks the pipeline and scorers; a real model plugs in through LLMClient.
"""
