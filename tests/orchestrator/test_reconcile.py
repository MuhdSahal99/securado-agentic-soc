"""Reconciling role results into a proposed case verdict, and orchestration limits."""

from decimal import Decimal

from orchestrator_support import CATALOG

from securado.orchestrator.functions import intake
from securado.orchestrator.reconcile import Agreement, Limits, over_limits, reconcile

LOGIN = CATALOG.get("suspicious_login")
EDR = CATALOG.get("malware_edr")
FINDING = {"statement": "VPN egress", "confidence": 0.8, "evidence_ids": ["evd_1"]}
INVESTIGATION = {
    "verdict": "false_positive",
    "summary": "Travel via VPN.",
    "findings": [FINDING],
    "approval_ids": ["apr_2"],
}


def test_validated_verdict_is_proposed():
    state = {
        "investigate": INVESTIGATION,
        "validate": {"agrees": True, "verdict": "false_positive"},
    }
    verdict = reconcile(LOGIN, state)
    assert (verdict.verdict, verdict.agreement, verdict.escalate) == (
        "false_positive",
        Agreement.VALIDATED,
        False,
    )
    assert verdict.findings == (FINDING,)
    assert verdict.approval_ids == ("apr_2",)


def test_disagreement_escalates_unless_a_human_confirms():
    issue = {"kind": "contradiction", "detail": "MFA denied"}
    state = {
        "investigate": INVESTIGATION,
        "validate": {"agrees": False, "verdict": "true_positive", "issues": [issue]},
    }
    disputed = reconcile(LOGIN, state)
    assert (disputed.verdict, disputed.agreement, disputed.escalate) == (
        "inconclusive",
        Agreement.DISPUTED,
        True,
    )
    assert disputed.issues == (issue,)
    confirmed = reconcile(LOGIN, state | {"review": {"status": "approved"}})
    assert (confirmed.verdict, confirmed.agreement) == ("false_positive", Agreement.HUMAN_CONFIRMED)
    rejected = reconcile(LOGIN, state | {"review": {"status": "rejected"}})
    assert rejected.escalate


def test_agreeing_on_a_different_verdict_is_not_agreement():
    state = {"investigate": INVESTIGATION, "validate": {"agrees": True, "verdict": "true_positive"}}
    assert reconcile(LOGIN, state).agreement is Agreement.DISPUTED


def test_parallel_investigations_merge_findings_and_primary_sets_verdict():
    other = {"statement": "Spread to ws-077", "confidence": 0.6, "evidence_ids": ["evd_9"]}
    state = {
        "investigate": {"verdict": "true_positive", "findings": [FINDING], "summary": "s"},
        "scope": {"verdict": "inconclusive", "findings": [other, FINDING]},
        "validate": {"agrees": True, "verdict": "true_positive"},
    }
    verdict = reconcile(EDR, state)
    assert verdict.verdict == "true_positive"
    assert verdict.findings == (FINDING, other)


def test_missing_results_escalate():
    assert reconcile(LOGIN, {}).escalate
    no_validation = reconcile(LOGIN, {"investigate": INVESTIGATION})
    assert no_validation.agreement is Agreement.MISSING and no_validation.escalate


def test_limits():
    assert over_limits(LOGIN, Limits()) is None
    assert "delegation limit" in over_limits(LOGIN, Limits(delegations=LOGIN.max_delegations))
    assert "cost limit" in over_limits(LOGIN, Limits(cost_usd=Decimal("6.00")))


def test_intake_groups_entities():
    incident = {
        "severity": "high",
        "entities": [
            {"kind": "user", "value": "alice"},
            {"kind": "ip", "value": "203.0.113.7"},
            {"kind": "user", "value": "alice"},
            "junk",
        ],
    }
    assert intake({"incident": incident}) == {
        "entities": {"user": ["alice"], "ip": ["203.0.113.7"]},
        "severity": "high",
    }
    assert intake({}) == {"entities": {}, "severity": None}
