import pytest
from pydantic import ValidationError

from securado.common.ids import IdPrefix
from securado.contracts.case import CaseRef, CaseStatus
from securado.contracts.evidence import MAX_SUMMARY, Completeness, EvidenceRef
from securado.contracts.hypothesis import Hypothesis, HypothesisStatus


def test_case_ref_keeps_external_id_opaque(ctx, ids, clock):
    case = CaseRef.new(ctx, ids, clock, riskpulse_case_id="RP-2026/000123", observed_at=clock.now())
    assert case.id.startswith("csr_")
    assert case.riskpulse_case_id == "RP-2026/000123"
    assert case.status is CaseStatus.UNKNOWN


def evidence(ctx, ids, clock, **over):
    fields = {
        "source": "edr:crowdstrike",
        "query": "logins user=jdoe last 24h",
        "locator": "s3://evidence/acme-oman/q1.jsonl",
        "retrieved_at": clock.now(),
    } | over
    return EvidenceRef.new(ctx, ids, clock, **fields)


def test_evidence_ref_defaults_and_limits(ctx, ids, clock):
    ref = evidence(ctx, ids, clock)
    assert ref.completeness is Completeness.UNKNOWN
    with pytest.raises(ValidationError):
        evidence(ctx, ids, clock, summary="x" * (MAX_SUMMARY + 1))
    with pytest.raises(ValidationError):
        evidence(ctx, ids, clock, content_sha256="not-a-hash")


def hyp(ctx, ids, clock, **over):
    fields = {"statement": "Account jdoe is compromised", "confidence": 0.6} | over
    return Hypothesis.new(ctx, ids, clock, **fields)


def test_hypothesis_status_needs_matching_evidence(ctx, ids, clock, evidence_ids):
    e1, e2, _ = evidence_ids
    assert hyp(ctx, ids, clock).status is HypothesisStatus.PROPOSED
    ok = hyp(ctx, ids, clock, supporting=(e1,), contradicting=(e2,), status="supported")
    assert ok.supporting == (e1,)
    with pytest.raises(ValidationError, match="supporting"):
        hyp(ctx, ids, clock, status="supported")
    with pytest.raises(ValidationError, match="contradicting"):
        hyp(ctx, ids, clock, status="refuted")


def test_hypothesis_rejects_overlap_bad_ids_and_confidence(ctx, ids, clock, evidence_ids):
    e1 = evidence_ids[0]
    with pytest.raises(ValidationError, match="both"):
        hyp(ctx, ids, clock, supporting=(e1,), contradicting=(e1,))
    with pytest.raises(ValidationError):
        hyp(ctx, ids, clock, supporting=(ids.new(IdPrefix.RUN),))
    for bad in (-0.1, 1.1):
        with pytest.raises(ValidationError):
            hyp(ctx, ids, clock, confidence=bad)
