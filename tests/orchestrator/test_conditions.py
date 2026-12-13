"""Workflow branch conditions: declarative comparisons over the state."""

import pytest
from hypothesis import given
from hypothesis import strategies as st
from pydantic import ValidationError

from securado.orchestrator.conditions import Condition, evaluate, lookup

STATE = {
    "validate": {"agrees": True, "confidence": 0.7, "issues": [{"kind": "coverage"}]},
    "visits": {"investigate": 1},
    "triage": {"classification": "suspicious_login"},
}


def cond(**fields):
    return Condition.model_validate(fields)


@pytest.mark.parametrize(
    ("fields", "expected"),
    [
        ({"path": "validate.agrees", "value": True}, True),
        ({"path": "validate.agrees", "op": "ne", "value": True}, False),
        ({"path": "validate.confidence", "op": "gte", "value": 0.7}, True),
        ({"path": "validate.confidence", "op": "lt", "value": 0.5}, False),
        ({"path": "visits.investigate", "op": "lt", "value": 2}, True),
        (
            {"path": "triage.classification", "op": "in", "value": ["malware", "suspicious_login"]},
            True,
        ),
        ({"path": "validate.issues.0.kind", "value": "coverage"}, True),
        ({"path": "validate.missing", "op": "exists", "value": False}, True),
        ({"path": "validate.missing", "value": None}, False),
        ({"path": "validate.missing", "op": "ne", "value": 1}, True),
        ({"path": "triage.classification", "op": "gt", "value": 1}, False),
        ({"path": "validate.agrees", "op": "gt", "value": 0}, False),
    ],
)
def test_comparisons(fields, expected):
    assert evaluate(cond(**fields), STATE) is expected


def test_all_and_any():
    agree = {"path": "validate.agrees", "value": True}
    early = {"path": "visits.investigate", "op": "gte", "value": 2}
    assert evaluate(cond(all=[agree, {"any": [early, agree]}]), STATE)
    assert not evaluate(cond(all=[agree, early]), STATE)


@pytest.mark.parametrize(
    "fields",
    [
        {},
        {"path": "a", "all": [{"path": "b"}]},
        {"path": "a.b", "op": "in", "value": "x"},
        {"path": "a", "op": "exists", "value": "yes"},
        {"path": "__class__.mro"},
        {"path": "a b"},
    ],
)
def test_malformed_conditions_are_refused(fields):
    with pytest.raises(ValidationError):
        cond(**fields)


@given(
    st.recursive(
        st.none() | st.booleans() | st.integers() | st.text(max_size=5),
        lambda inner: st.dictionaries(st.sampled_from("abc"), inner, max_size=3),
        max_leaves=10,
    )
)
def test_lookup_never_raises(state):
    lookup({"root": state}, "root.a.b.0.c")
