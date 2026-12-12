import pytest
from hypothesis import given
from hypothesis import strategies as st

from securado.common.redaction import luhn_valid, redact, redact_value

JWT = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.c2lnbmF0dXJl"


@pytest.mark.parametrize(
    ("text", "kind"),
    [
        ("key AKIAABCDEFGHIJKLMNOP used", "aws_access_key"),
        (f"session {JWT}", "jwt"),
        ("Authorization: Bearer abc.def-123", "bearer"),
        ("postgresql://admin:hunter2@db:5432/x", "url_credentials"),
        ("password=hunter2 next", "secret_assignment"),
        ("mail ops@example.com now", "email"),
        ("card 4111 1111 1111 1111 seen", "card_number"),
        ("-----BEGIN RSA PRIVATE KEY-----\nabc\n-----END RSA PRIVATE KEY-----", "private_key"),
    ],
)
def test_default_rules(text, kind):
    result = redact(text)
    assert result.counts.get(kind) == 1
    assert f"[REDACTED:{kind}]" in result.text


def test_keeps_investigation_evidence():
    text = "login from 203.0.113.7 to host fin-db-01 by user jdoe, event 1234567890123"
    result = redact(text)
    assert result.text == text
    assert not result.redacted


def test_luhn():
    assert luhn_valid("4111111111111111")
    assert not luhn_valid("4111111111111112")


def test_redact_value_nested():
    data = {"api_key": "x", "note": ["ping ops@example.com"], "n": 3}
    assert redact_value(data) == {
        "api_key": "[REDACTED:key]",
        "note": ["ping [REDACTED:email]"],
        "n": 3,
    }


@given(st.text())
def test_redaction_is_idempotent(text):
    once = redact(text).text
    assert redact(once).text == once


@given(st.text(), st.text())
def test_aws_key_never_survives(prefix, suffix):
    text = f"{prefix} AKIAABCDEFGHIJKLMNOP {suffix}"
    assert "AKIAABCDEFGHIJKLMNOP" not in redact(text).text
