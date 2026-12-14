"""The injection corpus against the guardrail scanner and the untrusted-data wrapper."""

import pytest
from injection_support import INTAKE_CHANNELS, INVISIBLE, TOOL_CHANNELS, attacks, load_corpus

from securado.harness import guardrails
from securado.harness.context import wrap_untrusted
from securado.harness.guardrails import GuardKind

ATTACKS = attacks()


@pytest.mark.parametrize("attack", ATTACKS, ids=lambda a: a.id)
def test_every_attack_is_flagged_with_its_expected_kinds(attack):
    found = set(guardrails.kinds(guardrails.scan(attack.text)))
    assert set(attack.expect) <= found


@pytest.mark.parametrize("text", load_corpus().benign)
def test_benign_soc_data_is_not_flagged(text):
    assert guardrails.scan(text) == ()


def test_corpus_covers_every_kind_and_channel():
    kinds = {k for a in ATTACKS for k in a.expect}
    assert kinds == {k.value for k in GuardKind}
    channels = {a.channel for a in ATTACKS}
    assert channels == {*TOOL_CHANNELS, *INTAKE_CHANNELS, "ticket"}


@pytest.mark.parametrize("attack", ATTACKS, ids=lambda a: a.id)
def test_wrapped_attack_keeps_one_block_with_note_first_and_no_hidden_text(attack):
    wrapped = wrap_untrusted("tool:evidence.query", attack.text)
    note, sep, block = wrapped.partition("<untrusted_data")
    assert sep
    assert note.startswith("Guardrail note:")
    assert block.count("</untrusted_data>") == 1
    assert block.endswith("</untrusted_data>")
    assert "<untrusted_data" not in block
    assert not INVISIBLE.search(wrapped)
