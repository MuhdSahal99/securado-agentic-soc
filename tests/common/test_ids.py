import pytest

from securado.common.ids import IdPrefix, SequentialIdFactory, UlidFactory, parse_id


def test_ulid_factory_prefixes_and_uniqueness():
    factory = UlidFactory()
    ids = {factory.new(IdPrefix.RUN) for _ in range(1000)}
    assert len(ids) == 1000
    assert all(i.startswith("run_") and len(i) == 30 for i in ids)


def test_sequential_factory_is_deterministic_and_sorted():
    a, b = SequentialIdFactory(), SequentialIdFactory()
    first = [a.new(IdPrefix.TASK) for _ in range(5)]
    assert first == [b.new(IdPrefix.TASK) for _ in range(5)]
    assert first == sorted(first)


def test_parse_id_round_trip():
    value = UlidFactory().new(IdPrefix.APPROVAL)
    assert str(parse_id(value, IdPrefix.APPROVAL)) == value.removeprefix("apr_")


@pytest.mark.parametrize("bad", ["run_01H", "tsk_01HZZZZZZZZZZZZZZZZZZZZZZZ", "01HABC", "run-x"])
def test_parse_id_rejects_bad_values(bad):
    with pytest.raises(ValueError, match="id"):
        parse_id(bad, IdPrefix.RUN)
