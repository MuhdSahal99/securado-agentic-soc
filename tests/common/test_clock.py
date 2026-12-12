from datetime import UTC, datetime, timedelta, timezone

import pytest

from securado.common.clock import FrozenClock, SystemClock, ensure_utc

START = datetime(2026, 1, 1, tzinfo=UTC)


def test_system_clock_is_utc():
    assert SystemClock().now().tzinfo is UTC


def test_frozen_clock_advances_both_readings():
    clock = FrozenClock(START)
    clock.advance(timedelta(seconds=90))
    assert clock.now() == START + timedelta(seconds=90)
    assert clock.monotonic() == 90.0


def test_frozen_clock_rejects_backwards_and_naive():
    with pytest.raises(ValueError, match="backwards"):
        FrozenClock(START).advance(timedelta(seconds=-1))
    with pytest.raises(ValueError, match="naive"):
        FrozenClock(datetime(2026, 1, 1))


def test_ensure_utc_normalizes_offsets():
    gst = timezone(timedelta(hours=4))
    assert ensure_utc(datetime(2026, 1, 1, 4, tzinfo=gst)) == START
