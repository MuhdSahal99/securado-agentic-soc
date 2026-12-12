import pytest

from securado.common.errors import (
    PolicyDeniedError,
    RateLimitedError,
    SecuradoError,
    TenantIsolationError,
    UpstreamTimeoutError,
    error_code,
    is_retryable,
)


@pytest.mark.parametrize("exc", [UpstreamTimeoutError("t"), RateLimitedError("r")])
def test_retryable(exc):
    assert is_retryable(exc)


@pytest.mark.parametrize(
    "exc", [PolicyDeniedError("p"), TenantIsolationError("t"), RuntimeError("unknown")]
)
def test_terminal_including_unknown(exc):
    assert not is_retryable(exc)


def test_codes_and_details():
    exc = PolicyDeniedError("no", details={"rule": "default-deny"})
    assert error_code(exc) == "policy_denied"
    assert exc.details == {"rule": "default-deny"}
    assert error_code(KeyError("x")) == SecuradoError.code
