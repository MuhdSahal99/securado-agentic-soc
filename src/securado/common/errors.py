"""Error taxonomy. Every error is either retryable or terminal.

Unknown exceptions are treated as terminal: retries must be a deliberate choice.
"""

from collections.abc import Mapping
from typing import ClassVar


class SecuradoError(Exception):
    code: ClassVar[str] = "internal"
    retryable: ClassVar[bool] = False

    def __init__(self, message: str, *, details: Mapping[str, str] | None = None) -> None:
        super().__init__(message)
        self.message = message
        self.details: dict[str, str] = dict(details or {})


class RetryableError(SecuradoError):
    retryable = True


class TerminalError(SecuradoError):
    retryable = False


class UpstreamTimeoutError(RetryableError):
    code = "upstream_timeout"


class UpstreamUnavailableError(RetryableError):
    code = "upstream_unavailable"


class ActionIncompleteError(RetryableError):
    """An approved action failed in a way that may succeed on retry (ADR-0026)."""

    code = "action_incomplete"


class RateLimitedError(RetryableError):
    code = "rate_limited"


class ValidationFailedError(TerminalError):
    code = "validation_failed"


class NotFoundError(TerminalError):
    code = "not_found"


class PolicyDeniedError(TerminalError):
    code = "policy_denied"


class TenantIsolationError(TerminalError):
    code = "tenant_isolation"


class BudgetExceededError(TerminalError):
    code = "budget_exceeded"


class FencingTokenRejectedError(TerminalError):
    code = "fencing_token_rejected"


class UnauthenticatedError(TerminalError):
    code = "unauthenticated"


class ConfigurationError(TerminalError):
    code = "configuration"


def is_retryable(exc: BaseException) -> bool:
    return isinstance(exc, SecuradoError) and exc.retryable


def error_code(exc: BaseException) -> str:
    return exc.code if isinstance(exc, SecuradoError) else SecuradoError.code
