"""Secret and PII scrubbing before anything leaves the trust boundary.

IPs, hostnames and usernames are kept on purpose: they are investigation
evidence. Add tenant-specific rules by passing a custom rule list.
"""

import re
from collections import Counter
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass, field

_SENSITIVE_KEY_RE = re.compile(r"(?i)(passw(or)?d|secret|token|api[_-]?key|authorization)")


@dataclass(frozen=True)
class RedactionRule:
    kind: str
    pattern: re.Pattern[str]
    accept: Callable[[str], bool] = field(default=lambda _match: True)


@dataclass(frozen=True)
class RedactionResult:
    text: str
    counts: Mapping[str, int]

    @property
    def redacted(self) -> bool:
        return bool(self.counts)


def luhn_valid(candidate: str) -> bool:
    digits = [int(c) for c in candidate if c.isdigit()]
    total = 0
    for i, digit in enumerate(reversed(digits)):
        doubled = digit * 2 if i % 2 else digit
        total += doubled - 9 if doubled > 9 else doubled  # noqa: PLR2004
    return total % 10 == 0


DEFAULT_RULES: tuple[RedactionRule, ...] = (
    RedactionRule(
        "private_key",
        re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----.*?-----END [A-Z ]*PRIVATE KEY-----", re.S),
    ),
    RedactionRule("aws_access_key", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")),
    RedactionRule("jwt", re.compile(r"\beyJ[\w-]+\.eyJ[\w-]+\.[\w-]+")),
    RedactionRule("bearer", re.compile(r"(?i)\bbearer\s+[\w\-.~+/]+=*")),
    RedactionRule("url_credentials", re.compile(r"(?<=://)[^/\s:@]+:[^/\s@]+(?=@)")),
    RedactionRule(
        "secret_assignment",
        re.compile(r"(?i)\b(?:passw(?:or)?d|secret|token|api[_-]?key)\b\s*[:=]\s*[^\s,;]+"),
    ),
    RedactionRule("email", re.compile(r"\b[\w.+-]+@[\w-]+(?:\.[\w-]+)+\b")),
    RedactionRule("card_number", re.compile(r"\b(?:\d[ -]?){12,18}\d\b"), luhn_valid),
)


def redact(text: str, rules: Sequence[RedactionRule] = DEFAULT_RULES) -> RedactionResult:
    counts: Counter[str] = Counter()
    for rule in rules:

        def _sub(match: re.Match[str], rule: RedactionRule = rule) -> str:
            if not rule.accept(match.group(0)):
                return match.group(0)
            counts[rule.kind] += 1
            return f"[REDACTED:{rule.kind}]"

        text = rule.pattern.sub(_sub, text)
    return RedactionResult(text=text, counts=dict(counts))


def redact_value(value: object, rules: Sequence[RedactionRule] = DEFAULT_RULES) -> object:
    """Recursively redact strings in JSON-like data; sensitive keys are blanked."""
    if isinstance(value, str):
        return redact(value, rules).text
    if isinstance(value, Mapping):
        return {
            k: "[REDACTED:key]" if _SENSITIVE_KEY_RE.search(str(k)) else redact_value(v, rules)
            for k, v in value.items()
        }
    if isinstance(value, list | tuple):
        return [redact_value(v, rules) for v in value]
    return value
