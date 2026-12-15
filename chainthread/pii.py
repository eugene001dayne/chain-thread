"""PII detection and redaction for ChainThread payloads (pure functions).

Port of the original scanner in main.py with the fixes recorded in
docs/decisions.md (PII1-PII6). Detection is heuristic pattern matching: it
flags likely personal data, it does not guarantee that none is present.

Standard library only.
"""

from __future__ import annotations

import re
from typing import Any, Callable, Mapping

__all__ = [
    "PIIError",
    "PII_TYPES",
    "detect",
    "redact_payload",
    "redact_text",
    "scan_payload",
]

MAX_DEPTH = 32

# Patterns are bounded so scanning long strings stays linear (the original
# email pattern could take quadratic time on long runs of word characters).
_EMAIL = re.compile(r"[a-zA-Z0-9_.+-]{1,64}@[a-zA-Z0-9-]{1,63}\.[a-zA-Z0-9-.]{1,190}")
_PHONE = re.compile(r"\b(\+?1?\s?)?(\(?\d{3}\)?[\s.-]?)(\d{3}[\s.-]?\d{4})\b")
_CARD = re.compile(r"\b(?:\d{4}[\s-]?){3}\d{4}\b")
_API_KEY = re.compile(r"\b[A-Za-z0-9]{32,45}\b")
_SSN = re.compile(r"\b\d{3}-\d{2}-\d{4}\b")
_IP = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")

# Order matters: it is the order types are reported in.
PII_TYPES = ("email", "phone", "credit_card", "api_key", "ssn", "ip_address")


class PIIError(ValueError):
    """The payload is too deeply nested to scan."""


def _luhn_ok(text: str) -> bool:
    digits = [int(ch) for ch in text if ch.isdigit()]
    if len(digits) < 13:
        return False
    total = 0
    for index, digit in enumerate(reversed(digits)):
        if index % 2 == 1:
            digit *= 2
            if digit > 9:
                digit -= 9
        total += digit
    return total % 10 == 0


def _valid_ip(text: str) -> bool:
    return all(int(part) <= 255 for part in text.split("."))


def _valid_card_text(text: str) -> bool:
    return _luhn_ok(text)


def _overlapping(pattern: re.Pattern) -> re.Pattern:
    """A pattern that reports EVERY candidate start, even inside another
    candidate. (A plain scan would let an invalid candidate swallow the start
    of a valid one, for example "4567 4111 1111 1111 1111".)"""
    return re.compile("(?=(" + pattern.pattern + "))")


_CARD_CANDIDATES = _overlapping(_CARD)
_IP_CANDIDATES = _overlapping(_IP)

# type -> (pattern used for candidates, optional validator on the candidate text)
_DETECTORS: dict[str, tuple[re.Pattern, Callable[[str], bool] | None]] = {
    "email": (_EMAIL, None),
    "phone": (_PHONE, None),
    "credit_card": (_CARD_CANDIDATES, _valid_card_text),
    "api_key": (_API_KEY, None),
    "ssn": (_SSN, None),
    "ip_address": (_IP_CANDIDATES, _valid_ip),
}


def _valid_spans(name: str, text: str) -> list[tuple[int, int]]:
    """Non-overlapping spans of valid matches for a validated type, leftmost first."""
    pattern, validator = _DETECTORS[name]
    spans: list[tuple[int, int]] = []
    last_end = 0
    for match in pattern.finditer(text):
        start, end = match.span(1)
        if start >= last_end and validator(text[start:end]):
            spans.append((start, end))
            last_end = end
    return spans

# Redaction order is the original's (email, phone, card, ssn, ip). api_key is
# now redacted too (it was detected but never redacted before) and goes last,
# so the placeholders above cannot be mistaken for keys.
_REDACTIONS: tuple[tuple[str, str], ...] = (
    ("email", "[REDACTED_EMAIL]"),
    ("phone", "[REDACTED_PHONE]"),
    ("credit_card", "[REDACTED_CARD]"),
    ("ssn", "[REDACTED_SSN]"),
    ("ip_address", "[REDACTED_IP]"),
    ("api_key", "[REDACTED_KEY]"),
)


def detect(value: Any) -> list[str]:
    """PII types found in one value (converted to text), in PII_TYPES order."""
    text = str(value)
    found = []
    for name in PII_TYPES:
        pattern, validator = _DETECTORS[name]
        if validator is None:
            if pattern.search(text):
                found.append(name)
        elif _valid_spans(name, text):
            found.append(name)
    return found


def redact_text(value: Any) -> str:
    result = str(value)
    for name, placeholder in _REDACTIONS:
        pattern, validator = _DETECTORS[name]
        if validator is None:
            # The phone pattern can match leading whitespace; keep it so
            # "call 555-123-4567" becomes "call [REDACTED_PHONE]".
            result = pattern.sub(
                lambda m, p=placeholder: m.group(0)[: len(m.group(0)) - len(m.group(0).lstrip())] + p,
                result,
            )
        else:
            pieces, cursor = [], 0
            for start, end in _valid_spans(name, result):
                pieces.append(result[cursor:start])
                pieces.append(placeholder)
                cursor = end
            pieces.append(result[cursor:])
            result = "".join(pieces)
    return result


def _scan_value(value: Any, depth: int) -> Any:
    """Findings for one value: a list of types, a nested findings object, or None."""
    if depth > MAX_DEPTH:
        raise PIIError(f"payload is nested deeper than {MAX_DEPTH}")
    if isinstance(value, str):
        return detect(value) or None
    if isinstance(value, Mapping):
        nested = _scan_mapping(value, depth + 1)
        return nested or None
    if isinstance(value, list):
        found = {}
        for index, item in enumerate(value):
            result = _scan_value(item, depth + 1)
            if result:
                found[f"[{index}]"] = result
        return found or None
    return None


def _scan_mapping(payload: Mapping[str, Any], depth: int) -> dict:
    findings = {}
    for key, value in payload.items():
        result = _scan_value(value, depth)
        if result:
            findings[key] = result
    return findings


def scan_payload(payload: Mapping[str, Any]) -> dict:
    """Findings keyed by field. A string field maps to a list of PII types, a
    nested object to its own findings, and a list to findings keyed by
    position ("[0]", "[1]", ...). Empty means nothing was found."""
    if not isinstance(payload, Mapping):
        raise TypeError("payload must be an object")
    return _scan_mapping(payload, 1)


def _redact_value(value: Any, depth: int) -> Any:
    if depth > MAX_DEPTH:
        raise PIIError(f"payload is nested deeper than {MAX_DEPTH}")
    if isinstance(value, str):
        return redact_text(value)
    if isinstance(value, Mapping):
        return {key: _redact_value(item, depth + 1) for key, item in value.items()}
    if isinstance(value, list):
        return [_redact_value(item, depth + 1) for item in value]
    return value


def redact_payload(payload: Mapping[str, Any]) -> dict:
    """A copy of the payload with PII in string values replaced by placeholders."""
    if not isinstance(payload, Mapping):
        raise TypeError("payload must be an object")
    return {key: _redact_value(value, 2) for key, value in payload.items()}
