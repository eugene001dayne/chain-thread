"""Contract evaluation for ChainThread (pure functions, no I/O).

A contract says what a payload must look like before an agent handoff is
allowed. `evaluate` returns the list of violations (empty means the payload
passed). It never raises for odd input: it reports a violation instead.

This is a port of the original `validate_contract`, with deliberate changes
that are recorded in docs/decisions.md (E1-E8). In short: it fails CLOSED
(unknown assertion types, unknown type names, bad patterns and unsupported
assertions are violations, not silent passes), booleans are not numbers,
JSON integers are accepted where a "float" is expected, and regular
expressions are length-limited.

Standard library only.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from typing import Any, Mapping

__all__ = [
    "Assertion",
    "Contract",
    "ContractError",
    "contract_from_dict",
    "contract_to_dict",
    "evaluate",
    "serialize_contract",
    "serialize_violations",
]

ASSERTION_TYPES = ("exists", "type_check", "range", "regex")
TYPE_NAMES = ("str", "int", "float", "bool", "list", "dict")
ON_FAIL_VALUES = ("block", "escalate", "log_and_proceed")
MAX_PATTERN_LENGTH = 256
MAX_REGEX_INPUT = 10_000


class ContractError(ValueError):
    """The contract definition itself is invalid."""


@dataclass(frozen=True)
class Assertion:
    field: str
    type: str
    value: Any = None


@dataclass(frozen=True)
class Contract:
    required_fields: tuple[str, ...] = ()
    assertions: tuple[Assertion, ...] = ()
    on_fail: str = "block"


# ---------- parsing a contract definition (strict) ----------

def _is_number(value: Any) -> bool:
    return isinstance(value, (int, float)) and not isinstance(value, bool)


def contract_from_dict(data: Mapping[str, Any] | None) -> Contract:
    """Parse a contract definition strictly.

    A typo such as "required_field" must not silently mean "no rules", so
    unknown keys, unknown assertion types and unsupported assertions are
    errors.
    """
    if data is None:
        return Contract()
    if not isinstance(data, Mapping):
        raise ContractError("contract must be an object")
    unknown = set(data) - {"required_fields", "assertions", "on_fail"}
    if unknown:
        raise ContractError(f"unknown contract fields: {sorted(unknown)}")

    required = data.get("required_fields", [])
    if not isinstance(required, list) or not all(isinstance(f, str) and f for f in required):
        raise ContractError("required_fields must be a list of non-empty strings")

    raw_assertions = data.get("assertions", [])
    if not isinstance(raw_assertions, list):
        raise ContractError("assertions must be a list")
    assertions = []
    for index, item in enumerate(raw_assertions):
        where = f"assertions[{index}]"
        if not isinstance(item, Mapping):
            raise ContractError(f"{where} must be an object")
        extra = set(item) - {"field", "type", "value"}
        if extra:
            raise ContractError(f"{where} has unknown fields: {sorted(extra)}")
        field, kind, value = item.get("field"), item.get("type"), item.get("value")
        if not isinstance(field, str) or not field:
            raise ContractError(f"{where}.field must be a non-empty string")
        if kind not in ASSERTION_TYPES:
            raise ContractError(
                f"{where}.type {kind!r} is not supported; use one of {list(ASSERTION_TYPES)}"
            )
        if kind == "type_check" and value not in TYPE_NAMES:
            raise ContractError(f"{where}.value must be one of {list(TYPE_NAMES)}")
        if kind == "range":
            if not isinstance(value, Mapping) or set(value) - {"min", "max"}:
                raise ContractError(f"{where}.value must be an object with min and/or max")
            if any(bound is not None and not _is_number(bound) for bound in value.values()):
                raise ContractError(f"{where}.value bounds must be numbers")
            if value.get("min") is None and value.get("max") is None:
                raise ContractError(f"{where}.value needs at least one of min or max")
        if kind == "regex":
            if not isinstance(value, str) or not value or len(value) > MAX_PATTERN_LENGTH:
                raise ContractError(
                    f"{where}.value must be a pattern of 1-{MAX_PATTERN_LENGTH} characters"
                )
            try:
                re.compile(value)
            except re.error as exc:
                raise ContractError(f"{where}.value is not a valid pattern: {exc}") from None
        assertions.append(Assertion(field, kind, value))

    on_fail = data.get("on_fail", "block")
    if on_fail not in ON_FAIL_VALUES:
        raise ContractError(f"on_fail must be one of {list(ON_FAIL_VALUES)}")
    return Contract(tuple(required), tuple(assertions), on_fail)


def contract_to_dict(contract: Contract) -> dict[str, Any]:
    return {
        "required_fields": list(contract.required_fields),
        "assertions": [
            {"field": a.field, "type": a.type, "value": a.value} for a in contract.assertions
        ],
        "on_fail": contract.on_fail,
    }


# ---------- evaluation ----------

def _is_type(value: Any, name: str) -> bool:
    if name == "str":
        return isinstance(value, str)
    if name == "int":
        return isinstance(value, int) and not isinstance(value, bool)
    if name == "float":
        # JSON has one number type, so 5 and 5.0 are the same thing.
        return _is_number(value)
    if name == "bool":
        return isinstance(value, bool)
    if name == "list":
        return isinstance(value, list)
    if name == "dict":
        return isinstance(value, dict)
    return False


def evaluate(payload: Mapping[str, Any], contract: Contract) -> list[str]:
    """Return the violations of `contract` by `payload` (empty list = passed)."""
    if not isinstance(payload, Mapping):
        raise TypeError("payload must be an object")
    violations: list[str] = []

    for field in contract.required_fields:
        if field not in payload:
            violations.append(f"Required field '{field}' is missing.")

    for assertion in contract.assertions:
        field = assertion.field
        if field not in payload:
            violations.append(f"Field '{field}' missing for assertion.")
            continue
        value = payload[field]
        kind = assertion.type

        if kind == "exists":
            if value is None:
                violations.append(f"Field '{field}' must not be null.")

        elif kind == "type_check":
            expected = assertion.value
            if expected not in TYPE_NAMES:
                violations.append(f"Unknown type '{expected}' in type_check for field '{field}'.")
            elif not _is_type(value, expected):
                violations.append(
                    f"Field '{field}' must be {expected}, got {type(value).__name__}."
                )

        elif kind == "range":
            bounds = assertion.value
            if not isinstance(bounds, Mapping):
                violations.append(f"Field '{field}' range check failed.")
            else:
                low, high = bounds.get("min"), bounds.get("max")
                if low is None and high is None:
                    pass  # no bounds, nothing to check (rejected when parsing a contract)
                elif not _is_number(value) or any(
                    b is not None and not _is_number(b) for b in (low, high)
                ):
                    violations.append(f"Field '{field}' range check failed.")
                else:
                    if low is not None and value < low:
                        violations.append(f"Field '{field}' value {value} is below minimum {low}.")
                    if high is not None and value > high:
                        violations.append(f"Field '{field}' value {value} is above maximum {high}.")

        elif kind == "regex":
            pattern = assertion.value
            if not isinstance(pattern, str) or not pattern or len(pattern) > MAX_PATTERN_LENGTH:
                violations.append(f"Field '{field}' has an invalid or oversized pattern.")
            elif not isinstance(value, str):
                violations.append(f"Field '{field}' does not match pattern '{pattern}'.")
            elif len(value) > MAX_REGEX_INPUT:
                violations.append(
                    f"Field '{field}' is too long to check against pattern '{pattern}'."
                )
            else:
                try:
                    matched = re.compile(pattern).match(value)
                except re.error:
                    violations.append(f"Field '{field}' has an invalid pattern '{pattern}'.")
                else:
                    if not matched:
                        violations.append(f"Field '{field}' does not match pattern '{pattern}'.")

        else:
            violations.append(f"Unsupported assertion type '{kind}' for field '{field}'.")

    return violations


# ---------- stored bytes ----------

def _dump(value: Any) -> bytes:
    # ensure_ascii escapes everything non-ASCII (including lone surrogates),
    # so this can always be encoded and is deterministic.
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("ascii")


def serialize_contract(contract: Contract) -> bytes:
    """The exact bytes stored (and hashed) for a contract definition."""
    return _dump(contract_to_dict(contract))


def serialize_violations(violations: list[str]) -> bytes:
    """The exact bytes stored (and hashed) for a violations list. Order is kept."""
    return json.dumps(violations, separators=(",", ":"), ensure_ascii=True).encode("ascii")
