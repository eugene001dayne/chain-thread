"""Strict JSON parsing for data that will be signed or verified.

Python's json.loads is lenient in ways that matter for signatures:
it accepts duplicate object keys (last one wins), NaN and Infinity, and
floating-point numbers. A verifier that parses leniently can be shown a
different document than the one that was signed. This parser rejects:

  * input that is not valid UTF-8, or that starts with a byte order mark
  * duplicate object keys
  * NaN, Infinity and -Infinity
  * numbers with a fraction or exponent (ChainThread signs integers only)
  * integers outside the IEEE-754 safe range
  * extreme nesting

Standard library only.
"""

from __future__ import annotations

import json
from typing import Any

from .canonical import MAX_SAFE_INT

__all__ = ["StrictJSONError", "loads_strict"]


class StrictJSONError(ValueError):
    """The input is not acceptable JSON for ChainThread."""


def loads_strict(data: bytes | str) -> Any:
    if isinstance(data, (bytes, bytearray)):
        try:
            text = bytes(data).decode("utf-8")
        except UnicodeDecodeError:
            raise StrictJSONError("input is not valid UTF-8") from None
    elif isinstance(data, str):
        text = data
    else:
        raise TypeError("loads_strict expects bytes or str")

    if text.startswith("\ufeff"):
        raise StrictJSONError("input starts with a byte order mark")

    def reject_duplicates(pairs):
        result = {}
        for key, value in pairs:
            if key in result:
                raise StrictJSONError(f"duplicate object key {key!r}")
            result[key] = value
        return result

    def reject_constant(name):
        raise StrictJSONError(f"{name} is not allowed")

    def reject_float(text_):
        raise StrictJSONError(f"non-integer number {text_!r} is not allowed")

    def parse_integer(text_):
        value = int(text_)
        if value > MAX_SAFE_INT or value < -MAX_SAFE_INT:
            raise StrictJSONError("integer outside the safe range")
        return value

    try:
        return json.loads(
            text,
            object_pairs_hook=reject_duplicates,
            parse_constant=reject_constant,
            parse_float=reject_float,
            parse_int=parse_integer,
        )
    except StrictJSONError:
        raise
    except RecursionError:
        raise StrictJSONError("nesting is too deep") from None
    except ValueError as exc:  # includes json.JSONDecodeError
        raise StrictJSONError(f"invalid JSON: {exc}") from None
