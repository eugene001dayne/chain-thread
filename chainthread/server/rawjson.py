"""Reading request bodies as raw bytes (decision API7).

The attested input is the exact bytes of the `payload` value the client sent.
A web framework would parse the body first and throw those bytes away, and
the standard parser silently accepts duplicate keys. So requests are read here:

  * the body must be valid UTF-8 JSON with no byte order mark
  * duplicate object keys, NaN and Infinity are rejected
  * floating-point numbers ARE allowed (agent payloads contain them; only
    signed content forbids floats)
  * `member_spans` finds where each top-level member's value starts and ends,
    so the exact bytes can be sliced out unchanged

Standard library only.
"""

from __future__ import annotations

import json
import re
from typing import Any

__all__ = ["RequestJSONError", "loads_request", "member_bytes"]

_WS = re.compile(r"[ \t\n\r]*")


class RequestJSONError(ValueError):
    """The request body is not acceptable JSON."""


def _decode(raw: bytes) -> str:
    if not isinstance(raw, (bytes, bytearray)):
        raise TypeError("request body must be bytes")
    try:
        text = bytes(raw).decode("utf-8")
    except UnicodeDecodeError:
        raise RequestJSONError("body is not valid UTF-8") from None
    if text.startswith("\ufeff"):
        raise RequestJSONError("body starts with a byte order mark")
    return text


def loads_request(raw: bytes) -> Any:
    """Parse a request body. See the module docstring for what is rejected."""
    text = _decode(raw)

    def no_duplicates(pairs):
        result = {}
        for key, value in pairs:
            if key in result:
                raise RequestJSONError(f"duplicate object key {key!r}")
            result[key] = value
        return result

    def no_constants(name):
        raise RequestJSONError(f"{name} is not allowed")

    try:
        return json.loads(text, object_pairs_hook=no_duplicates, parse_constant=no_constants)
    except RequestJSONError:
        raise
    except RecursionError:
        raise RequestJSONError("nesting is too deep") from None
    except ValueError as exc:  # includes json.JSONDecodeError and int-size limits
        raise RequestJSONError(f"invalid JSON: {exc}") from None


def _member_spans(text: str) -> dict[str, tuple[int, int]]:
    """Character offsets (start, end) of each top-level member VALUE.
    Assumes `text` was already validated by loads_request."""
    decoder = json.JSONDecoder()

    def skip(index: int) -> int:
        return _WS.match(text, index).end()

    index = skip(0)
    if text[index] != "{":
        raise RequestJSONError("body must be a JSON object")
    index = skip(index + 1)
    spans: dict[str, tuple[int, int]] = {}
    if text[index] == "}":
        return spans
    while True:
        key, index = decoder.raw_decode(text, index)
        index = skip(index)
        if text[index] != ":":
            raise RequestJSONError("malformed object")
        index = skip(index + 1)
        start = index
        _, index = decoder.raw_decode(text, index)
        spans[key] = (start, index)
        index = skip(index)
        if text[index] == ",":
            index = skip(index + 1)
            continue
        if text[index] == "}":
            return spans
        raise RequestJSONError("malformed object")


def member_bytes(raw: bytes, name: str) -> bytes:
    """The exact bytes of the top-level member `name`'s value, as sent."""
    text = _decode(raw)
    loads_request(raw)  # validates, so the span scan can trust the syntax
    spans = _member_spans(text)
    if name not in spans:
        raise KeyError(name)
    start, end = spans[name]
    return text[start:end].encode("utf-8")
