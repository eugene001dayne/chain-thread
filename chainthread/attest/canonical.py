"""Canonical JSON and hashing for ChainThread attestations.

A signature is made over bytes, not over data. If two programs serialize the
same data to different bytes, a signature made by one will not verify in the
other. This module fixes one exact byte representation for a value.

It follows RFC 8785 (JSON Canonicalization Scheme) for the subset of JSON
that ChainThread signs:

  * objects with string keys, arrays, strings, booleans, null
  * integers within the IEEE-754 "safe" range (-(2**53 - 1) .. 2**53 - 1)

Floating-point numbers are rejected on purpose. Languages format floats
differently, and a record signed in one language could fail to verify in
another. Represent fractional values as integers (for example basis points)
or as strings.

Only the standard library is used.
"""

from __future__ import annotations

import hashlib
import json
from typing import Any

MAX_SAFE_INT = 2**53 - 1
MAX_DEPTH = 64


class CanonicalizationError(ValueError):
    """The value cannot be represented in ChainThread canonical JSON."""


def canonicalize(value: Any) -> bytes:
    """Return the canonical UTF-8 bytes for `value`.

    Raises CanonicalizationError if the value contains anything outside the
    supported subset.
    """
    parts: list[str] = []
    _serialize(value, 0, parts, "$")
    return "".join(parts).encode("utf-8")


def sha256_hex(data: bytes) -> str:
    """Lowercase hex SHA-256 of raw bytes."""
    if not isinstance(data, (bytes, bytearray)):
        raise TypeError("sha256_hex expects bytes")
    return hashlib.sha256(data).hexdigest()


def hash_value(value: Any) -> str:
    """SHA-256 (lowercase hex) of the canonical bytes of `value`."""
    return sha256_hex(canonicalize(value))


def _serialize(value: Any, depth: int, out: list[str], path: str) -> None:
    if depth > MAX_DEPTH:
        raise CanonicalizationError(f"{path}: nesting deeper than {MAX_DEPTH}")

    # bool must be tested before int: in Python, True is an int.
    if value is None:
        out.append("null")
    elif value is True:
        out.append("true")
    elif value is False:
        out.append("false")
    elif isinstance(value, int):
        if value > MAX_SAFE_INT or value < -MAX_SAFE_INT:
            raise CanonicalizationError(
                f"{path}: integer outside the safe range +/-{MAX_SAFE_INT}; "
                "use a string instead"
            )
        out.append(str(int(value)))
    elif isinstance(value, float):
        raise CanonicalizationError(
            f"{path}: floating-point numbers are not allowed; use an integer "
            "(for example basis points) or a string"
        )
    elif isinstance(value, str):
        out.append(_encode_string(value, path))
    elif isinstance(value, list):
        out.append("[")
        for i, item in enumerate(value):
            if i:
                out.append(",")
            _serialize(item, depth + 1, out, f"{path}[{i}]")
        out.append("]")
    elif isinstance(value, dict):
        items = []
        for key, item in value.items():
            if not isinstance(key, str):
                raise CanonicalizationError(
                    f"{path}: object keys must be strings, got {type(key).__name__}"
                )
            items.append((_utf16_sort_key(key, path), key, item))
        # RFC 8785 sorts keys by UTF-16 code units, which is NOT the same as
        # Python's default code point order for characters above U+FFFF.
        items.sort(key=lambda entry: entry[0])
        out.append("{")
        for i, (_, key, item) in enumerate(items):
            if i:
                out.append(",")
            out.append(_encode_string(key, path))
            out.append(":")
            _serialize(item, depth + 1, out, f"{path}.{key}")
        out.append("}")
    else:
        raise CanonicalizationError(
            f"{path}: unsupported type {type(value).__name__}"
        )


def _utf16_sort_key(key: str, path: str) -> bytes:
    try:
        # Big-endian UTF-16 bytes compare exactly like UTF-16 code units.
        return key.encode("utf-16-be")
    except UnicodeEncodeError:
        raise CanonicalizationError(
            f"{path}: key contains an unpaired surrogate"
        ) from None


def _encode_string(text: str, path: str) -> str:
    try:
        text.encode("utf-8")
    except UnicodeEncodeError:
        raise CanonicalizationError(
            f"{path}: string contains an unpaired surrogate"
        ) from None
    # ensure_ascii=False keeps non-ASCII characters as-is. Python escapes
    # exactly what RFC 8785 requires: quote, backslash, and control
    # characters below U+0020 (as \b \t \n \f \r or lowercase \u00xx).
    return json.dumps(text, ensure_ascii=False)