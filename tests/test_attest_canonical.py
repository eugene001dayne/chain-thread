import json

import pytest

from chainthread.attest.canonical import (
    MAX_DEPTH,
    MAX_SAFE_INT,
    CanonicalizationError,
    canonicalize,
    hash_value,
    sha256_hex,
)


# ---------- basic shapes ----------

@pytest.mark.parametrize(
    "value, expected",
    [
        (None, b"null"),
        (True, b"true"),
        (False, b"false"),
        (0, b"0"),
        (-7, b"-7"),
        (123456789, b"123456789"),
        ("", b'""'),
        ("hi", b'"hi"'),
        ([], b"[]"),
        ({}, b"{}"),
        ([1, [2, [3]]], b"[1,[2,[3]]]"),
        ({"a": {"b": [True, None]}}, b'{"a":{"b":[true,null]}}'),
    ],
)
def test_basic_values(value, expected):
    assert canonicalize(value) == expected


def test_bool_is_not_serialized_as_integer():
    assert canonicalize([True, 1, False, 0]) == b"[true,1,false,0]"


def test_no_whitespace_is_emitted():
    out = canonicalize({"a": [1, 2], "b": "x y"})
    assert out == b'{"a":[1,2],"b":"x y"}'


# ---------- key ordering ----------

def test_keys_are_sorted():
    assert canonicalize({"b": 1, "a": 2, "c": 3}) == b'{"a":2,"b":1,"c":3}'


def test_insertion_order_does_not_change_output():
    first = {"x": 1, "y": 2, "z": 3}
    second = {"z": 3, "y": 2, "x": 1}
    assert canonicalize(first) == canonicalize(second)


def test_rfc8785_utf16_key_ordering():
    # RFC 8785 section 3.2.3. Sorting is by UTF-16 code units.
    # U+1F600 (a surrogate pair starting 0xD83D) sorts BEFORE U+FB33,
    # even though its code point is larger. Plain Python sorting gets
    # this wrong, which is exactly what this test guards against.
    keys = ["\u20ac", "\r", "\ufb33", "1", "\U0001F600", "\u0080", "\u00f6"]
    expected_order = ["\r", "1", "\u0080", "\u00f6", "\u20ac", "\U0001F600", "\ufb33"]

    out = canonicalize({k: "v" for k in keys})
    assert list(json.loads(out.decode("utf-8")).keys()) == expected_order
    # Document the pitfall: code point order is different.
    assert sorted(keys) != expected_order


# ---------- strings ----------

def test_required_escapes():
    assert canonicalize('"') == b'"\\""'
    assert canonicalize("\\") == b'"\\\\"'
    assert canonicalize("\n\t\r\b\f") == b'"\\n\\t\\r\\b\\f"'


def test_control_characters_use_lowercase_unicode_escapes():
    assert canonicalize("\x00\x1f") == b'"\\u0000\\u001f"'


def test_non_ascii_is_not_escaped():
    assert canonicalize("\u00e9") == b'"\xc3\xa9"'
    assert canonicalize("\U0001F600") == '"\U0001F600"'.encode("utf-8")


def test_slash_del_and_line_separators_are_not_escaped():
    assert canonicalize("/") == b'"/"'
    assert canonicalize("\x7f") == b'"\x7f"'
    assert canonicalize("\u2028") == '"\u2028"'.encode("utf-8")


def test_unpaired_surrogate_in_string_is_rejected():
    with pytest.raises(CanonicalizationError):
        canonicalize("\ud800")


def test_unpaired_surrogate_in_key_is_rejected():
    with pytest.raises(CanonicalizationError):
        canonicalize({"\ud800": 1})


# ---------- numbers ----------

def test_safe_integer_boundaries_are_accepted():
    assert canonicalize(MAX_SAFE_INT) == str(MAX_SAFE_INT).encode()
    assert canonicalize(-MAX_SAFE_INT) == str(-MAX_SAFE_INT).encode()


@pytest.mark.parametrize("bad", [MAX_SAFE_INT + 1, -MAX_SAFE_INT - 1, 2**64])
def test_integers_outside_safe_range_are_rejected(bad):
    with pytest.raises(CanonicalizationError):
        canonicalize(bad)


@pytest.mark.parametrize("bad", [1.0, 0.5, -0.0, float("nan"), float("inf")])
def test_floats_are_rejected(bad):
    with pytest.raises(CanonicalizationError):
        canonicalize(bad)


# ---------- unsupported input ----------

@pytest.mark.parametrize(
    "bad",
    [b"bytes", {1, 2}, (1, 2), object(), {1: "a"}, {None: "a"}],
)
def test_unsupported_types_are_rejected(bad):
    with pytest.raises(CanonicalizationError):
        canonicalize(bad)


def test_error_message_names_the_path():
    with pytest.raises(CanonicalizationError, match=r"\$\.a\[1\]"):
        canonicalize({"a": [1, 0.5]})


def test_depth_limit():
    ok = value = []
    for _ in range(MAX_DEPTH):
        value.append([])
        value = value[0]
    canonicalize(ok)  # exactly at the limit is fine

    too_deep = value2 = []
    for _ in range(MAX_DEPTH + 1):
        value2.append([])
        value2 = value2[0]
    with pytest.raises(CanonicalizationError):
        canonicalize(too_deep)


# ---------- hashing ----------

def test_sha256_known_vectors():
    assert sha256_hex(b"") == (
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    )
    assert sha256_hex(b"abc") == (
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    )


def test_sha256_requires_bytes():
    with pytest.raises(TypeError):
        sha256_hex("abc")


def test_hash_value_is_sha256_of_canonical_bytes():
    assert hash_value({"a": 1}) == sha256_hex(b'{"a":1}')
    assert hash_value({"b": 2, "a": 1}) == hash_value({"a": 1, "b": 2})
    assert hash_value({"a": 1}) != hash_value({"a": 2})