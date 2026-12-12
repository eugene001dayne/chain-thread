import pytest

from chainthread.attest.strict_json import StrictJSONError, loads_strict


def test_valid_documents_parse():
    assert loads_strict(b'{"a":[1,-2,true,null,"x"]}') == {"a": [1, -2, True, None, "x"]}
    assert loads_strict('{"k": "v"}') == {"k": "v"}
    assert loads_strict(b'"\\u00e9"') == "\u00e9"


def test_duplicate_keys_are_rejected():
    with pytest.raises(StrictJSONError, match="duplicate"):
        loads_strict(b'{"a":1,"a":2}')


def test_nested_duplicate_keys_are_rejected():
    with pytest.raises(StrictJSONError, match="duplicate"):
        loads_strict(b'{"x":{"a":1,"b":2,"a":3}}')


@pytest.mark.parametrize("bad", [b"NaN", b"Infinity", b"-Infinity", b'{"a":NaN}'])
def test_non_finite_numbers_are_rejected(bad):
    with pytest.raises(StrictJSONError):
        loads_strict(bad)


@pytest.mark.parametrize("bad", [b"1.0", b"0.5", b"1e2", b"1E-3", b'{"a":2.5}'])
def test_fractions_and_exponents_are_rejected(bad):
    with pytest.raises(StrictJSONError):
        loads_strict(bad)


def test_integer_range():
    assert loads_strict(b"9007199254740991") == 9007199254740991
    assert loads_strict(b"-9007199254740991") == -9007199254740991
    with pytest.raises(StrictJSONError):
        loads_strict(b"9007199254740992")
    with pytest.raises(StrictJSONError):
        loads_strict(b"1" * 5000)


def test_invalid_utf8_is_rejected():
    with pytest.raises(StrictJSONError, match="UTF-8"):
        loads_strict(b'"\xff\xfe"')


def test_byte_order_mark_is_rejected():
    with pytest.raises(StrictJSONError, match="byte order mark"):
        loads_strict(b"\xef\xbb\xbf{}")


def test_excessive_nesting_is_rejected():
    with pytest.raises(StrictJSONError):
        loads_strict(b"[" * 200000)


@pytest.mark.parametrize("bad", [b"", b"{", b'{"a":1} x', b"{'a':1}"])
def test_malformed_json_is_rejected(bad):
    with pytest.raises(StrictJSONError):
        loads_strict(bad)


def test_wrong_input_type():
    with pytest.raises(TypeError):
        loads_strict(123)
