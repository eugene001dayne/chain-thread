import json
import random

import pytest

from chainthread.server.rawjson import RequestJSONError, loads_request, member_bytes


# ---------- loads_request ----------

def test_ordinary_documents_parse_including_floats():
    assert loads_request(b'{"a": 1.5, "b": [1, 2.0, 1e3], "c": {"d": null}}') == {
        "a": 1.5, "b": [1, 2.0, 1000.0], "c": {"d": None},
    }


def test_large_integers_are_fine():
    assert loads_request(b'{"n": 123456789012345678901234567890}')["n"] == 123456789012345678901234567890


@pytest.mark.parametrize(
    "bad",
    [
        b'{"a":1,"a":2}',
        b'{"x":{"a":1,"b":2,"a":3}}',
        b'{"a":NaN}',
        b'{"a":Infinity}',
        b'{"a":-Infinity}',
        b"\xef\xbb\xbf{}",
        b'{"a":"\xff"}',
        b"",
        b"{",
        b'{"a":1} trailing',
        b"[" * 200000,
        b'{"n":' + b"1" * 5000 + b"}",
    ],
)
def test_unacceptable_bodies_are_rejected(bad):
    with pytest.raises(RequestJSONError):
        loads_request(bad)


def test_a_byte_order_mark_is_named_in_the_error():
    with pytest.raises(RequestJSONError, match="byte order mark"):
        loads_request(b"\xef\xbb\xbf{}")


def test_requires_bytes():
    with pytest.raises(TypeError):
        loads_request("{}")


# ---------- member_bytes: the exact bytes the client sent ----------

def test_slice_keeps_whitespace_key_order_and_number_spelling():
    raw = b'{"payload" :  {"b" : 1.0 ,"a":[1, 2],  "c":1e2}  , "x":1}'
    assert member_bytes(raw, "payload") == b'{"b" : 1.0 ,"a":[1, 2],  "c":1e2}'


def test_slice_keeps_non_ascii_and_escapes_as_written():
    raw = '{"payload":{"name":"caf\u00e9","e":"\\u00e9","emoji":"\U0001F600"}}'.encode("utf-8")
    assert member_bytes(raw, "payload") == '{"name":"caf\u00e9","e":"\\u00e9","emoji":"\U0001F600"}'.encode("utf-8")


def test_escaped_member_name_is_recognised():
    assert member_bytes(b'{"payl\\u006fad": {"a": 1}}', "payload") == b'{"a": 1}'


def test_only_top_level_members_count():
    raw = b'{"other":{"payload":{"nested":true}},"payload":{"real":1}}'
    assert member_bytes(raw, "payload") == b'{"real":1}'


def test_braces_and_quotes_inside_strings_do_not_confuse_the_scan():
    raw = b'{"payload":{"s":"} { \\" , :"},"after":2}'
    assert member_bytes(raw, "payload") == b'{"s":"} { \\" , :"}'


def test_body_whitespace_and_a_last_member_are_handled():
    assert member_bytes(b' \n\t{ "a" : 1 , "payload" : {"k":2} } \n', "payload") == b'{"k":2}'


def test_non_object_members_are_returned_too():
    assert member_bytes(b'{"payload": "text"}', "payload") == b'"text"'
    assert member_bytes(b'{"payload": 12}', "payload") == b"12"
    assert member_bytes(b'{"payload": [1, 2]}', "payload") == b"[1, 2]"


def test_missing_member_and_wrong_shapes():
    with pytest.raises(KeyError):
        member_bytes(b'{"a":1}', "payload")
    with pytest.raises(KeyError):
        member_bytes(b"{}", "payload")
    with pytest.raises(RequestJSONError):
        member_bytes(b"[1,2]", "payload")
    with pytest.raises(RequestJSONError):
        member_bytes(b'{"payload":1,"payload":2}', "payload")


def test_random_documents_return_exactly_the_bytes_that_were_written():
    rng = random.Random(21)

    def spaces():
        return "".join(rng.choice([" ", "\n", "\t", "\r", ""]) for _ in range(rng.randint(0, 3)))

    def value(depth=0):
        choices = [None, True, False, rng.randint(-5, 10**6), rng.random() * 100, "x", "caf\u00e9 \U0001F600",
                   '"quote" } { \\ ,']
        if depth < 3 and rng.random() < 0.5:
            if rng.random() < 0.5:
                return [value(depth + 1) for _ in range(rng.randint(0, 3))]
            return {rng.choice("abcd") + str(i): value(depth + 1) for i in range(rng.randint(0, 3))}
        return rng.choice(choices)

    def dump(v):
        return json.dumps(v, ensure_ascii=rng.random() < 0.5,
                          separators=(rng.choice([", ", ","]), rng.choice([": ", ":", " : "])))

    for _ in range(600):
        payload_text = dump(value())
        other = dump(value())
        members = [("other", other), ("payload", payload_text), ("tail", dump(value()))]
        rng.shuffle(members)
        body = "{" + spaces() + ("," + spaces()).join(
            f'"{name}"{spaces()}:{spaces()}{text}{spaces()}' for name, text in members) + "}"
        assert member_bytes(body.encode("utf-8"), "payload") == payload_text.encode("utf-8")
