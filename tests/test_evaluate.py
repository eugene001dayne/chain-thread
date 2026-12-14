import json
import random

import pytest

from chainthread.evaluate import (
    MAX_PATTERN_LENGTH,
    MAX_REGEX_INPUT,
    Assertion,
    Contract,
    ContractError,
    contract_from_dict,
    contract_to_dict,
    evaluate,
    serialize_contract,
    serialize_violations,
)
from chainthread.attest.canonical import sha256_hex


def contract(required=(), assertions=(), on_fail="block"):
    return Contract(tuple(required), tuple(Assertion(*a) for a in assertions), on_fail)


# ---------- pinned behaviour: outputs recorded from the ORIGINAL validate_contract ----------
# Each entry: payload, required fields, assertions (field, type, value), original output.

RECORDED = [
    ({'amount': 50, 'currency': 'USD'}, ['amount', 'currency'], [('amount', 'range', {'min': 0, 'max': 100}), ('currency', 'regex', '^[A-Z]{3}$')],
     []),
    ({'amount': 500, 'currency': 'usd'}, ['amount', 'currency'], [('amount', 'range', {'min': 0, 'max': 100}), ('currency', 'regex', '^[A-Z]{3}$')],
     ["Field 'amount' value 500 is above maximum 100.", "Field 'currency' does not match pattern '^[A-Z]{3}$'."]),
    ({'amount': -5}, ['amount', 'currency'], [('amount', 'range', {'min': 0})],
     ["Required field 'currency' is missing.", "Field 'amount' value -5 is below minimum 0."]),
    ({'name': None}, [], [('name', 'exists', None)],
     ["Field 'name' must not be null."]),
    ({'name': 5, 'tags': 'x'}, [], [('name', 'type_check', 'str'), ('tags', 'type_check', 'list')],
     ["Field 'name' must be str, got int.", "Field 'tags' must be list, got str."]),
    ({'items': [1, 2], 'meta': {}}, ['items'], [('items', 'type_check', 'list'), ('meta', 'type_check', 'dict')],
     []),
    ({}, ['a', 'b'], [('a', 'exists', None), ('c', 'range', {'min': 1})],
     ["Required field 'a' is missing.", "Required field 'b' is missing.", "Field 'a' missing for assertion.", "Field 'c' missing for assertion."]),
    ({'score': 2.5}, [], [('score', 'type_check', 'int')],
     ["Field 'score' must be int, got float."]),
    ({'score': 3}, [], [('score', 'type_check', 'int'), ('score', 'range', {'min': 3, 'max': 3})],
     []),
    ({'code': 'abc'}, [], [('code', 'regex', 'b')],
     ["Field 'code' does not match pattern 'b'."]),
    ({'code': 'abc'}, [], [('code', 'regex', 'a')],
     []),
    ({'code': 12}, [], [('code', 'regex', '^\\d+$')],
     ["Field 'code' does not match pattern '^\\d+$'."]),
    ({'x': 'text'}, [], [('x', 'range', {'min': 0})],
     ["Field 'x' range check failed."]),
    ({'x': 5}, [], [('x', 'range', None)],
     ["Field 'x' range check failed."]),
    ({'x': 5}, [], [('x', 'range', {})],
     []),
]


@pytest.mark.parametrize("payload, required, assertions, expected", RECORDED)
def test_matches_the_original_implementation(payload, required, assertions, expected):
    assert evaluate(payload, contract(required, assertions)) == expected


# ---------- everything else the original did, spelled out ----------

def test_passing_payload_has_no_violations():
    assert evaluate({"a": 1}, contract(["a"], [("a", "exists", None)])) == []


def test_violations_keep_order_required_fields_first_then_assertions_in_order():
    result = evaluate({}, contract(["a"], [("b", "exists", None), ("c", "exists", None)]))
    assert result == [
        "Required field 'a' is missing.",
        "Field 'b' missing for assertion.",
        "Field 'c' missing for assertion.",
    ]


def test_range_bounds_are_inclusive():
    rule = [("n", "range", {"min": 1, "max": 3})]
    assert evaluate({"n": 1}, contract(assertions=rule)) == []
    assert evaluate({"n": 3}, contract(assertions=rule)) == []
    assert evaluate({"n": 0}, contract(assertions=rule)) == ["Field 'n' value 0 is below minimum 1."]
    assert evaluate({"n": 4}, contract(assertions=rule)) == ["Field 'n' value 4 is above maximum 3."]


def test_regex_is_anchored_at_the_start_like_re_match():
    assert evaluate({"s": "abc"}, contract(assertions=[("s", "regex", "b")])) != []
    assert evaluate({"s": "abc"}, contract(assertions=[("s", "regex", "a")])) == []


def test_payload_must_be_an_object():
    with pytest.raises(TypeError):
        evaluate([1, 2], contract())


# ---------- deliberate changes (docs/decisions.md E1-E7) ----------

def test_E1_booleans_are_not_numbers_in_type_checks():
    assert evaluate({"v": True}, contract(assertions=[("v", "type_check", "int")])) == [
        "Field 'v' must be int, got bool."
    ]
    assert evaluate({"v": True}, contract(assertions=[("v", "type_check", "float")])) != []
    assert evaluate({"v": True}, contract(assertions=[("v", "type_check", "bool")])) == []
    assert evaluate({"v": 1}, contract(assertions=[("v", "type_check", "bool")])) != []


def test_E2_json_integers_satisfy_a_float_check():
    rule = [("v", "type_check", "float")]
    assert evaluate({"v": 5}, contract(assertions=rule)) == []
    assert evaluate({"v": 5.5}, contract(assertions=rule)) == []
    assert evaluate({"v": "5"}, contract(assertions=rule)) != []


def test_E3_unknown_type_name_fails_closed():
    assert evaluate({"v": 1}, contract(assertions=[("v", "type_check", "integer")])) == [
        "Unknown type 'integer' in type_check for field 'v'."
    ]


@pytest.mark.parametrize("kind", ["regx", "minimum_sender_reputation", "", "RANGE"])
def test_E4_unsupported_assertion_types_fail_closed(kind):
    result = evaluate({"v": 1}, contract(assertions=[("v", kind, 1)]))
    assert result == [f"Unsupported assertion type '{kind}' for field 'v'."]


def test_E5_booleans_do_not_satisfy_range_checks():
    assert evaluate({"v": True}, contract(assertions=[("v", "range", {"min": 0, "max": 5})])) == [
        "Field 'v' range check failed."
    ]


def test_E5_range_bounds_must_be_numbers():
    # The original compared strings lexicographically; that was accidental.
    assert evaluate({"v": "99"}, contract(assertions=[("v", "range", {"min": "x"})])) == [
        "Field 'v' range check failed."
    ]


def test_E6_bad_regex_inputs_are_violations_not_crashes():
    assert evaluate({"v": "a"}, contract(assertions=[("v", "regex", "(")])) == [
        "Field 'v' has an invalid pattern '('."
    ]
    assert evaluate({"v": "a"}, contract(assertions=[("v", "regex", 5)])) == [
        "Field 'v' has an invalid or oversized pattern."
    ]
    assert evaluate({"v": "a"}, contract(assertions=[("v", "regex", "")])) != []


def test_E6_regex_size_limits():
    long_pattern = "a" * (MAX_PATTERN_LENGTH + 1)
    assert evaluate({"v": "a"}, contract(assertions=[("v", "regex", long_pattern)])) == [
        "Field 'v' has an invalid or oversized pattern."
    ]
    ok_pattern = "a" * MAX_PATTERN_LENGTH
    assert evaluate({"v": "a"}, contract(assertions=[("v", "regex", ok_pattern)])) != []  # no match, but checked
    big_value = "a" * (MAX_REGEX_INPUT + 1)
    assert evaluate({"v": big_value}, contract(assertions=[("v", "regex", "a")])) == [
        "Field 'v' is too long to check against pattern 'a'."
    ]
    assert evaluate({"v": "a" * MAX_REGEX_INPUT}, contract(assertions=[("v", "regex", "a")])) == []


# ---------- parsing a contract definition (strict) ----------

GOOD = {
    "required_fields": ["amount"],
    "assertions": [
        {"field": "amount", "type": "range", "value": {"min": 0, "max": 100.5}},
        {"field": "currency", "type": "regex", "value": "^[A-Z]{3}$"},
        {"field": "amount", "type": "type_check", "value": "float"},
        {"field": "note", "type": "exists"},
    ],
    "on_fail": "escalate",
}


def test_valid_contract_parses_and_roundtrips():
    parsed = contract_from_dict(GOOD)
    assert parsed.on_fail == "escalate"
    assert parsed.required_fields == ("amount",)
    assert len(parsed.assertions) == 4
    assert contract_from_dict(contract_to_dict(parsed)) == parsed


def test_missing_contract_means_an_empty_blocking_contract():
    assert contract_from_dict(None) == Contract()
    assert contract_from_dict({}) == Contract()
    assert Contract().on_fail == "block"


def _mutated(mutate):
    data = json.loads(json.dumps(GOOD))
    mutate(data)
    return data


BAD_CONTRACTS = [
    ("typo in top-level key", lambda d: d.update(required_field=["x"])),
    ("required_fields not a list", lambda d: d.update(required_fields="amount")),
    ("required field not a string", lambda d: d.update(required_fields=[1])),
    ("empty required field name", lambda d: d.update(required_fields=[""])),
    ("assertions not a list", lambda d: d.update(assertions={})),
    ("assertion not an object", lambda d: d.update(assertions=["x"])),
    ("unknown key in assertion", lambda d: d["assertions"][0].update(extra=1)),
    ("assertion without field", lambda d: d["assertions"][0].pop("field")),
    ("empty assertion field", lambda d: d["assertions"][0].update(field="")),
    ("unknown assertion type", lambda d: d["assertions"][0].update(type="regx")),
    ("minimum_sender_reputation unsupported", lambda d: d["assertions"][0].update(type="minimum_sender_reputation")),
    ("type_check with unknown type", lambda d: d["assertions"][2].update(value="integer")),
    ("range value not an object", lambda d: d["assertions"][0].update(value=5)),
    ("range with unknown key", lambda d: d["assertions"][0].update(value={"min": 0, "limit": 1})),
    ("range bound not a number", lambda d: d["assertions"][0].update(value={"min": "0"})),
    ("range bound boolean", lambda d: d["assertions"][0].update(value={"max": True})),
    ("range without any bound", lambda d: d["assertions"][0].update(value={})),
    ("range with both bounds null", lambda d: d["assertions"][0].update(value={"min": None, "max": None})),
    ("regex not a string", lambda d: d["assertions"][1].update(value=5)),
    ("regex empty", lambda d: d["assertions"][1].update(value="")),
    ("regex too long", lambda d: d["assertions"][1].update(value="a" * (MAX_PATTERN_LENGTH + 1))),
    ("regex invalid", lambda d: d["assertions"][1].update(value="(")),
    ("unknown on_fail", lambda d: d.update(on_fail="ignore")),
    ("on_fail not a string", lambda d: d.update(on_fail=None)),
]


@pytest.mark.parametrize("label, mutate", BAD_CONTRACTS, ids=[b[0] for b in BAD_CONTRACTS])
def test_invalid_contract_definitions_are_rejected(label, mutate):
    with pytest.raises(ContractError):
        contract_from_dict(_mutated(mutate))


def test_non_object_contract_is_rejected():
    for bad in ("x", 5, [], True):
        with pytest.raises(ContractError):
            contract_from_dict(bad)


# ---------- stored bytes ----------

def test_contract_bytes_do_not_depend_on_key_order():
    a = contract_from_dict({"on_fail": "block", "required_fields": ["x"], "assertions": []})
    b = contract_from_dict({"assertions": [], "required_fields": ["x"], "on_fail": "block"})
    assert serialize_contract(a) == serialize_contract(b)


def test_contract_bytes_are_compact_sorted_ascii_json():
    c = contract_from_dict(GOOD)
    raw = serialize_contract(c)
    assert raw.isascii() and b" " not in raw.replace(b"^[A-Z]{3}$", b"")
    assert json.loads(raw) == contract_to_dict(c)
    assert b'"max":100.5' in raw


def test_contract_bytes_golden_value():
    c = contract_from_dict({"required_fields": ["a"], "assertions": [], "on_fail": "block"})
    assert serialize_contract(c) == b'{"assertions":[],"on_fail":"block","required_fields":["a"]}'
    assert sha256_hex(serialize_contract(c)) == sha256_hex(
        b'{"assertions":[],"on_fail":"block","required_fields":["a"]}'
    )


def test_violation_bytes_keep_order_and_escape_non_ascii():
    raw = serialize_violations(["second", "caf\u00e9", "a\ud800b"])
    assert raw.isascii()
    assert json.loads(raw) == ["second", "caf\u00e9", "a\ud800b"]
    assert serialize_violations([]) == b"[]"


# ---------- robustness ----------

def test_evaluate_never_raises_for_odd_contracts_and_payloads():
    rng = random.Random(5)
    junk = [None, True, False, 0, 1, -1, 2.5, "", "x", "(", [], [1], {}, {"min": 1}, {"min": "a"}]
    kinds = ["exists", "type_check", "range", "regex", "nope", "", None, 5]
    for _ in range(3000):
        payload = {f: rng.choice(junk) for f in "abc" if rng.random() < 0.8}
        assertions = tuple(
            Assertion(rng.choice("abcd"), rng.choice(kinds), rng.choice(junk))
            for _ in range(rng.randint(0, 4))
        )
        result = evaluate(payload, Contract(("a", "z"), assertions))
        assert isinstance(result, list) and all(isinstance(v, str) for v in result)


def test_parsing_random_garbage_only_ever_raises_contract_error():
    rng = random.Random(6)
    junk = [None, True, 0, 1.5, "x", "", [], [1], {}, {"field": "a"}, {"type": "exists"}, {"field": "a", "type": "range", "value": 3}]
    for _ in range(3000):
        data = {
            rng.choice(["required_fields", "assertions", "on_fail", "extra"]): rng.choice(junk)
            for _ in range(rng.randint(0, 3))
        }
        try:
            contract_from_dict(data)
        except ContractError:
            pass
