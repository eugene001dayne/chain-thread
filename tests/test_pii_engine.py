import random
import time

import pytest

from chainthread.pii import (
    MAX_DEPTH,
    PII_TYPES,
    PIIError,
    detect,
    redact_payload,
    redact_text,
    scan_payload,
)

# ---------- pinned behaviour: outputs recorded from the ORIGINAL scanner ----------

RECORDED_DETECT = [
    ('contact alice@example.com today', ['email']),
    ('call (555) 123-4567 now', ['phone']),
    ('card 4111 1111 1111 1111 ok', ['credit_card']),
    ('ssn 123-45-6789', ['ssn']),
    ('server 192.168.1.10 down', ['ip_address']),
    ('token ABCDEF0123456789abcdef0123456789', ['api_key']),
    ('nothing to see here', []),
    ('a@b.co and 555-123-4567', ['email', 'phone']),
    ('ssn 078-05-1120 from 10.0.0.1', ['ssn', 'ip_address']),
    ('id 12345', []),
    ('', []),
    ('mail bob.smith+tag@mail.co.uk', ['email']),
]


@pytest.mark.parametrize("text, expected", RECORDED_DETECT)
def test_matches_the_original_scanner(text, expected):
    assert detect(text) == expected


# ---------- detection ----------

def test_types_are_reported_in_a_fixed_order():
    text = "10.0.0.1 123-45-6789 4111 1111 1111 1111 a@b.co 555-123-4567"
    assert detect(text) == [t for t in PII_TYPES if t in detect(text)]
    assert detect(text) == ["email", "phone", "credit_card", "ssn", "ip_address"]


def test_non_string_values_are_checked_as_text():
    assert detect(5551234567) == ["phone"]
    assert detect(None) == []


@pytest.mark.parametrize("card", ["4111 1111 1111 1111", "4111-1111-1111-1111", "4111111111111111",
                                  "5500 0000 0000 0004"])
def test_valid_card_numbers_are_detected(card):
    assert "credit_card" in detect(f"pay with {card} please")


@pytest.mark.parametrize("not_a_card", ["1234 5678 9012 3456", "4111 1111 1111 1112", "0000 0000 0000 0001"])
def test_PII1_sixteen_digits_that_fail_the_luhn_check_are_not_cards(not_a_card):
    assert "credit_card" not in detect(not_a_card)


def test_PII1_a_card_next_to_other_digit_groups_is_still_found():
    # An invalid candidate ("4567 4111 1111 1111") must not hide the valid one after it.
    assert "credit_card" in detect("ref 4567 4111 1111 1111 1111")
    assert redact_text("ref 4567 4111 1111 1111 1111") == "ref 4567 [REDACTED_CARD]"


def test_PII2_ip_octets_must_be_at_most_255():
    assert "ip_address" in detect("host 192.168.1.1")
    assert "ip_address" in detect("host 255.255.255.255")
    assert "ip_address" not in detect("version 999.1.1.1")
    assert "ip_address" not in detect("release 1.2.3")
    assert "ip_address" in detect("build 256.1.2.3.4")  # contains 1.2.3.4


def test_PII3_scanning_long_strings_stays_fast():
    started = time.time()
    detect("a" * 50_000)
    detect("1" * 50_000)
    detect("a.b" * 25_000)
    assert time.time() - started < 2


def test_very_long_local_part_is_still_flagged():
    assert detect("a" * 100 + "@example.com") == ["email"]


# ---------- scanning payloads ----------

def test_scan_nested_objects():
    payload = {"user": {"email": "a@b.co", "name": "Ann"}, "note": "call 555-123-4567", "n": 5}
    assert scan_payload(payload) == {"user": {"email": ["email"]}, "note": ["phone"]}


def test_PII4_lists_are_scanned():
    payload = {"emails": ["safe", "a@b.co", {"phone": "555-123-4567"}], "matrix": [["10.0.0.1"]]}
    assert scan_payload(payload) == {
        "emails": {"[1]": ["email"], "[2]": {"phone": ["phone"]}},
        "matrix": {"[0]": {"[0]": ["ip_address"]}},
    }


def test_nothing_found_means_an_empty_result():
    assert scan_payload({"a": "hello", "b": [1, 2, "x"], "c": {"d": None}}) == {}
    assert scan_payload({}) == {}


def test_numbers_booleans_and_null_are_not_scanned():
    assert scan_payload({"n": 5551234567, "b": True, "x": None}) == {}


def test_scan_rejects_non_objects_and_deep_nesting():
    with pytest.raises(TypeError):
        scan_payload(["a"])
    deep = value = {}
    for _ in range(MAX_DEPTH + 2):
        value["k"] = {}
        value = value["k"]
    with pytest.raises(PIIError):
        scan_payload(deep)
    with pytest.raises(PIIError):
        redact_payload(deep)


# ---------- redaction ----------

def test_redact_replaces_each_type():
    payload = {
        "email": "mail a@b.co now",
        "phone": "call 555-123-4567",
        "card": "pay 4111 1111 1111 1111",
        "ssn": "id 123-45-6789",
        "ip": "from 10.0.0.1",
        "key": "token ABCDEF0123456789abcdef0123456789",
    }
    assert redact_payload(payload) == {
        "email": "mail [REDACTED_EMAIL] now",
        "phone": "call [REDACTED_PHONE]",
        "card": "pay [REDACTED_CARD]",
        "ssn": "id [REDACTED_SSN]",
        "ip": "from [REDACTED_IP]",
        "key": "token [REDACTED_KEY]",
    }


def test_PII5_api_keys_are_redacted_not_just_detected():
    assert detect("ABCDEF0123456789abcdef0123456789") == ["api_key"]
    assert redact_text("ABCDEF0123456789abcdef0123456789") == "[REDACTED_KEY]"


def test_cards_are_redacted_whole():
    assert redact_text("4111 1111 1111 1111") == "[REDACTED_CARD]"
    assert redact_text("4111111111111111") == "[REDACTED_CARD]"
    assert redact_text("card 5500-0000-0000-0004 end") == "card [REDACTED_CARD] end"


def test_PII6_whitespace_before_a_phone_number_is_kept():
    # The phone pattern can match a leading space; redaction must not eat it.
    assert redact_text("call 555-123-4567") == "call [REDACTED_PHONE]"
    assert redact_text("a  555-123-4567  b") == "a  [REDACTED_PHONE]  b"


def test_redaction_reaches_inside_lists_and_does_not_mutate_the_input():
    payload = {"people": [{"email": "a@b.co"}, "555-123-4567", 7]}
    snapshot = {"people": [{"email": "a@b.co"}, "555-123-4567", 7]}
    result = redact_payload(payload)
    assert result == {"people": [{"email": "[REDACTED_EMAIL]"}, "[REDACTED_PHONE]", 7]}
    assert payload == snapshot


def test_redacting_twice_changes_nothing_more():
    once = redact_payload({"a": "x@y.co 555-123-4567 123-45-6789 10.0.0.1 4111 1111 1111 1111"})
    assert redact_payload(once) == once


def test_redacted_output_scans_clean():
    payload = {"a": ["x@y.co", "555-123-4567", "123-45-6789", "10.0.0.1", "4111 1111 1111 1111",
                     "ABCDEF0123456789abcdef0123456789"]}
    assert scan_payload(redact_payload(payload)) == {}


def test_non_string_values_and_non_pii_text_are_untouched():
    payload = {"n": 1, "f": 2.5, "b": True, "x": None, "s": "plain text", "l": [1, "ok"]}
    assert redact_payload(payload) == payload


def test_redact_rejects_non_objects():
    with pytest.raises(TypeError):
        redact_payload("text")


# ---------- robustness ----------

def _random_value(rng, depth=0):
    if depth > 4 or rng.random() < 0.4:
        return rng.choice([None, True, 3, 2.5, "", "hello", "a@b.co", "555-123-4567",
                           "4111 1111 1111 1111", "10.0.0.1", "123-45-6789", "x" * 40])
    if rng.random() < 0.5:
        return [_random_value(rng, depth + 1) for _ in range(rng.randint(0, 3))]
    return {rng.choice("abc"): _random_value(rng, depth + 1) for _ in range(rng.randint(0, 3))}


def test_scan_and_redact_never_raise_on_random_json_like_data():
    rng = random.Random(8)
    for _ in range(2000):
        payload = {rng.choice("xyz"): _random_value(rng) for _ in range(rng.randint(0, 3))}
        findings = scan_payload(payload)
        redacted = redact_payload(payload)
        assert isinstance(findings, dict)
        assert scan_payload(redacted) == {}
