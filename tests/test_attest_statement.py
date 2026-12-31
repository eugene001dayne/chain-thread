import json
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from chainthread.attest import dsse
from chainthread.attest.canonical import canonicalize, sha256_hex
from chainthread.attest.dsse import VerificationError
from chainthread.attest.keys import generate_private_key, key_id
from chainthread.attest.statement import (
    _timestamp,
    PAYLOAD_TYPE,
    PREDICATE_TYPE,
    StatementError,
    attest,
    build_statement,
    format_timestamp,
    now_timestamp,
    parse_statement,
    record_hash,
    verify_record,
)

H1 = sha256_hex(b"one")
H2 = sha256_hex(b"two")
H3 = sha256_hex(b"three")
KID = "kPrK_qmxVWaYVA9wwBF6Iuo3vVzz7TxHCTwXBygrS4k"


def fields(**overrides):
    base = dict(
        chain_id="chain-1",
        envelope_id="env-1",
        seq=1,
        prev=None,
        issued_at="2026-12-12T10:15:30.123Z",
        input_sha256=H1,
        contract_sha256=H2,
        result="pass",
        violation_count=0,
        violations_sha256=H3,
        evaluator_version="0.11.0",
    )
    base.update(overrides)
    return base


def trusted(*keys):
    return {key_id(k.public_key()): k.public_key() for k in keys}


def stmt(seq=1):
    """A valid Statement as a plain dict, for building mutated variants."""
    prev = None if seq == 1 else H3
    return json.loads(build_statement(kid=KID, **fields(seq=seq, prev=prev)))


# ---------- building and parsing ----------

def test_build_then_parse_roundtrip():
    payload = build_statement(kid=KID, contract_name="payments", contract_version="1.2.0", **fields())
    record = parse_statement(payload)
    assert record.chain_id == "chain-1"
    assert record.envelope_id == "env-1"
    assert record.seq == 1 and record.prev is None
    assert record.kid == KID
    assert record.input_sha256 == H1
    assert record.contract_sha256 == H2
    assert (record.contract_name, record.contract_version) == ("payments", "1.2.0")
    assert record.result == "pass" and record.violation_count == 0
    assert record.violations_sha256 == H3
    assert (record.evaluator_name, record.evaluator_version) == ("chainthread", "0.11.0")
    assert record.payload == payload


def test_optional_contract_fields_may_be_absent():
    record = parse_statement(build_statement(kid=KID, **fields()))
    assert record.contract_name is None and record.contract_version is None


def test_output_is_deterministic_and_canonical():
    a = build_statement(kid=KID, **fields())
    b = build_statement(kid=KID, **fields())
    assert a == b
    assert a == canonicalize(json.loads(a))


def test_record_hash_is_sha256_of_exact_payload_bytes():
    payload = build_statement(kid=KID, **fields())
    assert record_hash(payload) == sha256_hex(payload)
    assert parse_statement(payload).record_hash == sha256_hex(payload)


def test_second_record_links_to_the_first():
    first = build_statement(kid=KID, **fields())
    second = build_statement(kid=KID, **fields(seq=2, prev=record_hash(first)))
    assert parse_statement(second).prev == record_hash(first)


def test_builder_refuses_what_the_parser_would_reject():
    with pytest.raises(StatementError):
        build_statement(kid=KID, **fields(result="pass", violation_count=3))
    with pytest.raises(StatementError):
        build_statement(kid=KID, **fields(seq=2, prev=None))


# ---------- strict schema: every rule has a test that breaks it ----------

def _set(path, value):
    def apply(d):
        node = d
        for part in path[:-1]:
            node = node[part]
        node[path[-1]] = value
    return apply


def _drop(*path):
    def apply(d):
        node = d
        for part in path[:-1]:
            node = node[part]
        del node[path[-1]]
    return apply


P = "predicate"
E = "evaluation"
BAD_SEQ1 = [
    ("extra top-level field", _set(["extra"], 1)),
    ("missing top-level field", _drop("subject")),
    ("wrong _type", _set(["_type"], "https://in-toto.io/Statement/v0.1")),
    ("wrong predicateType", _set(["predicateType"], PREDICATE_TYPE.replace("/v1", "/v2"))),
    ("extra predicate field", _set([P, "extra"], 1)),
    ("missing predicate field", _drop(P, "chainId")),
    ("extra evaluation field", _set([P, E, "extra"], 1)),
    ("extra contract field", _set([P, E, "contract", "extra"], "x")),
    ("extra evaluator field", _set([P, "evaluator", "extra"], "x")),
    ("two subjects", lambda d: d["subject"].append(dict(d["subject"][0]))),
    ("no subjects", _set(["subject"], [])),
    ("subject is not a list", _set(["subject"], {})),
    ("extra digest algorithm", _set(["subject", 0, "digest", "sha512"], "ab")),
    ("uppercase input hash", _set(["subject", 0, "digest", "sha256"], H1.upper())),
    ("short input hash", _set(["subject", 0, "digest", "sha256"], H1[:-1])),
    ("wrong subject prefix", _set(["subject", 0, "name"], "urn:other:env-1")),
    ("empty envelope id", _set(["subject", 0, "name"], "urn:chainthread:envelope:")),
    ("envelope id with space", _set(["subject", 0, "name"], "urn:chainthread:envelope:a b")),
    ("envelope id too long", _set(["subject", 0, "name"], "urn:chainthread:envelope:" + "a" * 129)),
    ("bad chainId", _set([P, "chainId"], "has space")),
    ("empty chainId", _set([P, "chainId"], "")),
    ("seq zero", _set([P, "seq"], 0)),
    ("seq negative", _set([P, "seq"], -1)),
    ("seq as string", _set([P, "seq"], "1")),
    ("seq as boolean", _set([P, "seq"], True)),
    ("prev set on first record", _set([P, "prev"], H3)),
    ("kid wrong length", _set([P, "kid"], KID[:-1])),
    ("kid with padding", _set([P, "kid"], KID[:-1] + "=")),
    ("kid not a string", _set([P, "kid"], 5)),
    ("timestamp without milliseconds", _set([P, "issuedAt"], "2026-12-12T10:15:30Z")),
    ("timestamp with offset", _set([P, "issuedAt"], "2026-12-12T10:15:30.123+00:00")),
    ("timestamp lowercase z", _set([P, "issuedAt"], "2026-12-12T10:15:30.123z")),
    ("timestamp space separator", _set([P, "issuedAt"], "2026-12-12 10:15:30.123Z")),
    ("timestamp impossible date", _set([P, "issuedAt"], "2026-02-30T10:15:30.123Z")),
    ("timestamp month 13", _set([P, "issuedAt"], "2026-13-12T10:15:30.123Z")),
    ("result not allowed", _set([P, E, "result"], "maybe")),
    ("pass with violations", _set([P, E, "violationCount"], 1)),
    ("fail without violations", _set([P, E, "result"], "fail")),
    ("negative count", _set([P, E, "violationCount"], -1)),
    ("count as boolean", _set([P, E, "violationCount"], False)),
    ("count as string", _set([P, E, "violationCount"], "0")),
    ("bad violations hash", _set([P, E, "violationsSha256"], "xyz")),
    ("bad contract hash", _set([P, E, "contract", "sha256"], H2.upper())),
    ("empty evaluator name", _set([P, "evaluator", "name"], "")),
    ("control char in evaluator version", _set([P, "evaluator", "version"], "1.0\n")),
    ("contract name too long", _set([P, E, "contract", "name"], "n" * 257)),
    ("contract name with newline", _set([P, E, "contract", "name"], "a\nb")),
]


@pytest.mark.parametrize("label, mutate", BAD_SEQ1, ids=[b[0] for b in BAD_SEQ1])
def test_schema_violations_are_rejected(label, mutate):
    d = stmt()
    mutate(d)
    with pytest.raises(StatementError):
        parse_statement(canonicalize(d))


BAD_SEQ2 = [
    ("prev missing on later record", _set([P, "prev"], None)),
    ("prev uppercase", _set([P, "prev"], H3.upper())),
    ("prev too short", _set([P, "prev"], H3[:10])),
]


@pytest.mark.parametrize("label, mutate", BAD_SEQ2, ids=[b[0] for b in BAD_SEQ2])
def test_prev_rules_for_later_records(label, mutate):
    d = stmt(seq=2)
    mutate(d)
    with pytest.raises(StatementError):
        parse_statement(canonicalize(d))


# ---------- parsing strictness ----------

def test_non_canonical_bytes_are_rejected_by_default():
    d = stmt()
    for variant in (
        json.dumps(d).encode(),                    # spaces
        json.dumps(d, indent=2).encode(),          # pretty-printed
        json.dumps(dict(reversed(list(d.items()))), separators=(",", ":")).encode(),  # compact, keys out of order
    ):
        with pytest.raises(StatementError, match="canonical"):
            parse_statement(variant)


def test_non_canonical_bytes_can_be_allowed_explicitly():
    d = stmt()
    record = parse_statement(json.dumps(d).encode(), require_canonical=False)
    assert record.seq == 1


@pytest.mark.parametrize(
    "bad",
    [
        b"not json",
        b"",
        b"[]",
        b'{"a":1,"a":2}',
        b"\xff\xfe",
        b'{"predicate":{"seq":1.0}}',
        b'{"x":NaN}',
    ],
)
def test_unparseable_input_is_rejected(bad):
    with pytest.raises(StatementError):
        parse_statement(bad)


def test_float_in_a_signed_field_is_rejected():
    payload = build_statement(kid=KID, **fields())
    tampered = payload.replace(b'"seq":1', b'"seq":1.0')
    assert tampered != payload
    with pytest.raises(StatementError):
        parse_statement(tampered, require_canonical=False)


# ---------- timestamps ----------

def test_format_timestamp_truncates_to_milliseconds():
    moment = datetime(2026, 12, 12, 10, 15, 30, 123999, tzinfo=timezone.utc)
    assert format_timestamp(moment) == "2026-12-12T10:15:30.123Z"


def test_format_timestamp_converts_to_utc():
    plus_two = timezone(timedelta(hours=2))
    moment = datetime(2026, 12, 12, 12, 0, 0, 5000, tzinfo=plus_two)
    assert format_timestamp(moment) == "2026-12-12T10:00:00.005Z"


def test_format_timestamp_requires_timezone():
    with pytest.raises(ValueError):
        format_timestamp(datetime(2026, 12, 12, 10, 0, 0))


def test_now_timestamp_is_accepted_by_the_parser():
    payload = build_statement(kid=KID, **fields(issued_at=now_timestamp()))
    assert parse_statement(payload).seq == 1


# ---------- signing and verification ----------

def test_attest_and_verify_roundtrip():
    key = generate_private_key()
    envelope = attest(key, **fields())
    record = verify_record(envelope, trusted(key))
    assert record.kid == key_id(key.public_key())
    assert record.chain_id == "chain-1"


def test_envelope_uses_the_in_toto_payload_type():
    envelope = attest(generate_private_key(), **fields())
    assert envelope["payloadType"] == PAYLOAD_TYPE == "application/vnd.in-toto+json"


def test_kid_cannot_be_supplied_to_attest():
    with pytest.raises(TypeError):
        attest(generate_private_key(), kid=KID, **fields())


def test_non_ascii_text_survives_signing_and_verification():
    # Exercises the DSSE byte-length rule end to end: "é" and "日本" are
    # multi-byte in UTF-8, so a character count would sign the wrong bytes.
    key = generate_private_key()
    envelope = attest(key, **fields(contract_name="paiement-é-日本"))
    record = verify_record(envelope, trusted(key))
    assert record.contract_name == "paiement-é-日本"


def test_edited_payload_is_rejected():
    key = generate_private_key()
    envelope = attest(key, **fields())
    forged = build_statement(kid=key_id(key.public_key()), **fields(result="fail", violation_count=2))
    envelope["payload"] = dsse.b64_encode(forged)
    with pytest.raises(VerificationError):
        verify_record(envelope, trusted(key))


def test_record_signed_by_an_untrusted_key_is_rejected():
    envelope = attest(generate_private_key(), **fields())
    with pytest.raises(VerificationError):
        verify_record(envelope, trusted(generate_private_key()))


def test_kid_inside_the_record_must_match_the_verifying_key():
    key_a, key_b = generate_private_key(), generate_private_key()
    # Statement names key B, but key A signs it.
    payload = build_statement(kid=key_id(key_b.public_key()), **fields())
    envelope = dsse.sign(payload, PAYLOAD_TYPE, key_a)
    with pytest.raises(VerificationError, match="kid"):
        verify_record(envelope, trusted(key_a, key_b))


def test_swapping_the_unsigned_key_hint_does_not_help_a_forger():
    key_a, key_b = generate_private_key(), generate_private_key()
    envelope = attest(key_a, **fields())
    envelope["signatures"][0]["keyid"] = key_id(key_b.public_key())
    with pytest.raises(VerificationError):
        verify_record(envelope, trusted(key_a, key_b))


def test_wrong_payload_type_is_rejected():
    key = generate_private_key()
    payload = build_statement(kid=key_id(key.public_key()), **fields())
    envelope = dsse.sign(payload, "application/json", key)
    with pytest.raises(VerificationError):
        verify_record(envelope, trusted(key))


def test_valid_signature_over_an_invalid_statement_is_a_statement_error():
    key = generate_private_key()
    envelope = dsse.sign(b'{"hello":"world"}', PAYLOAD_TYPE, key)
    with pytest.raises(StatementError):
        verify_record(envelope, trusted(key))


def test_bad_signature_is_reported_before_the_payload_is_parsed():
    key = generate_private_key()
    envelope = dsse.sign(b"\xff not json", PAYLOAD_TYPE, key)
    envelope["payload"] = dsse.b64_encode(b"\xfe other garbage")
    with pytest.raises(VerificationError):
        verify_record(envelope, trusted(key))


# ---------- golden vectors shared with other languages ----------

VECTORS = Path(__file__).parent / "vectors" / "attestation-v1.json"


@pytest.fixture(scope="module")
def vectors():
    return json.loads(VECTORS.read_text(encoding="utf-8"))


def test_golden_vectors_are_reproduced_exactly(vectors):
    seed = bytes.fromhex(vectors["key"]["seedHex"])
    key = Ed25519PrivateKey.from_private_bytes(seed)
    assert key_id(key.public_key()) == vectors["key"]["keyId"]
    for entry in vectors["records"]:
        assert attest(key, **entry["fields"]) == entry["envelope"]
        payload = build_statement(kid=vectors["key"]["keyId"], **entry["fields"])
        assert payload.decode("utf-8") == entry["payload"]
        assert record_hash(payload) == entry["recordHash"]


def test_golden_vectors_verify_and_chain(vectors):
    seed = bytes.fromhex(vectors["key"]["seedHex"])
    key = Ed25519PrivateKey.from_private_bytes(seed)
    keys = trusted(key)
    previous = None
    for entry in vectors["records"]:
        record = verify_record(entry["envelope"], keys)
        assert record.prev == previous
        previous = record.record_hash
        assert previous == entry["recordHash"]
    assert vectors["predicateType"] == PREDICATE_TYPE
    assert vectors["payloadType"] == PAYLOAD_TYPE


@pytest.mark.parametrize("digits", ["\u0662\u0660\u0662\u0666", "\uff12\uff10\uff12\uff16"])
def test_a_timestamp_written_with_digits_of_another_script_is_refused(digits):
    with pytest.raises(StatementError, match="issuedAt"):
        _timestamp(digits + "-12-12T10:15:30.123Z", "issuedAt")
