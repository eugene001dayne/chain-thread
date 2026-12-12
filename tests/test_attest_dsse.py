import json

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from chainthread.attest import dsse
from chainthread.attest.dsse import (
    DSSEError,
    VerificationError,
    b64_decode,
    b64_encode,
    pae,
    parse_envelope,
    sign,
    verify,
)
from chainthread.attest.keys import generate_private_key, key_id

PT = "application/vnd.in-toto+json"
KNOWN_SIG = "8Z+Ul4Od6melJRaAKdrZYj8OzivgSSf58nKSDtTcWMbnhOQqt8+DsTXKG1cCGOc7DQgIpg0/gZIp5vavhevKDA=="
KNOWN_KEYID = "kPrK_qmxVWaYVA9wwBF6Iuo3vVzz7TxHCTwXBygrS4k"


def trusted(*keys):
    return {key_id(k.public_key()): k.public_key() for k in keys}


# ---------- PAE ----------

def test_pae_matches_the_spec_test_vector():
    # secure-systems-lab/dsse protocol.md, "Test Vectors"
    assert (
        pae("http://example.com/HelloWorld", b"hello world")
        == b"DSSEv1 29 http://example.com/HelloWorld 11 hello world"
    )


def test_pae_empty_type_and_body():
    assert pae("", b"") == b"DSSEv1 0  0 "


def test_pae_lengths_are_bytes_not_characters():
    # "é" is 1 character but 2 UTF-8 bytes
    assert pae("\u00e9", b"x") == b"DSSEv1 2 \xc3\xa9 1 x"
    assert pae("t", "\u00e9".encode("utf-8")) == b"DSSEv1 1 t 2 \xc3\xa9"


def test_pae_has_no_ambiguity_between_type_and_body():
    assert pae("ab", b"c") != pae("a", b"bc")


def test_pae_input_validation():
    with pytest.raises(TypeError):
        pae("t", "not bytes")
    with pytest.raises(TypeError):
        pae(b"t", b"x")
    with pytest.raises(DSSEError):
        pae("\ud800", b"x")


# ---------- base64 ----------

def test_b64_roundtrip():
    for raw in (b"", b"a", b"ab", b"abc", bytes(range(256))):
        assert b64_decode(b64_encode(raw)) == raw


def test_b64_accepts_url_safe_alphabet_too():
    raw = bytes([0xFB, 0xFF])
    assert b64_encode(raw) == "+/8="
    assert b64_decode("+/8=") == raw
    assert b64_decode("-_8=") == raw


@pytest.mark.parametrize(
    "bad",
    [
        "QQ",        # missing padding
        "QQ=",       # wrong padding length
        "eB==",      # non-canonical trailing bits (canonical is "eA==")
        "QQ== ",     # whitespace
        "QQ==\n",    # newline
        " QQ==",
        "ab+_",      # mixed alphabets
        "QQ=!",      # not base64
        "Q=Q=",      # padding in the middle
        "====",
    ],
)
def test_b64_rejects_malformed_or_non_canonical_input(bad):
    with pytest.raises(DSSEError):
        b64_decode(bad)


def test_b64_rejects_non_strings():
    with pytest.raises(DSSEError):
        b64_decode(None)
    with pytest.raises(DSSEError):
        b64_decode(b"QQ==")


# ---------- parsing ----------

SPEC_ENVELOPE = (
    '{"payload": "aGVsbG8gd29ybGQ=", "payloadType": "http://example.com/HelloWorld", '
    '"signatures": [{"sig": "A3JqsQGtVsJ2O2xqrI5IcnXip5GToJ3F+FnZ+O88SjtR6rDAajabZKciJTfUiHqJPcIAriEGAHTVeCUjW2JIZA=="}]}'
)


def test_spec_envelope_parses():
    env = parse_envelope(SPEC_ENVELOPE)
    assert env.payload == b"hello world"
    assert env.payload_type == "http://example.com/HelloWorld"
    assert len(env.signatures) == 1
    assert len(env.signatures[0].sig) == 64
    assert env.signatures[0].keyid is None


def test_keyid_is_read_when_present():
    text = SPEC_ENVELOPE.replace('{"sig"', '{"keyid": "66301bbf", "sig"')
    assert parse_envelope(text).signatures[0].keyid == "66301bbf"


def test_unknown_envelope_members_are_ignored():
    obj = json.loads(SPEC_ENVELOPE)
    obj["futureField"] = {"x": [1, 2]}
    obj["signatures"][0]["extra"] = 1
    assert parse_envelope(obj).payload == b"hello world"


@pytest.mark.parametrize(
    "mutate",
    [
        lambda o: o.pop("payload"),
        lambda o: o.update(payload=5),
        lambda o: o.update(payload="not base64!"),
        lambda o: o.pop("payloadType"),
        lambda o: o.update(payloadType=""),
        lambda o: o.update(payloadType=7),
        lambda o: o.pop("signatures"),
        lambda o: o.update(signatures=[]),
        lambda o: o.update(signatures="x"),
        lambda o: o.update(signatures=["x"]),
        lambda o: o["signatures"][0].pop("sig"),
        lambda o: o["signatures"][0].update(sig="eB=="),
        lambda o: o["signatures"][0].update(keyid=5),
    ],
)
def test_malformed_envelopes_are_rejected(mutate):
    obj = json.loads(SPEC_ENVELOPE)
    mutate(obj)
    with pytest.raises(DSSEError):
        parse_envelope(obj)


def test_non_object_and_bad_json_are_rejected():
    for bad in ('[]', '"x"', "not json", ""):
        with pytest.raises(DSSEError):
            parse_envelope(bad)


def test_duplicate_keys_and_nan_in_envelope_json_are_rejected():
    with pytest.raises(DSSEError):
        parse_envelope('{"payload":"","payload":"","payloadType":"t","signatures":[{"sig":""}]}')
    with pytest.raises(DSSEError):
        parse_envelope('{"payload":"","payloadType":"t","signatures":[{"sig":""}],"x":NaN}')


# ---------- sign / verify ----------

def test_sign_and_verify_roundtrip():
    key = generate_private_key()
    env = sign(b'{"hello":"world"}', PT, key)
    assert list(env.keys()) == ["payload", "payloadType", "signatures"]
    result = verify(env, trusted(key), payload_type=PT)
    assert result.payload == b'{"hello":"world"}'
    assert result.payload_type == PT
    assert result.keyid == key_id(key.public_key())


def test_roundtrip_through_json_text():
    key = generate_private_key()
    text = json.dumps(sign(b"data", PT, key))
    assert verify(text, trusted(key), payload_type=PT).payload == b"data"
    assert verify(text.encode("utf-8"), trusted(key), payload_type=PT).payload == b"data"


def test_signing_is_deterministic():
    key = generate_private_key()
    assert sign(b"x", PT, key) == sign(b"x", PT, key)


def test_known_answer_signature():
    # Fixed key (RFC 8032 test 1 seed) so other languages can reuse this vector.
    seed = bytes.fromhex(
        "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60"
    )
    key = Ed25519PrivateKey.from_private_bytes(seed)
    env = sign(b'{"hello":"world"}', PT, key)
    assert env["signatures"][0]["sig"] == KNOWN_SIG
    assert env["signatures"][0]["keyid"] == KNOWN_KEYID
    assert env["payload"] == "eyJoZWxsbyI6IndvcmxkIn0="


# ---------- tamper tests ----------

def make():
    key = generate_private_key()
    return key, sign(b'{"result":"pass"}', PT, key)


def test_changed_payload_is_rejected():
    key, env = make()
    env["payload"] = b64_encode(b'{"result":"fail"}')
    with pytest.raises(VerificationError):
        verify(env, trusted(key), payload_type=PT)


def test_single_flipped_payload_byte_is_rejected():
    key, env = make()
    raw = bytearray(b'{"result":"pass"}')
    raw[3] ^= 0x01
    env["payload"] = b64_encode(bytes(raw))
    with pytest.raises(VerificationError):
        verify(env, trusted(key), payload_type=PT)


def test_changed_signature_is_rejected():
    key, env = make()
    sig = bytearray(b64_decode(env["signatures"][0]["sig"]))
    sig[0] ^= 0x01
    env["signatures"][0]["sig"] = b64_encode(bytes(sig))
    with pytest.raises(VerificationError):
        verify(env, trusted(key), payload_type=PT)


def test_payload_type_is_covered_by_the_signature():
    # Domain separation: a signature for one type must not verify as another.
    key = generate_private_key()
    env = sign(b"data", "application/vnd.example.a+json", key)
    env["payloadType"] = "application/vnd.example.b+json"
    with pytest.raises(VerificationError):
        verify(env, trusted(key), payload_type="application/vnd.example.b+json")


def test_unexpected_payload_type_is_rejected_before_anything_else():
    key, env = make()
    with pytest.raises(VerificationError, match="unexpected payload type"):
        verify(env, trusted(key), payload_type="application/other")


def test_wrong_key_is_rejected():
    _, env = make()
    with pytest.raises(VerificationError):
        verify(env, trusted(generate_private_key()), payload_type=PT)


def test_untrusted_keyid_is_skipped_not_guessed():
    key, env = make()
    env["signatures"][0]["keyid"] = "unknown"
    with pytest.raises(VerificationError):
        verify(env, trusted(key), payload_type=PT)


def test_swapping_a_valid_signature_from_another_envelope_is_rejected():
    key = generate_private_key()
    first = sign(b"first", PT, key)
    second = sign(b"second", PT, key)
    first["signatures"] = second["signatures"]
    with pytest.raises(VerificationError):
        verify(first, trusted(key), payload_type=PT)


def test_missing_keyid_tries_trusted_keys():
    key, env = make()
    del env["signatures"][0]["keyid"]
    assert verify(env, trusted(key), payload_type=PT).keyid == key_id(key.public_key())


def test_one_good_signature_among_bad_ones_is_enough():
    key, env = make()
    other = generate_private_key()
    bad = sign(b'{"result":"pass"}', PT, other)["signatures"][0]
    env["signatures"].insert(0, bad)
    assert verify(env, trusted(key), payload_type=PT).payload == b'{"result":"pass"}'


def test_no_trusted_keys_means_failure():
    _, env = make()
    with pytest.raises(VerificationError):
        verify(env, {}, payload_type=PT)


def test_verify_does_not_parse_the_payload():
    # The payload is not JSON, yet a valid signature still verifies:
    # parsing is the caller's job, and happens only AFTER verification.
    key = generate_private_key()
    env = sign(b"\xff not json at all", PT, key)
    assert verify(env, trusted(key), payload_type=PT).payload == b"\xff not json at all"


def test_bad_signature_wins_over_bad_payload():
    key = generate_private_key()
    env = sign(b"\xff not json", PT, key)
    env["payload"] = b64_encode(b"\xfe different garbage")
    with pytest.raises(VerificationError):
        verify(env, trusted(key), payload_type=PT)


def test_module_exports():
    assert set(dsse.__all__) >= {"pae", "sign", "verify", "parse_envelope"}
