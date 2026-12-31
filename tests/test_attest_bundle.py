import copy
import json

import pytest

from chainthread.attest.bundle import InputError, is_hash, keys_from, verify_request
from chainthread.attest.keys import generate_private_key, key_id, public_jwk
from chainthread.attest.store import Store
from chainthread.server.service import Service


@pytest.fixture()
def svc(tmp_path):
    return Service(Store(tmp_path / "ct.db"), generate_private_key(), version="0.11.0-test")


@pytest.fixture()
def made(svc):
    chain_id = svc.create_chain({"name": "demo"})["chain_id"]
    for _ in range(3):
        svc.create_envelope(json.dumps({
            "chain_id": chain_id, "sender_id": "a", "sender_role": "r", "receiver_id": "b",
            "receiver_role": "s", "summary": "x", "payload": {"n": 1}}).encode())
    return svc.proofs.bundle(chain_id), svc.proofs.head(chain_id), svc.proofs.public_jwks()["keys"]


def code_of(call):
    with pytest.raises(InputError) as info:
        call()
    return info.value.code


def test_a_good_bundle_verifies_with_the_named_keys(made):
    bundle, _, keys = made
    result = verify_request({"bundle": bundle, "trusted_keys": keys}, {})
    assert result["ok"] is True and result["mode"] == "bundle" and result["verified"] == 3


def test_with_no_default_keys_and_none_named_nothing_verifies(made):
    bundle, _, _ = made
    result = verify_request({"bundle": bundle}, {})
    assert result["ok"] is False and result["trusted_key_ids"] == []


def test_default_keys_are_used_when_none_are_named(made, svc):
    bundle, _, _ = made
    result = verify_request({"bundle": bundle}, svc.proofs._trusted)
    assert result["ok"] is True


def test_named_keys_replace_the_defaults_rather_than_adding_to_them(made, svc):
    bundle, _, _ = made
    stranger = [public_jwk(generate_private_key().public_key())]
    result = verify_request({"bundle": bundle, "trusted_keys": stranger}, svc.proofs._trusted)
    assert result["ok"] is False


def test_a_pinned_head_and_a_checkpoint_cannot_both_be_given(made):
    bundle, head, keys = made
    request = {"bundle": bundle, "trusted_keys": keys, "pinned_head": head["head"], "checkpoint": head["checkpoint"]}
    assert code_of(lambda: verify_request(request, {})) == "invalid_request"


def test_pins_do_not_apply_to_one_attestation(made):
    bundle, head, keys = made
    request = {"envelope": bundle["attestations"][0], "trusted_keys": keys, "pinned_head": head["head"]}
    assert code_of(lambda: verify_request(request, {})) == "invalid_request"


@pytest.mark.parametrize("request_body,code", [
    ([], "invalid_body"),
    ({}, "invalid_request"),
    ({"bundle": {}, "chain": []}, "invalid_request"),
    ({"bundle": {}}, "invalid_bundle"),
    ({"chain": "x"}, "invalid_request"),
    ({"chain": [], "chain_id": 5}, "invalid_request"),
    ({"chain": [], "surprise": 1}, "invalid_field"),
    ({"chain": [], "trusted_keys": []}, "invalid_key"),
    ({"chain": [], "trusted_keys": [{"kty": "RSA"}]}, "invalid_key"),
    ({"chain": [], "trusted_keys": "x"}, "invalid_key"),
])
def test_malformed_requests_say_what_is_wrong(request_body, code):
    assert code_of(lambda: verify_request(request_body, {})) == code


def test_too_many_trusted_keys_are_refused():
    many = [public_jwk(generate_private_key().public_key()) for _ in range(21)]
    assert code_of(lambda: keys_from(many)) == "invalid_key"
    assert len(keys_from(many[:20])) == 20


def test_the_record_limit_is_a_parameter(made):
    bundle, _, keys = made
    assert code_of(lambda: verify_request({"bundle": bundle, "trusted_keys": keys}, {}, max_records=2)) == "too_many_records"
    assert verify_request({"bundle": bundle, "trusted_keys": keys}, {}, max_records=3)["ok"] is True


def test_the_pinned_head_must_be_exactly_the_documented_shape(made):
    bundle, head, keys = made
    good = head["head"]
    bad_pins = [dict(good, extra=1), {k: v for k, v in good.items() if k != "seq"}, dict(good, seq=0),
                dict(good, seq=True), dict(good, seq="3"), dict(good, record_hash="ABC"),
                dict(good, record_hash=good["record_hash"].upper()), dict(good, chain_id=5), "head", None]
    for pin in bad_pins:
        assert code_of(lambda: verify_request({"bundle": bundle, "trusted_keys": keys, "pinned_head": pin}, {})) == "invalid_request", pin


def test_key_ids_are_the_rfc_7638_thumbprints(made):
    _, _, keys = made
    parsed = keys_from(keys)
    assert list(parsed) == [key_id(k) for k in parsed.values()]


@pytest.mark.parametrize("version", [True, False, 2, "1", None, 0])
def test_the_bundle_version_must_be_the_integer_one(made, version):
    bundle, _, keys = made
    request = {"bundle": dict(bundle, bundle_version=version), "trusted_keys": keys}
    assert code_of(lambda: verify_request(request, {})) == "invalid_bundle"


def test_is_hash():
    assert is_hash("a" * 64) and is_hash("0123456789abcdef" * 4)
    assert not is_hash("a" * 63) and not is_hash("A" * 64) and not is_hash(5) and not is_hash("g" * 64)
