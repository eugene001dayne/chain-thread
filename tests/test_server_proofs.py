import json
import sqlite3

import pytest

from chainthread.attest import dsse
from chainthread.attest.canonical import sha256_hex
from chainthread.attest.checkpoint import verify_checkpoint
from chainthread.attest.keys import generate_private_key, key_id, public_jwk
from chainthread.attest.statement import parse_statement
from chainthread.attest.store import Store
from chainthread.server import proofs as proofs_module
from chainthread.server.errors import ServiceError
from chainthread.server.proofs import ProofService
from chainthread.server.service import Service


@pytest.fixture()
def key():
    return generate_private_key()


@pytest.fixture()
def store(tmp_path):
    return Store(tmp_path / "ct.db")


@pytest.fixture()
def svc(store, key):
    return Service(store, key, version="0.11.0-test")


@pytest.fixture()
def proofs(svc):
    return svc.proofs


def body(chain_id, **over):
    b = {"chain_id": chain_id, "sender_id": "a", "sender_role": "r", "receiver_id": "b",
         "receiver_role": "s", "summary": "x", "payload": {"amount": 5}}
    b.update(over)
    return json.dumps(b).encode()


def build_chain(svc, n=4, name="demo"):
    chain_id = svc.create_chain({"name": name})["chain_id"]
    for _ in range(n):
        svc.create_envelope(body(chain_id))
    return chain_id


def trusted(key):
    return {key_id(key.public_key()): key.public_key()}


def drop_guards(store):
    con = sqlite3.connect(store.path)
    for name in ("attestations_contiguous", "attestations_no_update", "attestations_no_delete"):
        con.execute(f"DROP TRIGGER {name}")
    return con


def error_of(call, *args, **kwargs):
    with pytest.raises(ServiceError) as err:
        call(*args, **kwargs)
    return err.value


# ---------- keys ----------

def test_public_keys_are_published_as_a_jwk_set(proofs, key):
    jwks = proofs.public_jwks()
    assert len(jwks["keys"]) == 1
    jwk = jwks["keys"][0]
    assert jwk["kid"] == key_id(key.public_key())
    assert (jwk["kty"], jwk["crv"], jwk["use"], jwk["alg"]) == ("OKP", "Ed25519", "sig", "EdDSA")
    assert jwk["x"] == public_jwk(key.public_key())["x"]
    assert proofs.trusted_key_ids() == [jwk["kid"]]


def test_a_retired_key_still_verifies_old_attestations(store, key):
    old_key = generate_private_key()
    old_svc = Service(store, old_key)
    chain_id = build_chain(old_svc, 2)
    rotated = ProofService(store, key, retired_keys=(old_key.public_key(),))
    assert len(rotated.public_jwks()["keys"]) == 2
    assert rotated.verify_stored(chain_id)["ok"] is True
    assert ProofService(store, key).verify_stored(chain_id)["ok"] is False  # old key not trusted


# ---------- reading attestations ----------

def test_list_attestations(svc, proofs):
    chain_id = build_chain(svc, 5)
    listed = proofs.list_attestations(chain_id)
    assert [a["seq"] for a in listed] == [1, 2, 3, 4, 5]
    for item in listed:
        payload = dsse.parse_envelope(item["envelope"]).payload
        assert item["record_hash"] == sha256_hex(payload)
        assert item["kid"] == parse_statement(payload).kid
    assert [a["seq"] for a in proofs.list_attestations(chain_id, after_seq=2, limit=2)] == [3, 4]


def test_list_attestations_errors(svc, proofs):
    chain_id = build_chain(svc, 1)
    assert error_of(proofs.list_attestations, "missing").status == 404
    for kwargs in ({"limit": 0}, {"limit": 501}, {"after_seq": -1}):
        assert error_of(proofs.list_attestations, chain_id, **kwargs).status == 422


def test_get_attestation(svc, proofs):
    chain_id = build_chain(svc, 2)
    assert proofs.get_attestation(chain_id, 2)["seq"] == 2
    assert error_of(proofs.get_attestation, chain_id, 3).code == "attestation_not_found"
    assert error_of(proofs.get_attestation, "missing", 1).status == 404


# ---------- the signed head ----------

def test_head_is_a_verifiable_checkpoint(svc, proofs, key):
    chain_id = build_chain(svc, 3)
    result = proofs.head(chain_id)
    checkpoint = verify_checkpoint(result["checkpoint"], trusted(key))
    assert checkpoint.seq == 3 and checkpoint.chain_id == chain_id
    assert result["head"] == {"chain_id": chain_id, "seq": 3, "record_hash": checkpoint.record_hash}


def test_head_errors(svc, proofs):
    empty = svc.create_chain({"name": "empty"})["chain_id"]
    assert error_of(proofs.head, empty).code == "no_attestations"
    assert error_of(proofs.head, "missing").code == "chain_not_found"


# ---------- verifying the stored chain ----------

def test_stored_chain_verifies(svc, proofs, key):
    chain_id = build_chain(svc, 4)
    result = proofs.verify_stored(chain_id)
    assert result["ok"] is True and result["verified"] == 4 and result["mode"] == "stored_chain"
    assert result["head"]["seq"] == 4 and result["trusted_key_ids"] == [key_id(key.public_key())]
    assert result["error"] is None


def test_pinned_head_must_match(svc, proofs):
    chain_id = build_chain(svc, 4)
    head = proofs.head(chain_id)["head"]
    assert proofs.verify_stored(chain_id, pinned_seq=head["seq"], pinned_hash=head["record_hash"])["ok"]
    earlier = proofs.get_attestation(chain_id, 2)
    assert proofs.verify_stored(chain_id, pinned_seq=2, pinned_hash=earlier["record_hash"])["ok"]
    wrong = proofs.verify_stored(chain_id, pinned_seq=2, pinned_hash=sha256_hex(b"nope"))
    assert wrong["ok"] is False and wrong["error"]["code"] == "head_mismatch"


def test_pin_parameters_are_validated(svc, proofs):
    chain_id = build_chain(svc, 1)
    assert error_of(proofs.verify_stored, chain_id, pinned_seq=1).code == "invalid_pin"
    assert error_of(proofs.verify_stored, chain_id, pinned_hash="a" * 64).code == "invalid_pin"
    assert error_of(proofs.verify_stored, chain_id, pinned_seq=0, pinned_hash="a" * 64).code == "invalid_pin"
    assert error_of(proofs.verify_stored, chain_id, pinned_seq=1, pinned_hash="A" * 64).code == "invalid_pin"
    assert error_of(proofs.verify_stored, "missing").status == 404


def test_the_whole_story_a_saved_checkpoint_catches_a_truncated_database(svc, proofs, store):
    chain_id = build_chain(svc, 5)
    saved = proofs.head(chain_id)           # the owner saves this somewhere safe
    con = drop_guards(store)                # later, someone with file access removes the newest record
    con.execute("DELETE FROM attestations WHERE chain_id = ? AND seq = 5", (chain_id,))
    con.commit()
    con.close()
    assert proofs.verify_stored(chain_id)["ok"] is True   # on its own it still looks consistent
    caught = proofs.verify({"chain": store.envelopes(chain_id), "checkpoint": saved["checkpoint"]})
    assert caught["ok"] is False and caught["error"]["code"] == "truncated"
    pinned = proofs.verify_stored(chain_id, pinned_seq=5, pinned_hash=saved["head"]["record_hash"])
    assert pinned["ok"] is False and pinned["error"]["code"] == "truncated"


# ---------- bundles ----------

def test_bundle_contents_and_offline_verification(svc, proofs, key):
    chain_id = build_chain(svc, 3)
    bundle = proofs.bundle(chain_id)
    assert set(bundle) == {"bundle_version", "chain_id", "created_at", "attestations", "checkpoint", "keys"}
    assert bundle["bundle_version"] == 1 and bundle["chain_id"] == chain_id
    assert len(bundle["attestations"]) == 3
    result = proofs.verify({"bundle": bundle})
    assert result["ok"] is True and result["verified"] == 3 and result["mode"] == "bundle"
    assert result["checkpoint"]["ok"] is True and result["checkpoint"]["seq"] == 3
    assert bundle["keys"][0]["kid"] == key_id(key.public_key())


def test_a_tampered_bundle_fails(svc, proofs):
    chain_id = build_chain(svc, 4)
    bundle = proofs.bundle(chain_id)
    del bundle["attestations"][1]
    result = proofs.verify({"bundle": bundle})
    assert result["ok"] is False and result["error"]["code"] == "sequence" and result["error"]["index"] == 1


def test_a_bundle_with_the_tail_removed_is_caught_by_its_own_checkpoint(svc, proofs):
    chain_id = build_chain(svc, 4)
    bundle = proofs.bundle(chain_id)
    bundle["attestations"] = bundle["attestations"][:2]
    result = proofs.verify({"bundle": bundle})
    assert result["ok"] is False and result["error"]["code"] == "truncated"


def test_keys_inside_a_bundle_are_never_trusted_automatically(proofs, tmp_path):
    attacker_key = generate_private_key()
    attacker_store = Store(tmp_path / "attacker.db")
    attacker = Service(attacker_store, attacker_key)
    forged_chain = build_chain(attacker, 3, name="forged")
    forged = attacker.proofs.bundle(forged_chain)           # carries the attacker's own public key
    assert forged["keys"][0]["kid"] == key_id(attacker_key.public_key())

    refused = proofs.verify({"bundle": forged})             # the real server does not trust it
    assert refused["ok"] is False and refused["error"]["code"] == "signature"
    assert refused["checkpoint"]["ok"] is False

    explicit = proofs.verify({"bundle": forged, "trusted_keys": forged["keys"]})
    assert explicit["ok"] is True                           # trust given explicitly by the caller


def test_oversized_chain_cannot_be_bundled(svc, proofs, monkeypatch):
    chain_id = build_chain(svc, 3)
    monkeypatch.setattr(proofs_module, "MAX_BUNDLE_RECORDS", 2)
    assert error_of(proofs.bundle, chain_id).code == "chain_too_long_for_bundle"


# ---------- POST /verify: envelope mode ----------

def test_verify_one_envelope(svc, proofs):
    chain_id = build_chain(svc, 2)
    envelope = proofs.get_attestation(chain_id, 1)["envelope"]
    result = proofs.verify({"envelope": envelope})
    assert result["ok"] is True and result["mode"] == "envelope"
    assert result["record"]["seq"] == 1 and result["record"]["chain_id"] == chain_id
    assert result["record"]["evaluator"] == {"name": "chainthread", "version": "0.11.0-test"}
    assert result["error"] is None


def test_verify_one_envelope_failures_are_reported_not_raised(svc, proofs):
    chain_id = build_chain(svc, 1)
    envelope = proofs.get_attestation(chain_id, 1)["envelope"]
    tampered = dict(envelope, payload=dsse.b64_encode(b"{}"))
    assert proofs.verify({"envelope": tampered})["error"]["code"] == "signature"
    assert proofs.verify({"envelope": {"nope": 1}})["error"]["code"] == "malformed"
    assert proofs.verify({"envelope": "garbage"})["ok"] is False
    other_key = generate_private_key()
    assert proofs.verify({"envelope": envelope, "trusted_keys": [public_jwk(other_key.public_key())]})["ok"] is False
    assert proofs.verify({"envelope": envelope, "trusted_keys": [public_jwk(proofs._key.public_key())]})["ok"] is True


# ---------- POST /verify: chain mode, pinning ----------

def test_verify_a_submitted_chain_with_a_pinned_head(svc, proofs, store):
    chain_id = build_chain(svc, 4)
    chain = store.envelopes(chain_id)
    head = proofs.head(chain_id)
    assert proofs.verify({"chain": chain, "pinned_head": head["head"]})["ok"] is True
    assert proofs.verify({"chain": chain, "checkpoint": head["checkpoint"]})["ok"] is True
    short = proofs.verify({"chain": chain[:2], "pinned_head": head["head"]})
    assert short["ok"] is False and short["error"]["code"] == "truncated"


def test_a_bad_checkpoint_is_reported(svc, proofs, store):
    chain_id = build_chain(svc, 2)
    chain = store.envelopes(chain_id)
    checkpoint = proofs.head(chain_id)["checkpoint"]
    checkpoint["payload"] = dsse.b64_encode(b"{}")
    result = proofs.verify({"chain": chain, "checkpoint": checkpoint})
    assert result["ok"] is False and result["error"]["code"] == "checkpoint"
    assert result["checkpoint"]["ok"] is False


def test_expected_chain_id_is_enforced(svc, proofs, store):
    chain_id = build_chain(svc, 2)
    chain = store.envelopes(chain_id)
    assert proofs.verify({"chain": chain, "chain_id": chain_id})["ok"] is True
    wrong = proofs.verify({"chain": chain, "chain_id": "other"})
    assert wrong["ok"] is False and wrong["error"]["code"] == "chain_id"


def test_the_response_always_lists_which_keys_were_trusted(svc, proofs, store, key):
    chain_id = build_chain(svc, 1)
    result = proofs.verify({"chain": store.envelopes(chain_id)})
    assert result["trusted_key_ids"] == [key_id(key.public_key())]
    other = public_jwk(generate_private_key().public_key())
    result = proofs.verify({"chain": store.envelopes(chain_id), "trusted_keys": [other]})
    assert result["ok"] is False and len(result["trusted_key_ids"]) == 1
    assert result["trusted_key_ids"] != [key_id(key.public_key())]


# ---------- malformed verify requests are errors ----------

def _jwk():
    return public_jwk(generate_private_key().public_key())


BAD_REQUESTS = [
    ("not an object", ["x"]),
    ("unknown field", {"envelope": {}, "extra": 1}),
    ("no mode", {}),
    ("two modes", {"envelope": {}, "chain": []}),
    ("chain not a list", {"chain": {}}),
    ("trusted_keys not a list", {"chain": [], "trusted_keys": "x"}),
    ("trusted_keys empty", {"chain": [], "trusted_keys": []}),
    ("trusted_keys invalid jwk", {"chain": [], "trusted_keys": [{"kty": "RSA"}]}),
    ("trusted_keys too many", {"chain": [], "trusted_keys": [_jwk() for _ in range(21)]}),
    ("pinned and checkpoint", {"chain": [], "pinned_head": {}, "checkpoint": {}}),
    ("pinned_head wrong shape", {"chain": [], "pinned_head": {"seq": 1}}),
    ("pinned_head bad hash", {"chain": [], "pinned_head": {"chain_id": "c", "seq": 1, "record_hash": "xyz"}}),
    ("pinned_head boolean seq", {"chain": [], "pinned_head": {"chain_id": "c", "seq": True, "record_hash": "a" * 64}}),
    ("pinned on envelope", {"envelope": {}, "pinned_head": {"chain_id": "c", "seq": 1, "record_hash": "a" * 64}}),
    ("chain_id not a string", {"chain": [], "chain_id": 5}),
    ("bundle wrong version", {"bundle": {"bundle_version": 2, "chain_id": "c", "attestations": []}}),
    ("bundle unknown field", {"bundle": {"bundle_version": 1, "chain_id": "c", "attestations": [], "x": 1}}),
    ("bundle not an object", {"bundle": []}),
]


@pytest.mark.parametrize("label, data", BAD_REQUESTS, ids=[b[0] for b in BAD_REQUESTS])
def test_malformed_verify_requests_are_422(proofs, label, data):
    assert error_of(proofs.verify, data).status == 422


def test_too_many_records_in_one_request(proofs, monkeypatch):
    monkeypatch.setattr(proofs_module, "MAX_VERIFY_RECORDS", 2)
    assert error_of(proofs.verify, {"chain": [{}, {}, {}]}).code == "too_many_records"


# ---------- damaged storage ----------

def test_a_damaged_stored_attestation_is_an_integrity_error(svc, proofs, store):
    chain_id = build_chain(svc, 2)
    con = drop_guards(store)
    con.execute("UPDATE attestations SET envelope = '{\"x\":1}' WHERE seq = 2")
    con.commit()
    con.close()
    assert error_of(proofs.get_attestation, chain_id, 2).code == "integrity_error"
    assert error_of(proofs.list_attestations, chain_id).code == "integrity_error"
    assert error_of(proofs.head, chain_id).code == "integrity_error"


def test_a_bundle_whose_chain_id_does_not_match_its_records_is_refused(svc, proofs):
    chain_id = build_chain(svc, 2)
    bundle = proofs.bundle(chain_id)
    bundle["chain_id"] = "some-other-chain"
    result = proofs.verify({"bundle": bundle})
    assert result["ok"] is False and result["error"]["code"] == "chain_id"
