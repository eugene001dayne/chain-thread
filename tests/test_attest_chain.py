import copy
import json
import random
from pathlib import Path

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from chainthread.attest import dsse
from chainthread.attest.canonical import sha256_hex
from chainthread.attest.chain import (
    ChainHead,
    head_of,
    verify_chain,
)
from chainthread.attest.keys import generate_private_key, key_id
from chainthread.attest.statement import (
    PAYLOAD_TYPE,
    attest,
    build_statement,
    parse_statement,
    record_hash,
    verify_record,
)


def trusted(*keys):
    return {key_id(k.public_key()): k.public_key() for k in keys}


def make_chain(key, n, chain_id="chain-1", start_seq=1, prev=None, result="pass"):
    """Build n chained, signed envelopes. Returns (envelopes, payloads)."""
    envelopes, payloads = [], []
    for i in range(n):
        seq = start_seq + i
        fields = dict(
            chain_id=chain_id,
            envelope_id=f"env-{seq}",
            seq=seq,
            prev=prev,
            issued_at=f"2026-12-12T10:15:{seq % 60:02d}.000Z",
            input_sha256=sha256_hex(f"input-{seq}".encode()),
            contract_sha256=sha256_hex(b"contract"),
            result=result,
            violation_count=0 if result == "pass" else 1,
            violations_sha256=sha256_hex(b"[]"),
            evaluator_version="0.11.0",
        )
        envelope = attest(key, **fields)
        payload = build_statement(kid=key_id(key.public_key()), **fields)
        envelopes.append(envelope)
        payloads.append(payload)
        prev = record_hash(payload)
    return envelopes, payloads


@pytest.fixture()
def key():
    return generate_private_key()


# ---------- the happy path ----------

def test_valid_chain_verifies(key):
    envelopes, payloads = make_chain(key, 5)
    result = verify_chain(envelopes, trusted(key))
    assert result.ok and result.error is None
    assert result.verified == 5
    assert result.head == ChainHead("chain-1", 5, record_hash(payloads[-1]))


def test_single_record_chain_verifies(key):
    envelopes, _ = make_chain(key, 1)
    assert verify_chain(envelopes, trusted(key)).ok


def test_result_serializes_for_an_api(key):
    envelopes, payloads = make_chain(key, 2)
    data = verify_chain(envelopes, trusted(key)).to_dict()
    assert data["ok"] is True and data["verified"] == 2 and data["error"] is None
    assert data["head"] == {"chainId": "chain-1", "seq": 2, "recordHash": record_hash(payloads[-1])}
    json.dumps(data)  # must be JSON-serializable
    bad = verify_chain(envelopes[1:], trusted(key)).to_dict()
    assert bad["ok"] is False and bad["error"]["code"] == "sequence" and bad["error"]["index"] == 0


def test_timestamps_going_backwards_do_not_break_a_chain(key):
    # Order is proved by seq and prev, never by the clock.
    envelopes, _ = make_chain(key, 3)
    assert verify_chain(envelopes, trusted(key)).ok  # issuedAt in make_chain is not monotonic across 60s wrap
    # explicit: second record older than the first
    first = attest(key, chain_id="c", envelope_id="e1", seq=1, prev=None,
                   issued_at="2026-12-12T10:00:00.000Z", input_sha256=sha256_hex(b"1"),
                   contract_sha256=sha256_hex(b"c"), result="pass", violation_count=0,
                   violations_sha256=sha256_hex(b"[]"), evaluator_version="0.11.0")
    first_hash = verify_chain([first], trusted(key)).head.record_hash
    second = attest(key, chain_id="c", envelope_id="e2", seq=2, prev=first_hash,
                    issued_at="2020-01-01T00:00:00.000Z", input_sha256=sha256_hex(b"2"),
                    contract_sha256=sha256_hex(b"c"), result="pass", violation_count=0,
                    violations_sha256=sha256_hex(b"[]"), evaluator_version="0.11.0")
    assert verify_chain([first, second], trusted(key)).ok


# ---------- tamper tests: each names the FIRST broken record ----------

def test_edited_record_without_the_key_fails_the_signature(key):
    envelopes, payloads = make_chain(key, 5)
    forged = parse_statement(payloads[2])
    assert forged.result == "pass"
    altered = build_statement(
        kid=key_id(key.public_key()),
        chain_id="chain-1", envelope_id="env-3", seq=3, prev=forged.prev,
        issued_at=forged.issued_at, input_sha256=forged.input_sha256,
        contract_sha256=forged.contract_sha256, result="fail", violation_count=1,
        violations_sha256=forged.violations_sha256, evaluator_version="0.11.0",
    )
    envelopes[2]["payload"] = dsse.b64_encode(altered)  # signature no longer matches
    result = verify_chain(envelopes, trusted(key))
    assert not result.ok
    assert (result.error.index, result.error.code) == (2, "signature")
    assert result.verified == 2 and result.head.seq == 2


def test_edited_and_re_signed_record_breaks_the_next_link(key):
    # An attacker who HAS the key can re-sign an edited record 3, but record 4
    # still points at the original hash, so the chain breaks at index 3.
    envelopes, payloads = make_chain(key, 5)
    original = parse_statement(payloads[2])
    envelopes[2] = attest(
        key, chain_id="chain-1", envelope_id="env-3", seq=3, prev=original.prev,
        issued_at=original.issued_at, input_sha256=original.input_sha256,
        contract_sha256=original.contract_sha256, result="fail", violation_count=1,
        violations_sha256=original.violations_sha256, evaluator_version="0.11.0",
    )
    result = verify_chain(envelopes, trusted(key))
    assert not result.ok
    assert (result.error.index, result.error.code) == (3, "link")


def test_deleted_middle_record_is_detected(key):
    envelopes, _ = make_chain(key, 5)
    del envelopes[2]
    result = verify_chain(envelopes, trusted(key))
    assert (result.error.index, result.error.code) == (2, "sequence")


def test_deleted_first_record_is_detected(key):
    envelopes, _ = make_chain(key, 4)
    result = verify_chain(envelopes[1:], trusted(key))
    assert (result.error.index, result.error.code) == (0, "sequence")


def test_reordered_records_are_detected(key):
    envelopes, _ = make_chain(key, 5)
    envelopes[1], envelopes[2] = envelopes[2], envelopes[1]
    result = verify_chain(envelopes, trusted(key))
    assert (result.error.index, result.error.code) == (1, "sequence")


def test_replayed_duplicate_record_is_detected(key):
    envelopes, _ = make_chain(key, 3)
    envelopes.insert(2, copy.deepcopy(envelopes[1]))
    result = verify_chain(envelopes, trusted(key))
    assert (result.error.index, result.error.code) == (2, "sequence")


def test_record_signed_by_an_untrusted_key_is_detected(key):
    envelopes, payloads = make_chain(key, 5)
    outsider = generate_private_key()
    original = parse_statement(payloads[2])
    envelopes[2] = attest(
        outsider, chain_id="chain-1", envelope_id="env-3", seq=3, prev=original.prev,
        issued_at=original.issued_at, input_sha256=original.input_sha256,
        contract_sha256=original.contract_sha256, result="pass", violation_count=0,
        violations_sha256=original.violations_sha256, evaluator_version="0.11.0",
    )
    result = verify_chain(envelopes, trusted(key))
    assert (result.error.index, result.error.code) == (2, "signature")


def test_wrong_trusted_key_fails_at_the_first_record(key):
    envelopes, _ = make_chain(key, 3)
    result = verify_chain(envelopes, trusted(generate_private_key()))
    assert (result.error.index, result.error.code) == (0, "signature")
    assert result.verified == 0 and result.head is None


def test_record_spliced_in_from_another_chain_is_detected(key):
    envelopes, payloads = make_chain(key, 4)
    other, _ = make_chain(key, 4, chain_id="chain-OTHER")
    envelopes[2] = other[2]
    result = verify_chain(envelopes, trusted(key))
    assert result.error.index == 2
    assert result.error.code == "chain_id"


def test_swapped_kid_inside_a_record_is_detected(key):
    # Signed by key A but claiming key B in the signed payload.
    key_b = generate_private_key()
    envelopes, payloads = make_chain(key, 3)
    original = parse_statement(payloads[1])
    swapped = build_statement(
        kid=key_id(key_b.public_key()), chain_id="chain-1", envelope_id="env-2", seq=2,
        prev=original.prev, issued_at=original.issued_at, input_sha256=original.input_sha256,
        contract_sha256=original.contract_sha256, result="pass", violation_count=0,
        violations_sha256=original.violations_sha256, evaluator_version="0.11.0",
    )
    envelopes[1] = dsse.sign(swapped, PAYLOAD_TYPE, key)
    result = verify_chain(envelopes, trusted(key, key_b))
    assert (result.error.index, result.error.code) == (1, "signature")
    assert "kid" in result.error.message


def test_malformed_envelope_is_reported_not_raised(key):
    envelopes, _ = make_chain(key, 3)
    envelopes[1] = {"payload": "not base64!", "payloadType": PAYLOAD_TYPE, "signatures": []}
    result = verify_chain(envelopes, trusted(key))
    assert (result.error.index, result.error.code) == (1, "malformed")


@pytest.mark.parametrize("junk", [None, 5, "text", b"\xff", [], {}, 3.5])
def test_garbage_in_the_list_never_raises(key, junk):
    envelopes, _ = make_chain(key, 2)
    envelopes.insert(1, junk)
    result = verify_chain(envelopes, trusted(key))
    assert not result.ok and result.error.index == 1 and result.error.code == "malformed"


def test_first_record_must_be_seq_1(key):
    envelopes, _ = make_chain(key, 1, start_seq=5, prev=sha256_hex(b"earlier"))
    result = verify_chain(envelopes, trusted(key))
    assert (result.error.index, result.error.code) == (0, "sequence")


def test_expected_chain_id_is_enforced(key):
    envelopes, _ = make_chain(key, 2)
    assert verify_chain(envelopes, trusted(key), expected_chain_id="chain-1").ok
    result = verify_chain(envelopes, trusted(key), expected_chain_id="other")
    assert (result.error.index, result.error.code) == (0, "chain_id")


def test_empty_chain_is_an_error(key):
    result = verify_chain([], trusted(key))
    assert not result.ok and result.error.code == "empty"


# ---------- key rotation ----------

def test_key_rotation_along_a_chain_is_allowed(key):
    key_b = generate_private_key()
    first, payloads = make_chain(key, 2)
    second, _ = make_chain(key_b, 2, start_seq=3, prev=record_hash(payloads[-1]))
    chain = first + second
    assert verify_chain(chain, trusted(key, key_b)).ok
    result = verify_chain(chain, trusted(key_b))
    assert (result.error.index, result.error.code) == (0, "signature")


# ---------- pinned head: truncation and history rewrites ----------

def test_truncation_is_detected_against_a_pinned_head(key):
    envelopes, payloads = make_chain(key, 5)
    pinned = ChainHead("chain-1", 5, record_hash(payloads[4]))
    assert verify_chain(envelopes, trusted(key), pinned_head=pinned).ok
    result = verify_chain(envelopes[:3], trusted(key), pinned_head=pinned)
    assert not result.ok and result.error.code == "truncated"
    assert result.verified == 3  # the surviving records were fine


def test_a_longer_chain_that_extends_the_pinned_head_is_fine(key):
    envelopes, payloads = make_chain(key, 5)
    pinned = ChainHead("chain-1", 3, record_hash(payloads[2]))
    assert verify_chain(envelopes, trusted(key), pinned_head=pinned).ok


def test_rewritten_history_is_detected_against_a_pinned_head(key):
    # A complete, internally consistent alternative history signed by the same
    # key still disagrees with the head that was pinned before the rewrite.
    original, payloads = make_chain(key, 5)
    pinned = ChainHead("chain-1", 5, record_hash(payloads[4]))
    rewritten, _ = make_chain(key, 5, result="fail")
    assert verify_chain(rewritten, trusted(key)).ok  # looks valid on its own
    result = verify_chain(rewritten, trusted(key), pinned_head=pinned)
    assert not result.ok and result.error.code == "head_mismatch"


def test_pinned_head_for_another_chain_is_rejected(key):
    envelopes, payloads = make_chain(key, 3)
    pinned = ChainHead("other-chain", 3, record_hash(payloads[2]))
    result = verify_chain(envelopes, trusted(key), pinned_head=pinned)
    assert result.error.code == "chain_id"


def test_empty_list_against_a_pinned_head_is_truncation(key):
    pinned = ChainHead("chain-1", 3, sha256_hex(b"x"))
    result = verify_chain([], trusted(key), pinned_head=pinned)
    assert result.error.code == "truncated"


# ---------- verifying only a continuation ----------

def test_continuation_from_a_known_good_head(key):
    envelopes, payloads = make_chain(key, 6)
    anchor = ChainHead("chain-1", 3, record_hash(payloads[2]))
    result = verify_chain(envelopes[3:], trusted(key), start_after=anchor)
    assert result.ok and result.verified == 3 and result.head.seq == 6


def test_continuation_with_the_wrong_anchor_is_rejected(key):
    envelopes, payloads = make_chain(key, 6)
    wrong = ChainHead("chain-1", 3, sha256_hex(b"not the real hash"))
    result = verify_chain(envelopes[3:], trusted(key), start_after=wrong)
    assert (result.error.index, result.error.code) == (0, "anchor")
    skipped = ChainHead("chain-1", 2, record_hash(payloads[1]))
    result = verify_chain(envelopes[3:], trusted(key), start_after=skipped)
    assert (result.error.index, result.error.code) == (0, "anchor")


def test_continuation_can_also_check_a_pinned_head_inside_the_segment(key):
    envelopes, payloads = make_chain(key, 6)
    anchor = ChainHead("chain-1", 3, record_hash(payloads[2]))
    pinned = ChainHead("chain-1", 5, record_hash(payloads[4]))
    assert verify_chain(envelopes[3:], trusted(key), start_after=anchor, pinned_head=pinned).ok
    too_old = ChainHead("chain-1", 1, record_hash(payloads[0]))
    result = verify_chain(envelopes[3:], trusted(key), start_after=anchor, pinned_head=too_old)
    assert result.error.code == "head_too_old"


def test_empty_continuation_is_fine(key):
    _, payloads = make_chain(key, 3)
    anchor = ChainHead("chain-1", 3, record_hash(payloads[2]))
    assert verify_chain([], trusted(key), start_after=anchor).ok


# ---------- robustness: random damage must never crash and never pass ----------

def _random_damage(envelopes, rng):
    broken = copy.deepcopy(envelopes)
    target = rng.randrange(len(broken))
    kind = rng.choice(["flip_payload", "flip_sig", "drop_field", "swap_sig", "truncate_payload"])
    env = broken[target]
    if kind == "flip_payload":
        raw = bytearray(dsse.b64_decode(env["payload"]))
        raw[rng.randrange(len(raw))] ^= 1 << rng.randrange(8)
        env["payload"] = dsse.b64_encode(bytes(raw))
    elif kind == "flip_sig":
        raw = bytearray(dsse.b64_decode(env["signatures"][0]["sig"]))
        raw[rng.randrange(len(raw))] ^= 1 << rng.randrange(8)
        env["signatures"][0]["sig"] = dsse.b64_encode(bytes(raw))
    elif kind == "drop_field":
        del env[rng.choice(["payload", "payloadType", "signatures"])]
    elif kind == "swap_sig":
        other = (target + 1) % len(broken)
        env["signatures"] = copy.deepcopy(broken[other]["signatures"]) if other != target else []
    else:
        env["payload"] = env["payload"][: rng.randrange(4, len(env["payload"]) - 4)]
    return broken, target


def test_random_damage_is_always_caught_and_never_raises(key):
    rng = random.Random(1234)
    envelopes, _ = make_chain(key, 6)
    caught = 0
    for _ in range(400):
        broken, target = _random_damage(envelopes, rng)
        if broken == envelopes:
            continue  # damage was a no-op (e.g. swapped identical data)
        result = verify_chain(broken, trusted(key))
        assert not result.ok
        assert result.error.index is not None and result.error.index <= target
        caught += 1
    assert caught > 300


# ---------- shared golden vectors ----------

def test_golden_vector_chain_verifies_with_its_pinned_head():
    vectors = json.loads(
        (Path(__file__).parent / "vectors" / "attestation-v1.json").read_text(encoding="utf-8")
    )
    key = Ed25519PrivateKey.from_private_bytes(bytes.fromhex(vectors["key"]["seedHex"]))
    envelopes = [entry["envelope"] for entry in vectors["records"]]
    last = vectors["records"][-1]
    pinned = ChainHead(last["fields"]["chain_id"], last["fields"]["seq"], last["recordHash"])
    result = verify_chain(envelopes, trusted(key), pinned_head=pinned)
    assert result.ok and result.verified == 2
    assert verify_chain(envelopes[:1], trusted(key), pinned_head=pinned).error.code == "truncated"
    assert verify_chain(envelopes[::-1], trusted(key)).error.code in {"sequence", "malformed"}


# ---------- hostile input ----------

def test_hostile_envelopes_are_reported_never_raised(key):
    good = dsse.sign(b"{}", PAYLOAD_TYPE, key)
    kid = key_id(key.public_key())
    hostile = [
        dict(good, signatures=[{"sig": dsse.b64_encode(b"abc"), "keyid": kid}]),   # short signature
        dict(good, signatures=[{"sig": "", "keyid": kid}]),                        # empty signature
        dict(good, signatures=[{"sig": dsse.b64_encode(b"a" * 1000)}]),            # oversized signature
        dict(good, payloadType="x" * 100000),                                      # huge payload type
        dict(good, signatures=[{"sig": "AAAA", "keyid": ["a"]}]),                  # unhashable key id
        "[" * 100000,                                                              # deeply nested JSON text
        b"\x00\x00",
        True,
        {"payload": {}, "payloadType": PAYLOAD_TYPE, "signatures": [{"sig": ""}]},
    ]
    for item in hostile:
        result = verify_chain([item], trusted(key))
        assert not result.ok
        assert result.error.index == 0
        assert result.error.code in {"signature", "malformed"}


def test_unexpected_internal_errors_become_a_malformed_result(key, monkeypatch):
    # Defence in depth: even a bug or an exotic input that raises something
    # unforeseen must produce a failed result, never crash the verifier.
    import chainthread.attest.chain as chain_module

    def boom(*args, **kwargs):
        raise RuntimeError("unexpected")

    monkeypatch.setattr(chain_module, "verify_record", boom)
    envelopes, _ = make_chain(key, 2)
    result = chain_module.verify_chain(envelopes, trusted(key))
    assert not result.ok
    assert (result.error.index, result.error.code) == (0, "malformed")
