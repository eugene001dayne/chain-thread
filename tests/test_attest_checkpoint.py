import json

import pytest

from chainthread.attest import dsse
from chainthread.attest.canonical import canonicalize, sha256_hex
from chainthread.attest.chain import ChainHead, verify_chain
from chainthread.attest.checkpoint import (
    CHECKPOINT_PREDICATE_TYPE,
    Checkpoint,
    build_checkpoint,
    issue_checkpoint,
    parse_checkpoint,
    verify_checkpoint,
)
from chainthread.attest.keys import generate_private_key, key_id
from chainthread.attest.statement import StatementError, attest, record_hash, verify_record

H = sha256_hex(b"head")
KID = "kPrK_qmxVWaYVA9wwBF6Iuo3vVzz7TxHCTwXBygrS4k"
WHEN = "2026-12-16T10:00:00.000Z"


def fields(**o):
    base = dict(chain_id="chain-1", seq=7, record_hash=H, issued_at=WHEN, kid=KID)
    base.update(o)
    return base


def trusted(*keys):
    return {key_id(k.public_key()): k.public_key() for k in keys}


def stmt():
    return json.loads(build_checkpoint(**fields()))


def set_(path, value):
    def apply(d):
        node = d
        for part in path[:-1]:
            node = node[part]
        node[path[-1]] = value
    return apply


def drop(*path):
    def apply(d):
        node = d
        for part in path[:-1]:
            node = node[part]
        del node[path[-1]]
    return apply


# ---------- building and parsing ----------

def test_build_then_parse_roundtrip():
    cp = parse_checkpoint(build_checkpoint(**fields()))
    assert (cp.chain_id, cp.seq, cp.record_hash, cp.issued_at, cp.kid) == ("chain-1", 7, H, WHEN, KID)
    assert cp.head == ChainHead("chain-1", 7, H)
    assert isinstance(cp, Checkpoint)


def test_output_is_deterministic_and_canonical():
    a, b = build_checkpoint(**fields()), build_checkpoint(**fields())
    assert a == b == canonicalize(json.loads(a))


def test_the_checkpoint_has_its_own_predicate_type():
    assert stmt()["predicateType"] == CHECKPOINT_PREDICATE_TYPE
    assert CHECKPOINT_PREDICATE_TYPE.endswith("/checkpoint/v1")


BAD = [
    ("extra top-level field", set_(["extra"], 1)),
    ("missing subject", drop("subject")),
    ("wrong _type", set_(["_type"], "https://in-toto.io/Statement/v0.1")),
    ("wrong predicateType", set_(["predicateType"], CHECKPOINT_PREDICATE_TYPE.replace("/v1", "/v2"))),
    ("attestation predicateType", set_(["predicateType"], "https://github.com/eugene001dayne/chain-thread/attestation/v1")),
    ("extra predicate field", set_(["predicate", "extra"], 1)),
    ("missing predicate field", drop("predicate", "seq")),
    ("two subjects", lambda d: d["subject"].append(dict(d["subject"][0]))),
    ("no subjects", set_(["subject"], [])),
    ("extra digest algorithm", set_(["subject", 0, "digest", "sha512"], "ab")),
    ("uppercase hash", set_(["subject", 0, "digest", "sha256"], H.upper())),
    ("short hash", set_(["subject", 0, "digest", "sha256"], H[:-1])),
    ("wrong subject prefix", set_(["subject", 0, "name"], "urn:other:chain-1")),
    ("subject and chainId disagree", set_(["subject", 0, "name"], "urn:chainthread:chain:other")),
    ("empty chain id", set_(["predicate", "chainId"], "")),
    ("bad chain id", set_(["predicate", "chainId"], "has space")),
    ("seq zero", set_(["predicate", "seq"], 0)),
    ("seq string", set_(["predicate", "seq"], "7")),
    ("seq boolean", set_(["predicate", "seq"], True)),
    ("kid wrong length", set_(["predicate", "kid"], KID[:-1])),
    ("timestamp without milliseconds", set_(["predicate", "issuedAt"], "2026-12-16T10:00:00Z")),
    ("timestamp impossible date", set_(["predicate", "issuedAt"], "2026-02-30T10:00:00.000Z")),
]


@pytest.mark.parametrize("label, mutate", BAD, ids=[b[0] for b in BAD])
def test_schema_violations_are_rejected(label, mutate):
    d = stmt()
    mutate(d)
    with pytest.raises(StatementError):
        parse_checkpoint(canonicalize(d))


def test_non_canonical_bytes_rejected_unless_allowed():
    d = stmt()
    pretty = json.dumps(d, indent=2).encode()
    with pytest.raises(StatementError, match="canonical"):
        parse_checkpoint(pretty)
    assert parse_checkpoint(pretty, require_canonical=False).seq == 7


@pytest.mark.parametrize("bad", [b"", b"nope", b"[]", b'{"a":1,"a":2}', b'{"seq":1.0}', b"\xff"])
def test_unparseable_input_is_rejected(bad):
    with pytest.raises(StatementError):
        parse_checkpoint(bad)


# ---------- signing and verifying ----------

def test_issue_and_verify_roundtrip():
    key = generate_private_key()
    head = ChainHead("chain-1", 3, H)
    envelope = issue_checkpoint(key, head, WHEN)
    cp = verify_checkpoint(envelope, trusted(key))
    assert cp.head == head and cp.kid == key_id(key.public_key()) and cp.issued_at == WHEN


def test_issue_defaults_to_the_current_time():
    key = generate_private_key()
    envelope = issue_checkpoint(key, ChainHead("c", 1, H))
    assert verify_checkpoint(envelope, trusted(key)).issued_at.endswith("Z")


def test_tampered_checkpoint_is_rejected():
    key = generate_private_key()
    envelope = issue_checkpoint(key, ChainHead("chain-1", 3, H), WHEN)
    forged = build_checkpoint(**fields(seq=2, kid=key_id(key.public_key())))
    envelope["payload"] = dsse.b64_encode(forged)
    with pytest.raises(dsse.VerificationError):
        verify_checkpoint(envelope, trusted(key))


def test_wrong_key_is_rejected():
    envelope = issue_checkpoint(generate_private_key(), ChainHead("chain-1", 3, H), WHEN)
    with pytest.raises(dsse.VerificationError):
        verify_checkpoint(envelope, trusted(generate_private_key()))


def test_kid_inside_the_checkpoint_must_match_the_verifying_key():
    key_a, key_b = generate_private_key(), generate_private_key()
    payload = build_checkpoint(**fields(kid=key_id(key_b.public_key())))
    envelope = dsse.sign(payload, "application/vnd.in-toto+json", key_a)
    with pytest.raises(dsse.VerificationError, match="kid"):
        verify_checkpoint(envelope, trusted(key_a, key_b))


def test_a_checkpoint_cannot_be_passed_off_as_an_attestation_or_the_reverse():
    key = generate_private_key()
    checkpoint = issue_checkpoint(key, ChainHead("chain-1", 1, H), WHEN)
    attestation = attest(
        key, chain_id="chain-1", envelope_id="e1", seq=1, prev=None, issued_at=WHEN,
        input_sha256=H, contract_sha256=H, result="pass", violation_count=0,
        violations_sha256=H, evaluator_version="0.11.0",
    )
    with pytest.raises(StatementError):
        verify_record(checkpoint, trusted(key))
    with pytest.raises(StatementError):
        verify_checkpoint(attestation, trusted(key))


def test_bad_signature_is_reported_before_the_payload_is_parsed():
    key = generate_private_key()
    envelope = dsse.sign(b"\xff not json", "application/vnd.in-toto+json", key)
    envelope["payload"] = dsse.b64_encode(b"\xfe other garbage")
    with pytest.raises(dsse.VerificationError):
        verify_checkpoint(envelope, trusted(key))


# ---------- what a checkpoint is for ----------

def make_chain(key, n):
    envelopes, prev, payloads = [], None, []
    for seq in range(1, n + 1):
        fields_ = dict(chain_id="chain-1", envelope_id=f"e{seq}", seq=seq, prev=prev, issued_at=WHEN,
                       input_sha256=H, contract_sha256=H, result="pass", violation_count=0,
                       violations_sha256=H, evaluator_version="0.11.0")
        envelope = attest(key, **fields_)
        envelopes.append(envelope)
        payload = dsse.parse_envelope(envelope).payload
        payloads.append(payload)
        prev = record_hash(payload)
    return envelopes, payloads


def test_a_saved_checkpoint_exposes_truncation_later():
    key = generate_private_key()
    envelopes, payloads = make_chain(key, 5)
    pinned = verify_checkpoint(
        issue_checkpoint(key, ChainHead("chain-1", 5, record_hash(payloads[4])), WHEN), trusted(key)
    ).head
    assert verify_chain(envelopes, trusted(key), pinned_head=pinned).ok
    result = verify_chain(envelopes[:3], trusted(key), pinned_head=pinned)
    assert not result.ok and result.error.code == "truncated"
