"""Signed chain checkpoints (a "signed head").

A checkpoint says: "at this moment, chain C had reached sequence N, and the
record at N hashes to H". It is an in-toto Statement in a DSSE envelope, like
an attestation, signed by the same kind of key.

What a checkpoint is for: if someone SAVES it somewhere the issuer cannot
alter (a git commit, a witness, an email to themselves), then later they can
prove the chain was not truncated or rewritten, by verifying the chain
against that pinned head (chain.py). A checkpoint the issuer can still
replace proves nothing about its own history.

Same rules as attestations: canonical producer bytes, strict parse of the
signed payload, signature verified first, `kid` inside the payload must match
the verifying key. See docs/attestation-v1.md and docs/decisions.md (A15).
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Mapping

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

from . import dsse
from .canonical import canonicalize
from .chain import ChainHead
from .keys import key_id
from .statement import (
    STATEMENT_TYPE,
    StatementError,
    _count,
    _hex,
    _ident,
    _KID_RE,
    _object,
    _timestamp,
    now_timestamp,
)
from .strict_json import StrictJSONError, loads_strict

__all__ = [
    "CHECKPOINT_PAYLOAD_TYPE",
    "CHECKPOINT_PREDICATE_TYPE",
    "Checkpoint",
    "build_checkpoint",
    "issue_checkpoint",
    "parse_checkpoint",
    "verify_checkpoint",
]

CHECKPOINT_PAYLOAD_TYPE = "application/vnd.in-toto+json"
CHECKPOINT_PREDICATE_TYPE = "https://github.com/eugene001dayne/chain-thread/checkpoint/v1"
SUBJECT_PREFIX = "urn:chainthread:chain:"


@dataclass(frozen=True)
class Checkpoint:
    chain_id: str
    seq: int
    record_hash: str
    issued_at: str
    kid: str
    payload: bytes

    @property
    def head(self) -> ChainHead:
        return ChainHead(self.chain_id, self.seq, self.record_hash)


def build_checkpoint(*, chain_id: str, seq: int, record_hash: str, issued_at: str, kid: str) -> bytes:
    statement = {
        "_type": STATEMENT_TYPE,
        "subject": [{"name": SUBJECT_PREFIX + chain_id, "digest": {"sha256": record_hash}}],
        "predicateType": CHECKPOINT_PREDICATE_TYPE,
        "predicate": {"chainId": chain_id, "seq": seq, "issuedAt": issued_at, "kid": kid},
    }
    payload = canonicalize(statement)
    parse_checkpoint(payload)  # never emit what the verifier would reject
    return payload


def issue_checkpoint(private_key: Ed25519PrivateKey, head: ChainHead, issued_at: str | None = None) -> dict:
    """Sign a checkpoint for `head`. Returns a DSSE envelope (dict)."""
    payload = build_checkpoint(
        chain_id=head.chain_id,
        seq=head.seq,
        record_hash=head.record_hash,
        issued_at=issued_at or now_timestamp(),
        kid=key_id(private_key.public_key()),
    )
    return dsse.sign(payload, CHECKPOINT_PAYLOAD_TYPE, private_key)


def parse_checkpoint(payload: bytes, *, require_canonical: bool = True) -> Checkpoint:
    """Strictly parse checkpoint bytes. Does NOT check signatures."""
    try:
        obj = loads_strict(payload)
    except StrictJSONError as exc:
        raise StatementError(f"checkpoint is not acceptable JSON: {exc}") from None

    _object(obj, "checkpoint", {"_type", "subject", "predicateType", "predicate"})
    if obj["_type"] != STATEMENT_TYPE:
        raise StatementError("unexpected statement _type")
    if obj["predicateType"] != CHECKPOINT_PREDICATE_TYPE:
        raise StatementError("unexpected predicateType")

    subjects = obj["subject"]
    if not isinstance(subjects, list) or len(subjects) != 1:
        raise StatementError("subject must contain exactly one entry")
    subject = _object(subjects[0], "subject[0]", {"name", "digest"})
    digest = _object(subject["digest"], "subject[0].digest", {"sha256"})
    record_hash = _hex(digest["sha256"], "subject[0].digest.sha256")
    name = subject["name"]
    if not isinstance(name, str) or not name.startswith(SUBJECT_PREFIX):
        raise StatementError(f"subject name must start with {SUBJECT_PREFIX}")
    subject_chain = _ident(name[len(SUBJECT_PREFIX):], "subject chain id")

    predicate = _object(obj["predicate"], "predicate", {"chainId", "seq", "issuedAt", "kid"})
    chain_id = _ident(predicate["chainId"], "chainId")
    if chain_id != subject_chain:
        raise StatementError("subject chain id and chainId disagree")
    seq = _count(predicate["seq"], "seq", 1)
    issued_at = _timestamp(predicate["issuedAt"], "issuedAt")
    kid = predicate["kid"]
    if not isinstance(kid, str) or not _KID_RE.fullmatch(kid):
        raise StatementError("kid must be a 43-character base64url key thumbprint")

    if require_canonical and canonicalize(obj) != bytes(payload):
        raise StatementError("payload is not in canonical form")
    return Checkpoint(chain_id, seq, record_hash, issued_at, kid, bytes(payload))


def verify_checkpoint(
    envelope: Mapping[str, Any] | bytes | str,
    trusted_keys: Mapping[str, Ed25519PublicKey],
    *,
    require_canonical: bool = True,
) -> Checkpoint:
    """Verify a checkpoint envelope: signature first, then strict parse, then kid."""
    verified = dsse.verify(envelope, trusted_keys, payload_type=CHECKPOINT_PAYLOAD_TYPE)
    checkpoint = parse_checkpoint(verified.payload, require_canonical=require_canonical)
    if checkpoint.kid != verified.keyid:
        raise dsse.VerificationError(
            "the kid inside the signed checkpoint does not match the key that verified it"
        )
    return checkpoint
