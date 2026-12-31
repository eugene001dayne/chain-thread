"""Verifying what someone hands you: one attestation, a chain, or a bundle.

This is the logic behind the server's `POST /verify` and the offline command
`python -m chainthread.verify`. It needs no server, no database and no network,
and both callers go through `verify_request`, so they give the same answer.

Trust rule (decision V1): keys inside a submitted bundle or chain are NEVER
trusted automatically. A verifier trusts the keys it was configured with, or
keys the caller names in `trusted_keys`. Otherwise an attacker could submit a
forged chain together with their own key and have it "verify".

Request shape (the same JSON the HTTP API takes):

    {"bundle": {...} | "chain": [...] | "envelope": {...},
     "trusted_keys": [<public JWK>, ...],      # optional; else the default keys
     "pinned_head": {chain_id, seq, record_hash}   # or
     "checkpoint": <signed checkpoint envelope>,   # not both; bundle/chain only
     "chain_id": "<expected chain id>"}

Malformed requests raise `InputError`. A request that is fine but does not
verify is a normal answer with `"ok": false`.
"""

from __future__ import annotations

from typing import Any, Mapping

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from . import dsse
from .chain import ChainHead, ChainResult, verify_chain
from .checkpoint import verify_checkpoint
from .keys import InvalidKeyError, key_id, public_key_from_jwk
from .statement import Record, verify_record

__all__ = [
    "BUNDLE_FIELDS", "InputError", "MAX_VERIFY_RECORDS", "VERIFY_FIELDS",
    "chain_response", "checkpoint_head", "head_dict", "is_hash", "keys_from",
    "pinned_from", "record_dict", "verify_request",
]

MAX_VERIFY_RECORDS = 5000
MAX_TRUSTED_KEYS = 20
VERIFY_FIELDS = {"envelope", "chain", "bundle", "trusted_keys", "pinned_head", "checkpoint", "chain_id"}
BUNDLE_FIELDS = {"bundle_version", "chain_id", "created_at", "attestations", "checkpoint", "keys"}
_HEX = "0123456789abcdef"


class InputError(ValueError):
    """The request itself is malformed (as opposed to failing verification)."""

    def __init__(self, code: str, message: str):
        super().__init__(message)
        self.code = code
        self.message = message


def is_hash(value: Any) -> bool:
    return isinstance(value, str) and len(value) == 64 and all(ch in _HEX for ch in value)


def head_dict(head: ChainHead | None) -> dict | None:
    return None if head is None else {
        "chain_id": head.chain_id, "seq": head.seq, "record_hash": head.record_hash,
    }


def record_dict(record: Record) -> dict:
    return {
        "chain_id": record.chain_id, "envelope_id": record.envelope_id, "seq": record.seq,
        "prev": record.prev, "issued_at": record.issued_at, "kid": record.kid,
        "input_sha256": record.input_sha256, "contract_sha256": record.contract_sha256,
        "result": record.result, "violation_count": record.violation_count,
        "violations_sha256": record.violations_sha256,
        "evaluator": {"name": record.evaluator_name, "version": record.evaluator_version},
        "record_hash": record.record_hash,
    }


def chain_response(mode: str, result: ChainResult, checkpoint: dict | None) -> dict:
    error = result.error
    return {
        "ok": result.ok, "mode": mode, "verified": result.verified,
        "head": head_dict(result.head),
        "error": None if error is None else {"index": error.index, "code": error.code, "message": error.message},
        "checkpoint": checkpoint,
    }


def keys_from(value: Any) -> dict[str, Ed25519PublicKey]:
    """A list of 1-20 public JWKs, as a mapping from key id to key."""
    if not isinstance(value, list) or not 1 <= len(value) <= MAX_TRUSTED_KEYS:
        raise InputError("invalid_key", f"trusted_keys must be a list of 1-{MAX_TRUSTED_KEYS} public JWKs")
    keys: dict[str, Ed25519PublicKey] = {}
    for jwk in value:
        try:
            public = public_key_from_jwk(jwk)
        except InvalidKeyError as exc:
            raise InputError("invalid_key", str(exc)) from None
        keys[key_id(public)] = public
    return keys


def checkpoint_head(envelope: Any, trusted: Mapping[str, Ed25519PublicKey]):
    """Returns (head, report). A checkpoint that does not verify is reported, not raised."""
    try:
        checkpoint = verify_checkpoint(envelope, trusted)
    except Exception as exc:
        return None, {"ok": False, "error": str(exc)}
    return checkpoint.head, {"ok": True, "seq": checkpoint.seq, "issued_at": checkpoint.issued_at,
                             "kid": checkpoint.kid}


def pinned_from(data: Mapping[str, Any], trusted: Mapping[str, Ed25519PublicKey]):
    """Returns (pinned_head, checkpoint_report) from `pinned_head` or `checkpoint`."""
    if "pinned_head" in data and "checkpoint" in data:
        raise InputError("invalid_request", "give pinned_head or checkpoint, not both")
    if "pinned_head" in data:
        pin = data["pinned_head"]
        if (not isinstance(pin, Mapping) or set(pin) != {"chain_id", "seq", "record_hash"}
                or not isinstance(pin["chain_id"], str) or isinstance(pin["seq"], bool)
                or not isinstance(pin["seq"], int) or pin["seq"] < 1 or not is_hash(pin["record_hash"])):
            raise InputError("invalid_request",
                             "pinned_head must be {chain_id, seq, record_hash} with a 64-character lowercase hex hash")
        return ChainHead(pin["chain_id"], pin["seq"], pin["record_hash"]), None
    if "checkpoint" in data:
        return checkpoint_head(data["checkpoint"], trusted)
    return None, None


def verify_request(
    data: Any,
    default_trusted: Mapping[str, Ed25519PublicKey],
    *,
    max_records: int = MAX_VERIFY_RECORDS,
) -> dict:
    """Verify what a caller submits. Failures to verify are reported as
    {"ok": false, ...}; only a malformed REQUEST raises InputError."""
    if not isinstance(data, Mapping):
        raise InputError("invalid_body", "body must be an object")
    unknown = set(data) - VERIFY_FIELDS
    if unknown:
        raise InputError("invalid_field", f"unknown fields: {sorted(unknown)}")
    modes = [m for m in ("envelope", "chain", "bundle") if m in data]
    if len(modes) != 1:
        raise InputError("invalid_request", "give exactly one of envelope, chain or bundle")
    mode = modes[0]
    trusted = keys_from(data["trusted_keys"]) if "trusted_keys" in data else dict(default_trusted)
    expected_chain = data.get("chain_id")
    if expected_chain is not None and not isinstance(expected_chain, str):
        raise InputError("invalid_request", "chain_id must be a string")

    response: dict[str, Any]
    if mode == "envelope":
        if "pinned_head" in data or "checkpoint" in data:
            raise InputError("invalid_request", "pinned_head and checkpoint apply to chains and bundles")
        try:
            record = verify_record(data["envelope"], trusted)
        except dsse.VerificationError as exc:
            response = {"ok": False, "record": None, "error": {"code": "signature", "message": str(exc)}}
        except Exception as exc:
            response = {"ok": False, "record": None, "error": {"code": "malformed", "message": str(exc)}}
        else:
            response = {"ok": True, "record": record_dict(record), "error": None}
    else:
        if mode == "chain":
            items, bundle_checkpoint = data["chain"], None
            if not isinstance(items, list):
                raise InputError("invalid_request", "chain must be a list of envelopes")
        else:
            bundle = data["bundle"]
            if (not isinstance(bundle, Mapping) or set(bundle) - BUNDLE_FIELDS
                    or type(bundle.get("bundle_version")) is not int or bundle["bundle_version"] != 1  # not True
                    or not isinstance(bundle.get("attestations"), list)
                    or not isinstance(bundle.get("chain_id"), str)):
                raise InputError("invalid_bundle", "bundle must be a version 1 bundle with chain_id and attestations")
            items, bundle_checkpoint = bundle["attestations"], bundle.get("checkpoint")
            expected_chain = expected_chain or bundle["chain_id"]
        if len(items) > max_records:
            raise InputError("too_many_records", f"at most {max_records} records per request")
        pinned, report = pinned_from(data, trusted)
        if pinned is None and bundle_checkpoint is not None and "pinned_head" not in data and "checkpoint" not in data:
            pinned, report = checkpoint_head(bundle_checkpoint, trusted)
        result = verify_chain(items, trusted, expected_chain_id=expected_chain, pinned_head=pinned)
        response = chain_response(mode, result, report)
        if result.ok and report is not None and not report["ok"]:
            # The records are fine, but the checkpoint that was supposed to
            # vouch for the chain's completeness could not be verified.
            response["ok"] = False
            response["error"] = {"index": None, "code": "checkpoint", "message": report["error"]}
    response["mode"] = mode
    response["trusted_key_ids"] = sorted(trusted)
    return response
