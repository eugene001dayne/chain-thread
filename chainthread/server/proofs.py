"""Reading and verifying attestations: the live proof endpoints' logic.

What this serves:
  * the server's public keys (JWKS)
  * a chain's attestations, one attestation, a signed head (checkpoint)
  * a portable bundle that can be verified offline
  * verification of a stored chain, or of anything a caller submits

Trust rule (decision V1): keys embedded in a submitted bundle or chain are
NEVER trusted automatically. A verifier trusts the keys it was configured
with (here: this server's keys) or keys the caller names explicitly in
`trusted_keys`. Otherwise an attacker could submit a forged chain together
with their own key and have it "verify".
"""

from __future__ import annotations

from typing import Any, Mapping

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

from ..attest import dsse
from ..attest.chain import ChainHead, ChainResult, verify_chain
from ..attest.checkpoint import issue_checkpoint, verify_checkpoint
from ..attest.keys import InvalidKeyError, key_id, public_jwk, public_key_from_jwk
from ..attest.statement import Record, StatementError, now_timestamp, parse_statement, verify_record
from ..attest.store import Store, StoreError
from .errors import ServiceError

__all__ = ["MAX_BUNDLE_RECORDS", "MAX_VERIFY_RECORDS", "ProofService"]

MAX_BUNDLE_RECORDS = 5000
MAX_VERIFY_RECORDS = 5000
_HEX = "0123456789abcdef"
_VERIFY_FIELDS = {"envelope", "chain", "bundle", "trusted_keys", "pinned_head", "checkpoint", "chain_id"}
_BUNDLE_FIELDS = {"bundle_version", "chain_id", "created_at", "attestations", "checkpoint", "keys"}


def _is_hash(value: Any) -> bool:
    return isinstance(value, str) and len(value) == 64 and all(ch in _HEX for ch in value)


def _head_dict(head: ChainHead | None) -> dict | None:
    return None if head is None else {
        "chain_id": head.chain_id, "seq": head.seq, "record_hash": head.record_hash,
    }


def _record_dict(record: Record) -> dict:
    return {
        "chain_id": record.chain_id, "envelope_id": record.envelope_id, "seq": record.seq,
        "prev": record.prev, "issued_at": record.issued_at, "kid": record.kid,
        "input_sha256": record.input_sha256, "contract_sha256": record.contract_sha256,
        "result": record.result, "violation_count": record.violation_count,
        "violations_sha256": record.violations_sha256,
        "evaluator": {"name": record.evaluator_name, "version": record.evaluator_version},
        "record_hash": record.record_hash,
    }


class ProofService:
    def __init__(self, store: Store, signing_key: Ed25519PrivateKey,
                 retired_keys: tuple[Ed25519PublicKey, ...] = ()):
        self._store = store
        self._key = signing_key
        keys = [signing_key.public_key(), *retired_keys]
        self._trusted: dict[str, Ed25519PublicKey] = {key_id(k): k for k in keys}

    # ------------------------------------------------------------------ keys

    def public_jwks(self) -> dict:
        return {"keys": [
            dict(public_jwk(k), kid=kid, use="sig", alg="EdDSA") for kid, k in self._trusted.items()
        ]}

    def trusted_key_ids(self) -> list[str]:
        return sorted(self._trusted)

    # ------------------------------------------------------------- reading

    def _require_chain(self, chain_id: str) -> None:
        with self._store.reader() as con:
            found = con.execute("SELECT 1 FROM chains WHERE chain_id = ?", (chain_id,)).fetchone()
        if found is None:
            raise ServiceError(404, "chain_not_found", f"no chain {chain_id!r}")

    @staticmethod
    def _view(envelope: Mapping[str, Any]) -> dict:
        try:
            record = parse_statement(dsse.parse_envelope(envelope).payload)
        except Exception:
            raise ServiceError(500, "integrity_error", "a stored attestation failed an integrity check") from None
        return {
            "chain_id": record.chain_id, "seq": record.seq, "record_hash": record.record_hash,
            "issued_at": record.issued_at, "kid": record.kid, "envelope": dict(envelope),
        }

    def list_attestations(self, chain_id: str, *, after_seq: int = 0, limit: int = 100) -> list[dict]:
        if not 1 <= limit <= 500 or after_seq < 0:
            raise ServiceError(422, "invalid_paging", "limit must be 1-500 and after_seq at least 0")
        self._require_chain(chain_id)
        return [self._view(e) for e in self._store.envelopes(chain_id, after_seq=after_seq, limit=limit)]

    def get_attestation(self, chain_id: str, seq: int) -> dict:
        envelope = self._store.get(chain_id, seq)
        if envelope is None:
            raise ServiceError(404, "attestation_not_found", f"no attestation {seq} in chain {chain_id!r}")
        return self._view(envelope)

    def _head(self, chain_id: str) -> ChainHead:
        self._require_chain(chain_id)
        try:
            head = self._store.head(chain_id)
        except StoreError:
            raise ServiceError(500, "integrity_error", "stored data failed an integrity check") from None
        if head is None:
            raise ServiceError(404, "no_attestations", f"chain {chain_id!r} has no attestations yet")
        return head

    def head(self, chain_id: str) -> dict:
        """A freshly signed checkpoint of the chain's current head."""
        head = self._head(chain_id)
        return {"head": _head_dict(head), "checkpoint": issue_checkpoint(self._key, head, now_timestamp())}

    def bundle(self, chain_id: str) -> dict:
        head = self._head(chain_id)
        if head.seq > MAX_BUNDLE_RECORDS:
            raise ServiceError(422, "chain_too_long_for_bundle",
                               f"chain has {head.seq} attestations; a bundle holds at most "
                               f"{MAX_BUNDLE_RECORDS}. Page through /chains/{{id}}/attestations instead")
        return {
            "bundle_version": 1,
            "chain_id": chain_id,
            "created_at": now_timestamp(),
            "attestations": self._store.envelopes(chain_id),
            "checkpoint": issue_checkpoint(self._key, head, now_timestamp()),
            "keys": self.public_jwks()["keys"],
        }

    # ------------------------------------------------------------ verifying

    def verify_stored(self, chain_id: str, *, pinned_seq: int | None = None,
                      pinned_hash: str | None = None) -> dict:
        pinned = None
        if (pinned_seq is None) != (pinned_hash is None):
            raise ServiceError(422, "invalid_pin", "pinned_seq and pinned_hash must be given together")
        if pinned_seq is not None:
            if pinned_seq < 1 or not _is_hash(pinned_hash):
                raise ServiceError(422, "invalid_pin", "pinned_seq must be at least 1 and pinned_hash 64 lowercase hex characters")
            pinned = ChainHead(chain_id, pinned_seq, pinned_hash)
        self._require_chain(chain_id)
        result = self._store.verify(chain_id, self._trusted, pinned_head=pinned)
        response = self._chain_response("stored_chain", result, None)
        response["trusted_key_ids"] = self.trusted_key_ids()
        return response

    @staticmethod
    def _chain_response(mode: str, result: ChainResult, checkpoint: dict | None) -> dict:
        error = result.error
        return {
            "ok": result.ok, "mode": mode, "verified": result.verified,
            "head": _head_dict(result.head),
            "error": None if error is None else {"index": error.index, "code": error.code, "message": error.message},
            "checkpoint": checkpoint,
        }

    @staticmethod
    def _keys_from(value: Any) -> dict[str, Ed25519PublicKey]:
        if not isinstance(value, list) or not 1 <= len(value) <= 20:
            raise ServiceError(422, "invalid_key", "trusted_keys must be a list of 1-20 public JWKs")
        keys: dict[str, Ed25519PublicKey] = {}
        for jwk in value:
            try:
                public = public_key_from_jwk(jwk)
            except InvalidKeyError as exc:
                raise ServiceError(422, "invalid_key", str(exc)) from None
            keys[key_id(public)] = public
        return keys

    @staticmethod
    def _pinned_from(data: Mapping[str, Any], trusted: Mapping[str, Ed25519PublicKey]):
        """Returns (pinned_head, checkpoint_report). A bad checkpoint is reported, not raised."""
        if "pinned_head" in data and "checkpoint" in data:
            raise ServiceError(422, "invalid_request", "give pinned_head or checkpoint, not both")
        if "pinned_head" in data:
            pin = data["pinned_head"]
            if (not isinstance(pin, Mapping) or set(pin) != {"chain_id", "seq", "record_hash"}
                    or not isinstance(pin["chain_id"], str) or isinstance(pin["seq"], bool)
                    or not isinstance(pin["seq"], int) or pin["seq"] < 1 or not _is_hash(pin["record_hash"])):
                raise ServiceError(422, "invalid_request",
                                   "pinned_head must be {chain_id, seq, record_hash} with a 64-character lowercase hex hash")
            return ChainHead(pin["chain_id"], pin["seq"], pin["record_hash"]), None
        if "checkpoint" in data:
            return ProofService._checkpoint_head(data["checkpoint"], trusted)
        return None, None

    @staticmethod
    def _checkpoint_head(envelope: Any, trusted: Mapping[str, Ed25519PublicKey]):
        try:
            checkpoint = verify_checkpoint(envelope, trusted)
        except Exception as exc:
            return None, {"ok": False, "error": str(exc)}
        return checkpoint.head, {"ok": True, "seq": checkpoint.seq, "issued_at": checkpoint.issued_at,
                                 "kid": checkpoint.kid}

    def verify(self, data: Any) -> dict:
        """Verify what a caller submits. Verification failures are reported
        as {"ok": false, ...} with HTTP 200; only a malformed REQUEST is an error."""
        if not isinstance(data, Mapping):
            raise ServiceError(422, "invalid_body", "body must be an object")
        unknown = set(data) - _VERIFY_FIELDS
        if unknown:
            raise ServiceError(422, "invalid_field", f"unknown fields: {sorted(unknown)}")
        modes = [m for m in ("envelope", "chain", "bundle") if m in data]
        if len(modes) != 1:
            raise ServiceError(422, "invalid_request", "give exactly one of envelope, chain or bundle")
        mode = modes[0]
        trusted = self._keys_from(data["trusted_keys"]) if "trusted_keys" in data else dict(self._trusted)
        expected_chain = data.get("chain_id")
        if expected_chain is not None and not isinstance(expected_chain, str):
            raise ServiceError(422, "invalid_request", "chain_id must be a string")

        response: dict[str, Any]
        if mode == "envelope":
            if "pinned_head" in data or "checkpoint" in data:
                raise ServiceError(422, "invalid_request", "pinned_head and checkpoint apply to chains and bundles")
            try:
                record = verify_record(data["envelope"], trusted)
            except dsse.VerificationError as exc:
                response = {"ok": False, "record": None, "error": {"code": "signature", "message": str(exc)}}
            except Exception as exc:
                response = {"ok": False, "record": None, "error": {"code": "malformed", "message": str(exc)}}
            else:
                response = {"ok": True, "record": _record_dict(record), "error": None}
        else:
            if mode == "chain":
                items, bundle_checkpoint = data["chain"], None
                if not isinstance(items, list):
                    raise ServiceError(422, "invalid_request", "chain must be a list of envelopes")
            else:
                bundle = data["bundle"]
                if (not isinstance(bundle, Mapping) or set(bundle) - _BUNDLE_FIELDS
                        or bundle.get("bundle_version") != 1 or not isinstance(bundle.get("attestations"), list)
                        or not isinstance(bundle.get("chain_id"), str)):
                    raise ServiceError(422, "invalid_bundle", "bundle must be a version 1 bundle with chain_id and attestations")
                items, bundle_checkpoint = bundle["attestations"], bundle.get("checkpoint")
                expected_chain = expected_chain or bundle["chain_id"]
            if len(items) > MAX_VERIFY_RECORDS:
                raise ServiceError(422, "too_many_records", f"at most {MAX_VERIFY_RECORDS} records per request")
            pinned, report = self._pinned_from(data, trusted)
            if pinned is None and bundle_checkpoint is not None and "pinned_head" not in data and "checkpoint" not in data:
                pinned, report = self._checkpoint_head(bundle_checkpoint, trusted)
            result = verify_chain(items, trusted, expected_chain_id=expected_chain, pinned_head=pinned)
            response = self._chain_response(mode, result, report)
            if result.ok and report is not None and not report["ok"]:
                # The records are fine, but the checkpoint that was supposed to
                # vouch for the chain's completeness could not be verified.
                response["ok"] = False
                response["error"] = {"index": None, "code": "checkpoint", "message": report["error"]}
        response["mode"] = mode
        response["trusted_key_ids"] = sorted(trusted)
        return response
