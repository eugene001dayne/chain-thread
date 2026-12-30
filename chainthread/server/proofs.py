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
from ..attest import bundle as bundle_module
from ..attest.bundle import InputError, chain_response, head_dict, is_hash, verify_request
from ..attest.chain import ChainHead, ChainResult
from ..attest.checkpoint import issue_checkpoint
from ..attest.keys import key_id, public_jwk
from ..attest.statement import now_timestamp, parse_statement
from ..attest.store import Store, StoreError
from .errors import ServiceError

__all__ = ["MAX_BUNDLE_RECORDS", "MAX_VERIFY_RECORDS", "ProofService"]

MAX_BUNDLE_RECORDS = 5000
MAX_VERIFY_RECORDS = bundle_module.MAX_VERIFY_RECORDS
_head_dict = head_dict
_is_hash = is_hash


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
        return chain_response(mode, result, checkpoint)

    def verify(self, data: Any) -> dict:
        """Verify what a caller submits (the logic is shared with the offline
        command, `chainthread.attest.bundle`). Verification failures are
        reported as {"ok": false, ...} with HTTP 200; only a malformed REQUEST
        is an error."""
        try:
            return verify_request(data, self._trusted, max_records=MAX_VERIFY_RECORDS)
        except InputError as exc:
            raise ServiceError(422, exc.code, exc.message) from None
