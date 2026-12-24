"""The ChainThread domain service: chains, envelopes, evaluations, attestations.

No web framework here, so every rule can be tested directly. The HTTP layer
is a thin wrapper over this.

Key rules (decisions in docs/decisions.md):
  * Every evaluation is stored and attested, pass or fail, in ONE transaction
    (API1). If anything fails, nothing is written.
  * The attested input is the exact payload bytes the client sent (API2/API7).
  * A chain must exist before envelopes can be sent to it (API3).
  * `on_fail` lives only inside the contract (API6).
"""

from __future__ import annotations

import json
import uuid
from typing import Any, Mapping

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from ..attest.canonical import sha256_hex
from ..attest.keys import key_id
from ..attest.statement import attest, now_timestamp
from ..attest.store import Store, Tx
from ..evaluate import ContractError, contract_from_dict, evaluate, serialize_contract, serialize_violations
from ..pii import PIIError, redact_payload, scan_payload
from ..version import __version__
from .errors import ServiceError
from .rawjson import RequestJSONError, loads_request, member_bytes

__all__ = ["MAX_BODY_BYTES", "MAX_PAYLOAD_DEPTH", "Service", "ServiceError"]

MAX_BODY_BYTES = 1_048_576
MAX_PAYLOAD_DEPTH = 32

_ENVELOPE_FIELDS = {
    "chain_id", "sender_id", "sender_role", "receiver_id", "receiver_role",
    "payload", "summary", "provenance", "contract", "policy_envelope",
}
_ENVELOPE_REQUIRED = {"chain_id", "sender_id", "sender_role", "receiver_id", "receiver_role", "payload", "summary"}
_STATUS_FOR = {"block": "blocked", "escalate": "escalate", "log_and_proceed": "log_and_proceed"}


def _text(value: Any, name: str, *, max_len: int = 256, min_len: int = 1) -> str:
    if (
        not isinstance(value, str)
        or not min_len <= len(value) <= max_len
        or any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in value)
    ):
        raise ServiceError(422, "invalid_field", f"{name} must be {min_len}-{max_len} characters with no control characters")
    return value


def _max_depth(value: Any) -> int:
    best, stack = 0, [(value, 1)]
    while stack:
        item, depth = stack.pop()
        if isinstance(item, Mapping):
            best = max(best, depth)
            stack.extend((child, depth + 1) for child in item.values())
        elif isinstance(item, list):
            best = max(best, depth)
            stack.extend((child, depth + 1) for child in item)
    return best


def _is_number(value: Any) -> bool:
    return isinstance(value, (int, float)) and not isinstance(value, bool)


class Service:
    def __init__(self, store: Store, signing_key: Ed25519PrivateKey, *, version: str = __version__):
        self._store = store
        self._key = signing_key
        self._version = version

    @property
    def proofs(self):
        """Attestation reading and verification, sharing this store and key."""
        from .proofs import ProofService  # imported here to avoid a cycle

        return ProofService(self._store, self._key)

    def health(self) -> dict:
        """Prove the database is reachable and report what this server signs with."""
        with self._store.reader() as con:
            con.execute("SELECT 1").fetchone()
            version = con.execute("PRAGMA user_version").fetchone()[0]
        return {
            "database": "ok",
            "schema_version": version,
            "signing_key_id": key_id(self._key.public_key()),
        }

    # ------------------------------------------------------------- PII (API34)

    @staticmethod
    def _pii_payload(data: Any, allowed: set[str]) -> Mapping[str, Any]:
        if not isinstance(data, Mapping):
            raise ServiceError(422, "invalid_body", "body must be an object")
        unknown = set(data) - allowed
        if unknown:
            raise ServiceError(422, "invalid_field", f"unknown fields: {sorted(unknown)}")
        payload = data.get("payload")
        if not isinstance(payload, Mapping):
            raise ServiceError(422, "invalid_field", "payload must be an object")
        if _max_depth(payload) > MAX_PAYLOAD_DEPTH:
            raise ServiceError(422, "payload_too_deep", f"payload is nested deeper than {MAX_PAYLOAD_DEPTH} levels")
        return payload

    def scan_pii(self, data: Any) -> dict:
        """Scan a payload for personal data. Nothing is stored or attested, and
        the answer names the kinds found per field, never the matched text."""
        payload = self._pii_payload(data, {"payload", "redact"})
        redact = data.get("redact", False)
        if not isinstance(redact, bool):
            raise ServiceError(422, "invalid_field", "redact must be true or false")
        try:
            findings = scan_payload(payload)
            result = {"pii_detected": bool(findings), "findings": findings, "fields_affected": list(findings)}
            if redact:
                result["redacted_payload"] = redact_payload(payload)
        except PIIError as exc:  # pragma: no cover - depth already limited above
            raise ServiceError(422, "payload_too_deep", str(exc)) from None
        return result

    def redact_pii(self, data: Any) -> dict:
        """Return a copy of a payload with personal data replaced by placeholders."""
        payload = self._pii_payload(data, {"payload"})
        try:
            return {"original_fields": list(payload), "redacted_payload": redact_payload(payload)}
        except PIIError as exc:  # pragma: no cover - depth already limited above
            raise ServiceError(422, "payload_too_deep", str(exc)) from None

    # ------------------------------------------------------------------ chains

    def create_chain(self, data: Mapping[str, Any]) -> dict:
        if not isinstance(data, Mapping):
            raise ServiceError(422, "invalid_body", "body must be an object")
        unknown = set(data) - {"name", "description", "tags"}
        if unknown:
            raise ServiceError(422, "invalid_field", f"unknown fields: {sorted(unknown)}")
        name = _text(data.get("name"), "name", max_len=200)
        description = data.get("description")
        description = "" if description is None else _text(description, "description", max_len=2000, min_len=0)
        tags = data.get("tags")
        tags = {} if tags is None else tags
        if not isinstance(tags, dict) or len(tags) > 20:
            raise ServiceError(422, "invalid_field", "tags must be an object with at most 20 entries")
        for key, value in tags.items():
            _text(key, "tag name", max_len=64)
            _text(value, "tag value", max_len=256, min_len=0)

        chain = {
            "chain_id": str(uuid.uuid4()),
            "name": name,
            "description": description,
            "tags": tags,
            "created_at": now_timestamp(),
        }
        with self._store.transaction() as tx:
            tx.execute(
                "INSERT INTO chains (chain_id, name, description, tags, created_at) VALUES (?, ?, ?, ?, ?)",
                (chain["chain_id"], name, description, json.dumps(tags, sort_keys=True), chain["created_at"]),
            )
        return chain

    @staticmethod
    def _chain_view(row, attestations: int) -> dict:
        return {
            "chain_id": row["chain_id"],
            "name": row["name"],
            "description": row["description"],
            "tags": json.loads(row["tags"]),
            "created_at": row["created_at"],
            "attestations": attestations,
        }

    def list_chains(self) -> list[dict]:
        with self._store.reader() as con:
            rows = con.execute(
                "SELECT c.*, (SELECT COUNT(*) FROM attestations a WHERE a.chain_id = c.chain_id) AS n "
                "FROM chains c ORDER BY c.created_at, c.chain_id"
            ).fetchall()
        return [self._chain_view(row, row["n"]) for row in rows]

    def get_chain(self, chain_id: str) -> dict:
        with self._store.reader() as con:
            row = con.execute("SELECT * FROM chains WHERE chain_id = ?", (chain_id,)).fetchone()
            if row is None:
                raise ServiceError(404, "chain_not_found", f"no chain {chain_id!r}")
            count = con.execute(
                "SELECT COUNT(*) FROM attestations WHERE chain_id = ?", (chain_id,)
            ).fetchone()[0]
        return self._chain_view(row, count)

    # --------------------------------------------------------------- envelopes

    def create_envelope(self, raw: bytes) -> dict:
        """Evaluate a handoff, store it, and attest the evaluation."""
        if len(raw) > MAX_BODY_BYTES:
            raise ServiceError(413, "body_too_large", f"body exceeds {MAX_BODY_BYTES} bytes")
        try:
            body = loads_request(raw)
        except RequestJSONError as exc:
            raise ServiceError(422, "invalid_json", str(exc)) from None
        if not isinstance(body, dict):
            raise ServiceError(422, "invalid_body", "body must be an object")
        if "on_fail" in body:
            raise ServiceError(422, "invalid_field", "on_fail now belongs inside contract, for example contract.on_fail")
        unknown = set(body) - _ENVELOPE_FIELDS
        if unknown:
            raise ServiceError(422, "invalid_field", f"unknown fields: {sorted(unknown)}")
        missing = _ENVELOPE_REQUIRED - set(body)
        if missing:
            raise ServiceError(422, "invalid_field", f"missing fields: {sorted(missing)}")

        chain_id = _text(body["chain_id"], "chain_id", max_len=128)
        sender_id = _text(body["sender_id"], "sender_id")
        sender_role = _text(body["sender_role"], "sender_role")
        receiver_id = _text(body["receiver_id"], "receiver_id")
        receiver_role = _text(body["receiver_role"], "receiver_role")
        summary = _text(body["summary"], "summary", max_len=2000, min_len=0)
        provenance = self._provenance(body.get("provenance"))
        policy = body.get("policy_envelope")
        if policy is not None and not isinstance(policy, dict):
            raise ServiceError(422, "invalid_field", "policy_envelope must be an object")

        payload = body["payload"]
        if not isinstance(payload, dict):
            raise ServiceError(422, "invalid_field", "payload must be an object")
        if _max_depth(payload) > MAX_PAYLOAD_DEPTH:
            raise ServiceError(422, "payload_too_deep", f"payload is nested deeper than {MAX_PAYLOAD_DEPTH}")
        payload_bytes = member_bytes(raw, "payload")  # exactly as the client sent it

        try:
            contract = contract_from_dict(body.get("contract"))
        except ContractError as exc:
            raise ServiceError(422, "invalid_contract", str(exc)) from None

        violations = evaluate(payload, contract)
        try:
            findings = scan_payload(payload)
        except PIIError as exc:  # pragma: no cover - depth already limited above
            raise ServiceError(422, "payload_too_deep", str(exc)) from None

        passed = not violations
        status = "delivered" if passed else _STATUS_FOR[contract.on_fail]
        envelope_id = str(uuid.uuid4())
        created_at = now_timestamp()

        with self._store.transaction() as tx:
            self._require_chain(tx, chain_id)
            tx.execute(
                "INSERT INTO envelopes (envelope_id, chain_id, sender_id, sender_role, receiver_id, "
                "receiver_role, summary, provenance, policy_envelope, payload, pii_detected, "
                "pii_findings, status, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (
                    envelope_id, chain_id, sender_id, sender_role, receiver_id, receiver_role, summary,
                    json.dumps(provenance), None if policy is None else json.dumps(policy),
                    payload_bytes, int(bool(findings)), json.dumps(findings), status, created_at,
                ),
            )
            attestation = self._evaluate_and_attest(
                tx, chain_id, envelope_id, "create", payload_bytes, serialize_contract(contract),
                violations, contract.on_fail, created_at,
            )

        response = {
            "envelope_id": envelope_id,
            "chain_id": chain_id,
            "status": status,
            "contract_passed": passed,
            "violations": violations,
            "on_fail": contract.on_fail,
            "pii_detected": bool(findings),
            "pii_findings": findings,
            "created_at": created_at,
            "attestation": attestation,
        }
        if not passed:
            response["reason"] = "Contract validation failed"
        return response

    @staticmethod
    def _provenance(value: Any) -> list:
        if value is None:
            return []
        if not isinstance(value, list) or len(value) > 100:
            raise ServiceError(422, "invalid_field", "provenance must be a list of at most 100 entries")
        cleaned = []
        for index, entry in enumerate(value):
            if not isinstance(entry, dict) or set(entry) - {"field", "source", "tool_name", "confidence"}:
                raise ServiceError(422, "invalid_field", f"provenance[{index}] must be an object with field, source, tool_name, confidence")
            _text(entry.get("field"), f"provenance[{index}].field")
            _text(entry.get("source"), f"provenance[{index}].source", max_len=64)
            if entry.get("tool_name") is not None:
                _text(entry["tool_name"], f"provenance[{index}].tool_name")
            if entry.get("confidence") is not None and not _is_number(entry["confidence"]):
                raise ServiceError(422, "invalid_field", f"provenance[{index}].confidence must be a number")
            cleaned.append(entry)
        return cleaned

    @staticmethod
    def _require_chain(tx: Tx, chain_id: str) -> None:
        if tx.execute("SELECT 1 FROM chains WHERE chain_id = ?", (chain_id,)).fetchone() is None:
            raise ServiceError(404, "chain_not_found", f"no chain {chain_id!r}; create it first with POST /chains")

    def _evaluate_and_attest(
        self, tx: Tx, chain_id: str, envelope_id: str, trigger: str, payload_bytes: bytes,
        contract_bytes: bytes, violations: list[str], on_fail: str, created_at: str,
    ) -> dict:
        """Write one evaluation row and its attestation, inside the caller's transaction."""
        violations_bytes = serialize_violations(violations)
        result = "pass" if not violations else "fail"
        produced: dict[str, Any] = {}

        def build(seq: int, prev: str | None):
            produced["envelope"] = attest(
                self._key,
                chain_id=chain_id,
                envelope_id=envelope_id,
                seq=seq,
                prev=prev,
                issued_at=now_timestamp(),
                input_sha256=sha256_hex(payload_bytes),
                contract_sha256=sha256_hex(contract_bytes),
                result=result,
                violation_count=len(violations),
                violations_sha256=sha256_hex(violations_bytes),
                evaluator_version=self._version,
            )
            return produced["envelope"]

        record = tx.append(chain_id, build)
        tx.execute(
            "INSERT INTO evaluations (chain_id, seq, envelope_id, trigger, contract, violations, "
            "result, on_fail, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (chain_id, record.seq, envelope_id, trigger, contract_bytes, violations_bytes,
             result, on_fail, created_at),
        )
        return {
            "chain_id": chain_id,
            "seq": record.seq,
            "record_hash": record.record_hash,
            "issued_at": record.issued_at,
            "kid": record.kid,
            "envelope": produced["envelope"],
        }

    def get_envelope(self, envelope_id: str) -> dict:
        with self._store.reader() as con:
            row = con.execute("SELECT * FROM envelopes WHERE envelope_id = ?", (envelope_id,)).fetchone()
            if row is None:
                raise ServiceError(404, "envelope_not_found", f"no envelope {envelope_id!r}")
            evaluations = con.execute(
                "SELECT ev.*, a.record_hash FROM evaluations ev JOIN attestations a "
                "ON a.chain_id = ev.chain_id AND a.seq = ev.seq "
                "WHERE ev.envelope_id = ? ORDER BY ev.seq",
                (envelope_id,),
            ).fetchall()
        view = self._envelope_view(row)
        view["evaluations"] = [self._evaluation_view(ev) for ev in evaluations]
        return view

    @staticmethod
    def _envelope_view(row) -> dict:
        return {
            "envelope_id": row["envelope_id"],
            "chain_id": row["chain_id"],
            "sender_id": row["sender_id"],
            "sender_role": row["sender_role"],
            "receiver_id": row["receiver_id"],
            "receiver_role": row["receiver_role"],
            "summary": row["summary"],
            "provenance": json.loads(row["provenance"]),
            "policy_envelope": None if row["policy_envelope"] is None else json.loads(row["policy_envelope"]),
            "payload": loads_request(row["payload"]),
            "payload_sha256": sha256_hex(row["payload"]),
            "pii_detected": bool(row["pii_detected"]),
            "pii_findings": json.loads(row["pii_findings"]),
            "status": row["status"],
            "created_at": row["created_at"],
        }

    @staticmethod
    def _evaluation_view(row) -> dict:
        return {
            "seq": row["seq"],
            "trigger": row["trigger"],
            "result": row["result"],
            "on_fail": row["on_fail"],
            "violations": json.loads(row["violations"]),
            "contract": json.loads(row["contract"]),
            "contract_sha256": sha256_hex(row["contract"]),
            "violations_sha256": sha256_hex(row["violations"]),
            "record_hash": row["record_hash"],
            "created_at": row["created_at"],
        }

    def list_envelopes(self, chain_id: str, *, limit: int = 100, offset: int = 0) -> list[dict]:
        if not 1 <= limit <= 500 or offset < 0:
            raise ServiceError(422, "invalid_paging", "limit must be 1-500 and offset at least 0")
        with self._store.reader() as con:
            if con.execute("SELECT 1 FROM chains WHERE chain_id = ?", (chain_id,)).fetchone() is None:
                raise ServiceError(404, "chain_not_found", f"no chain {chain_id!r}")
            rows = con.execute(
                "SELECT e.* FROM envelopes e JOIN evaluations ev "
                "ON ev.envelope_id = e.envelope_id AND ev.trigger = 'create' "
                "WHERE e.chain_id = ? ORDER BY ev.seq LIMIT ? OFFSET ?",
                (chain_id, limit, offset),
            ).fetchall()
        return [self._envelope_view(row) for row in rows]

    def revalidate(self, envelope_id: str) -> dict:
        """Evaluate a stored envelope again against its original contract.
        Adds a new attestation; the envelope's own status never changes."""
        with self._store.transaction() as tx:
            row = tx.execute("SELECT * FROM envelopes WHERE envelope_id = ?", (envelope_id,)).fetchone()
            if row is None:
                raise ServiceError(404, "envelope_not_found", f"no envelope {envelope_id!r}")
            original = tx.execute(
                "SELECT contract FROM evaluations WHERE envelope_id = ? AND trigger = 'create'",
                (envelope_id,),
            ).fetchone()
            contract_bytes = bytes(original["contract"])
            contract = contract_from_dict(loads_request(contract_bytes))
            payload_bytes = bytes(row["payload"])
            violations = evaluate(loads_request(payload_bytes), contract)
            attestation = self._evaluate_and_attest(
                tx, row["chain_id"], envelope_id, "revalidate", payload_bytes, contract_bytes,
                violations, contract.on_fail, now_timestamp(),
            )
        return {
            "envelope_id": envelope_id,
            "chain_id": row["chain_id"],
            "contract_passed": not violations,
            "violations": violations,
            "on_fail": contract.on_fail,
            "attestation": attestation,
        }

    # -------------------------------------------------------------- violations

    def list_violations(self, chain_id: str | None = None, *, limit: int = 100, offset: int = 0) -> list[dict]:
        """One entry per FAILED evaluation (not per message), newest first."""
        if not 1 <= limit <= 500 or offset < 0:
            raise ServiceError(422, "invalid_paging", "limit must be 1-500 and offset at least 0")
        sql = (
            "SELECT ev.chain_id, ev.seq, ev.envelope_id, ev.trigger, ev.violations, ev.on_fail, ev.created_at "
            "FROM evaluations ev WHERE ev.result = 'fail'"
        )
        params: list[Any] = []
        if chain_id is not None:
            sql += " AND ev.chain_id = ?"
            params.append(chain_id)
        sql += " ORDER BY ev.created_at DESC, ev.seq DESC LIMIT ? OFFSET ?"
        params += [limit, offset]
        with self._store.reader() as con:
            rows = con.execute(sql, params).fetchall()
        return [
            {
                "chain_id": row["chain_id"],
                "seq": row["seq"],
                "envelope_id": row["envelope_id"],
                "trigger": row["trigger"],
                "violation_type": "contract_failure",
                "severity": "critical" if row["on_fail"] == "block" else "warning",
                "on_fail": row["on_fail"],
                "violations": json.loads(row["violations"]),
                "detected_at": row["created_at"],
            }
            for row in rows
        ]
