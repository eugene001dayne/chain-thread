"""ChainThread attestation records (in-toto Statement v1, predicate v1).

One record attests one compliance evaluation. It is an in-toto Statement
carried in a DSSE envelope (see dsse.py). The full format, and the reasoning
behind each rule, is documented in docs/attestation-v1.md.

Principles enforced here:

  * Producers serialize the Statement as canonical JSON (RFC 8785 subset),
    so any language can reproduce the same bytes. Verifiers parse the stored
    bytes and, by default, require them to already be canonical.
  * The signed payload is parsed STRICTLY: exact key sets, exact types, no
    unknown fields. A new field means a new predicate type (/v2).
  * Signatures are verified BEFORE the payload is parsed.
  * The `kid` inside the signed record must equal the key that verified it.
  * Order comes from `seq` and `prev`, never from the clock.

Requires the `cryptography` package.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, Mapping

from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

from . import dsse
from .canonical import canonicalize, sha256_hex
from .keys import key_id
from .strict_json import StrictJSONError, loads_strict

__all__ = [
    "PAYLOAD_TYPE",
    "PREDICATE_TYPE",
    "STATEMENT_TYPE",
    "Record",
    "StatementError",
    "attest",
    "build_statement",
    "format_timestamp",
    "now_timestamp",
    "parse_statement",
    "record_hash",
    "verify_record",
]

PAYLOAD_TYPE = "application/vnd.in-toto+json"
STATEMENT_TYPE = "https://in-toto.io/Statement/v1"
PREDICATE_TYPE = "https://github.com/eugene001dayne/chain-thread/attestation/v1"
SUBJECT_PREFIX = "urn:chainthread:envelope:"

_HEX_RE = re.compile(r"[0-9a-f]{64}")
_KID_RE = re.compile(r"[A-Za-z0-9_-]{43}")
_ID_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._-]{0,127}")
# [0-9], not \d: \d also matches digits of other scripts, which other
# implementations would reject (A16).
_TIME_RE = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}\.[0-9]{3}Z")
_RESULTS = ("pass", "fail")


class StatementError(ValueError):
    """The attestation record is malformed or violates the format rules."""


@dataclass(frozen=True)
class Record:
    chain_id: str
    envelope_id: str
    seq: int
    prev: str | None
    issued_at: str
    kid: str
    input_sha256: str
    contract_sha256: str
    contract_name: str | None
    contract_version: str | None
    result: str
    violation_count: int
    violations_sha256: str
    evaluator_name: str
    evaluator_version: str
    payload: bytes  # the exact signed bytes

    @property
    def record_hash(self) -> str:
        return record_hash(self.payload)


def record_hash(payload: bytes) -> str:
    """SHA-256 (lowercase hex) of the exact payload bytes. Chains link by this."""
    return sha256_hex(payload)


# ---------- timestamps ----------

def format_timestamp(moment: datetime) -> str:
    """UTC, millisecond precision (truncated), trailing Z."""
    if moment.tzinfo is None:
        raise ValueError("timestamp must be timezone-aware")
    utc = moment.astimezone(timezone.utc)
    return utc.strftime("%Y-%m-%dT%H:%M:%S.") + f"{utc.microsecond // 1000:03d}Z"


def now_timestamp() -> str:
    return format_timestamp(datetime.now(timezone.utc))


# ---------- building ----------

def build_statement(
    *,
    chain_id: str,
    envelope_id: str,
    seq: int,
    prev: str | None,
    issued_at: str,
    kid: str,
    input_sha256: str,
    contract_sha256: str,
    result: str,
    violation_count: int,
    violations_sha256: str,
    evaluator_version: str,
    evaluator_name: str = "chainthread",
    contract_name: str | None = None,
    contract_version: str | None = None,
) -> bytes:
    """Return the canonical Statement bytes for one evaluation.

    The result is run back through the strict parser, so this function can
    never emit something the verifier would reject.
    """
    contract: dict[str, Any] = {"sha256": contract_sha256}
    if contract_name is not None:
        contract["name"] = contract_name
    if contract_version is not None:
        contract["version"] = contract_version

    statement = {
        "_type": STATEMENT_TYPE,
        "subject": [
            {
                "name": SUBJECT_PREFIX + envelope_id,
                "digest": {"sha256": input_sha256},
            }
        ],
        "predicateType": PREDICATE_TYPE,
        "predicate": {
            "chainId": chain_id,
            "seq": seq,
            "prev": prev,
            "issuedAt": issued_at,
            "kid": kid,
            "evaluation": {
                "contract": contract,
                "result": result,
                "violationCount": violation_count,
                "violationsSha256": violations_sha256,
            },
            "evaluator": {"name": evaluator_name, "version": evaluator_version},
        },
    }
    payload = canonicalize(statement)
    parse_statement(payload)  # raises StatementError if anything is off
    return payload


def attest(private_key: Ed25519PrivateKey, **fields: Any) -> dict:
    """Build, then sign, one attestation. Returns a DSSE envelope (dict).

    `kid` is always derived from the signing key; it cannot be passed in.
    """
    if "kid" in fields:
        raise TypeError("kid is derived from the signing key")
    payload = build_statement(kid=key_id(private_key.public_key()), **fields)
    return dsse.sign(payload, PAYLOAD_TYPE, private_key)


# ---------- strict parsing ----------

def _object(value: Any, where: str, required: set[str], optional: set[str] = frozenset()) -> Mapping:
    if not isinstance(value, dict):
        raise StatementError(f"{where} must be an object")
    keys = set(value)
    missing = required - keys
    unknown = keys - required - optional
    if missing:
        raise StatementError(f"{where} is missing {sorted(missing)}")
    if unknown:
        raise StatementError(f"{where} has unknown fields {sorted(unknown)}")
    return value


def _hex(value: Any, where: str) -> str:
    if not isinstance(value, str) or not _HEX_RE.fullmatch(value):
        raise StatementError(f"{where} must be 64 lowercase hex characters")
    return value


def _ident(value: Any, where: str) -> str:
    if not isinstance(value, str) or not _ID_RE.fullmatch(value):
        raise StatementError(f"{where} must be 1-128 characters of A-Z a-z 0-9 . _ -")
    return value


def _text(value: Any, where: str) -> str:
    if (
        not isinstance(value, str)
        or not 1 <= len(value) <= 256
        or any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in value)
    ):
        raise StatementError(f"{where} must be 1-256 characters with no control characters")
    return value


def _count(value: Any, where: str, minimum: int) -> int:
    # bool is a subclass of int in Python; it must not pass as a number.
    if isinstance(value, bool) or not isinstance(value, int) or value < minimum:
        raise StatementError(f"{where} must be an integer >= {minimum}")
    return value


def _timestamp(value: Any, where: str) -> str:
    if not isinstance(value, str) or not _TIME_RE.fullmatch(value):
        raise StatementError(f"{where} must look like 2026-12-12T10:15:30.123Z")
    try:
        datetime.strptime(value, "%Y-%m-%dT%H:%M:%S.%fZ")
    except ValueError:
        raise StatementError(f"{where} is not a real date and time") from None
    return value


def parse_statement(payload: bytes, *, require_canonical: bool = True) -> Record:
    """Strictly parse and validate Statement bytes. Does NOT check signatures."""
    try:
        obj = loads_strict(payload)
    except StrictJSONError as exc:
        raise StatementError(f"statement is not acceptable JSON: {exc}") from None

    _object(obj, "statement", {"_type", "subject", "predicateType", "predicate"})
    if obj["_type"] != STATEMENT_TYPE:
        raise StatementError("unexpected statement _type")
    if obj["predicateType"] != PREDICATE_TYPE:
        raise StatementError("unexpected predicateType")

    subjects = obj["subject"]
    if not isinstance(subjects, list) or len(subjects) != 1:
        raise StatementError("subject must contain exactly one entry")
    subject = _object(subjects[0], "subject[0]", {"name", "digest"})
    digest = _object(subject["digest"], "subject[0].digest", {"sha256"})
    input_sha256 = _hex(digest["sha256"], "subject[0].digest.sha256")
    name = subject["name"]
    if not isinstance(name, str) or not name.startswith(SUBJECT_PREFIX):
        raise StatementError(f"subject name must start with {SUBJECT_PREFIX}")
    envelope_id = _ident(name[len(SUBJECT_PREFIX):], "subject envelope id")

    predicate = _object(
        obj["predicate"],
        "predicate",
        {"chainId", "seq", "prev", "issuedAt", "kid", "evaluation", "evaluator"},
    )
    chain_id = _ident(predicate["chainId"], "chainId")
    seq = _count(predicate["seq"], "seq", 1)

    prev = predicate["prev"]
    if seq == 1:
        if prev is not None:
            raise StatementError("prev must be null when seq is 1")
    else:
        prev = _hex(prev, "prev")

    issued_at = _timestamp(predicate["issuedAt"], "issuedAt")
    kid = predicate["kid"]
    if not isinstance(kid, str) or not _KID_RE.fullmatch(kid):
        raise StatementError("kid must be a 43-character base64url key thumbprint")

    evaluation = _object(predicate["evaluation"], "evaluation",
                         {"contract", "result", "violationCount", "violationsSha256"})
    contract = _object(evaluation["contract"], "evaluation.contract",
                       {"sha256"}, {"name", "version"})
    contract_sha256 = _hex(contract["sha256"], "evaluation.contract.sha256")
    contract_name = _text(contract["name"], "contract name") if "name" in contract else None
    contract_version = (
        _text(contract["version"], "contract version") if "version" in contract else None
    )

    result = evaluation["result"]
    if result not in _RESULTS:
        raise StatementError("result must be 'pass' or 'fail'")
    violation_count = _count(evaluation["violationCount"], "violationCount", 0)
    if (result == "pass") != (violation_count == 0):
        raise StatementError("result and violationCount contradict each other")
    violations_sha256 = _hex(evaluation["violationsSha256"], "violationsSha256")

    evaluator = _object(predicate["evaluator"], "evaluator", {"name", "version"})
    evaluator_name = _text(evaluator["name"], "evaluator name")
    evaluator_version = _text(evaluator["version"], "evaluator version")

    if require_canonical and canonicalize(obj) != bytes(payload):
        raise StatementError("payload is not in canonical form")

    return Record(
        chain_id=chain_id,
        envelope_id=envelope_id,
        seq=seq,
        prev=prev,
        issued_at=issued_at,
        kid=kid,
        input_sha256=input_sha256,
        contract_sha256=contract_sha256,
        contract_name=contract_name,
        contract_version=contract_version,
        result=result,
        violation_count=violation_count,
        violations_sha256=violations_sha256,
        evaluator_name=evaluator_name,
        evaluator_version=evaluator_version,
        payload=bytes(payload),
    )


# ---------- verification ----------

def verify_record(
    envelope: Mapping[str, Any] | bytes | str,
    trusted_keys: Mapping[str, Ed25519PublicKey],
    *,
    require_canonical: bool = True,
) -> Record:
    """Verify one attestation envelope and return its parsed record.

    Order matters: the signature is verified first, then the payload is
    parsed, then the signed `kid` is checked against the verifying key.
    """
    verified = dsse.verify(envelope, trusted_keys, payload_type=PAYLOAD_TYPE)
    record = parse_statement(verified.payload, require_canonical=require_canonical)
    if record.kid != verified.keyid:
        raise dsse.VerificationError(
            "the kid inside the signed record does not match the key that verified it"
        )
    return record
