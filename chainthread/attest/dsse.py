"""DSSE (Dead Simple Signing Envelope) v1.0.2 with Ed25519.

Specification: https://github.com/secure-systems-lab/dsse (protocol.md and
envelope.md). A signature covers PAE(payloadType, payload), the
"pre-authentication encoding", so a signature made for one payload type can
never verify as another, and the signature covers the exact payload bytes
(nothing is re-serialized before verification).

Rules enforced here, each backed by a test:

  * PAE lengths are BYTE lengths, not character counts.
  * Signatures are checked BEFORE the payload is parsed or trusted.
  * Base64 must be canonical: padded, one alphabet (standard or URL-safe)
    per string, no whitespace, no non-zero trailing bits. Producers here
    emit standard padded base64.
  * Unknown members of the (unsigned) envelope are ignored, as the spec
    requires. Strictness about content belongs to the signed payload.

Requires the `cryptography` package.
"""

from __future__ import annotations

import base64
import re
from dataclasses import dataclass
from typing import Any, Mapping

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

from .keys import key_id
from .strict_json import StrictJSONError, loads_strict

__all__ = [
    "DSSEError",
    "Envelope",
    "Signature",
    "Verified",
    "VerificationError",
    "b64_decode",
    "b64_encode",
    "pae",
    "parse_envelope",
    "sign",
    "verify",
]


class DSSEError(ValueError):
    """The envelope is malformed."""


class VerificationError(Exception):
    """The envelope is well-formed but does not verify."""


_STANDARD_RE = re.compile(r"[A-Za-z0-9+/]*={0,2}")
_URLSAFE_RE = re.compile(r"[A-Za-z0-9_-]*={0,2}")


# ---------- pre-authentication encoding ----------

def pae(payload_type: str, payload: bytes) -> bytes:
    """DSSEv1 PAE: "DSSEv1" SP LEN(type) SP type SP LEN(body) SP body.

    LEN is the ASCII decimal BYTE length, with no leading zeros.
    """
    if not isinstance(payload_type, str):
        raise TypeError("payload_type must be a string")
    if not isinstance(payload, (bytes, bytearray)):
        raise TypeError("payload must be bytes")
    try:
        type_bytes = payload_type.encode("utf-8")
    except UnicodeEncodeError:
        raise DSSEError("payload type is not valid Unicode") from None
    body = bytes(payload)
    return b"".join(
        (
            b"DSSEv1 ",
            str(len(type_bytes)).encode("ascii"),
            b" ",
            type_bytes,
            b" ",
            str(len(body)).encode("ascii"),
            b" ",
            body,
        )
    )


# ---------- strict base64 ----------

def b64_encode(data: bytes) -> str:
    """Standard, padded base64 (what producers emit)."""
    return base64.b64encode(data).decode("ascii")


def b64_decode(text: Any) -> bytes:
    """Strict decode of standard OR URL-safe padded base64."""
    if not isinstance(text, str):
        raise DSSEError("base64 value must be a string")
    if len(text) % 4 != 0:
        raise DSSEError("base64 length must be a multiple of 4")
    for pattern, altchars in ((_STANDARD_RE, None), (_URLSAFE_RE, b"-_")):
        if pattern.fullmatch(text):
            try:
                raw = base64.b64decode(text, altchars=altchars, validate=True)
            except ValueError:
                raise DSSEError("invalid base64") from None
            if base64.b64encode(raw, altchars=altchars).decode("ascii") != text:
                raise DSSEError("non-canonical base64")
            return raw
    raise DSSEError("invalid base64 alphabet")


# ---------- envelope model ----------

@dataclass(frozen=True)
class Signature:
    sig: bytes
    keyid: str | None = None


@dataclass(frozen=True)
class Envelope:
    payload_type: str
    payload: bytes
    signatures: tuple[Signature, ...]


@dataclass(frozen=True)
class Verified:
    payload: bytes
    payload_type: str
    keyid: str


def parse_envelope(source: bytes | str | Mapping[str, Any]) -> Envelope:
    """Parse and validate a DSSE JSON envelope. Does NOT verify signatures."""
    if isinstance(source, (bytes, bytearray, str)):
        try:
            obj = loads_strict(source)
        except StrictJSONError as exc:
            raise DSSEError(f"envelope is not acceptable JSON: {exc}") from None
    else:
        obj = source
    if not isinstance(obj, Mapping):
        raise DSSEError("envelope must be a JSON object")

    payload_text = obj.get("payload")
    payload_type = obj.get("payloadType")
    signatures = obj.get("signatures")

    if not isinstance(payload_type, str) or not payload_type:
        raise DSSEError("payloadType must be a non-empty string")
    if not isinstance(signatures, list) or not signatures:
        raise DSSEError("signatures must be a non-empty list")

    payload = b64_decode(payload_text)

    parsed = []
    for entry in signatures:
        if not isinstance(entry, Mapping):
            raise DSSEError("each signature must be an object")
        keyid = entry.get("keyid")
        if keyid is not None and not isinstance(keyid, str):
            raise DSSEError("keyid must be a string when present")
        parsed.append(Signature(sig=b64_decode(entry.get("sig")), keyid=keyid))

    return Envelope(payload_type, payload, tuple(parsed))


# ---------- sign / verify ----------

def sign(payload: bytes, payload_type: str, private_key: Ed25519PrivateKey) -> dict:
    """Sign `payload` and return a DSSE envelope as a JSON-ready dict.

    The signature's keyid is the signer's RFC 7638 key thumbprint.
    """
    signature = private_key.sign(pae(payload_type, payload))
    return {
        "payload": b64_encode(payload),
        "payloadType": payload_type,
        "signatures": [
            {
                "keyid": key_id(private_key.public_key()),
                "sig": b64_encode(signature),
            }
        ],
    }


def verify(
    envelope: Envelope | bytes | str | Mapping[str, Any],
    trusted_keys: Mapping[str, Ed25519PublicKey],
    *,
    payload_type: str,
) -> Verified:
    """Verify an envelope against trusted keys (key id -> public key).

    Succeeds if at least one signature verifies under a trusted key.
    The payload is returned only after a signature has verified; the caller
    must parse it afterwards, never before.
    """
    env = envelope if isinstance(envelope, Envelope) else parse_envelope(envelope)
    if env.payload_type != payload_type:
        raise VerificationError(
            f"unexpected payload type {env.payload_type!r}, expected {payload_type!r}"
        )
    message = pae(env.payload_type, env.payload)

    for signature in env.signatures:
        if signature.keyid is None:
            candidates = list(trusted_keys.items())
        elif signature.keyid in trusted_keys:
            candidates = [(signature.keyid, trusted_keys[signature.keyid])]
        else:
            continue  # signed by a key we do not trust
        for kid, public_key in candidates:
            try:
                public_key.verify(signature.sig, message)
            except InvalidSignature:
                continue
            return Verified(env.payload, env.payload_type, kid)

    raise VerificationError("no valid signature from a trusted key")
