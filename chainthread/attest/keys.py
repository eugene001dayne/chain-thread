"""Ed25519 signing keys for ChainThread attestations.

Responsibilities:
  * generate an Ed25519 key pair and keep the private key on local disk
  * derive a stable key id (the RFC 7638 JWK thumbprint of the public key)
  * express the public key as a JWK (RFC 8037) so any verifier can use it

This module NEVER overwrites or regenerates an existing key file. Silently
replacing a key would make every earlier attestation unverifiable.

Requires the `cryptography` package.
"""

from __future__ import annotations

import base64
import binascii
import os
import re
import stat
from pathlib import Path
from typing import Any

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)

from .canonical import canonicalize, sha256_hex

__all__ = [
    "InvalidKeyError",
    "KeyFileError",
    "b64url_decode",
    "b64url_encode",
    "data_dir",
    "generate_private_key",
    "key_id",
    "load_or_create_private_key",
    "public_jwk",
    "public_key_from_jwk",
]

_B64URL_RE = re.compile(r"^[A-Za-z0-9_-]*$")


class InvalidKeyError(ValueError):
    """A key or JWK is malformed."""


class KeyFileError(RuntimeError):
    """The private key file is unreadable, malformed, or unsafe to use."""


# ---------- base64url (no padding), strict ----------

def b64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def b64url_decode(text: str) -> bytes:
    """Decode unpadded base64url. Rejects padding, bad characters and
    non-canonical encodings (so one byte string has one text form)."""
    if not isinstance(text, str) or not _B64URL_RE.match(text):
        raise InvalidKeyError("invalid base64url text")
    padded = text + "=" * (-len(text) % 4)
    try:
        raw = base64.urlsafe_b64decode(padded)
    except (binascii.Error, ValueError):
        raise InvalidKeyError("invalid base64url text") from None
    if b64url_encode(raw) != text:
        raise InvalidKeyError("non-canonical base64url text")
    return raw


# ---------- public key representations ----------

def _raw_public_bytes(public_key: Ed25519PublicKey) -> bytes:
    return public_key.public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )


def public_jwk(public_key: Ed25519PublicKey) -> dict[str, str]:
    """The public key as a JWK (RFC 8037)."""
    return {
        "kty": "OKP",
        "crv": "Ed25519",
        "x": b64url_encode(_raw_public_bytes(public_key)),
    }


def public_key_from_jwk(jwk: dict[str, Any]) -> Ed25519PublicKey:
    """Parse an Ed25519 public JWK. Extra members (kid, use, ...) are ignored."""
    if not isinstance(jwk, dict):
        raise InvalidKeyError("JWK must be an object")
    if jwk.get("kty") != "OKP" or jwk.get("crv") != "Ed25519":
        raise InvalidKeyError("JWK must have kty=OKP and crv=Ed25519")
    raw = b64url_decode(jwk.get("x"))
    if len(raw) != 32:
        raise InvalidKeyError("Ed25519 public key must be 32 bytes")
    return Ed25519PublicKey.from_public_bytes(raw)


def key_id(public_key: Ed25519PublicKey) -> str:
    """RFC 7638 JWK thumbprint (SHA-256, base64url) of the public key.

    The thumbprint input is the JWK with only its required members, in
    canonical form. ChainThread's canonical JSON produces exactly that.
    """
    digest_hex = sha256_hex(canonicalize(public_jwk(public_key)))
    return b64url_encode(bytes.fromhex(digest_hex))


# ---------- private key storage ----------

def generate_private_key() -> Ed25519PrivateKey:
    return Ed25519PrivateKey.generate()


def data_dir() -> Path:
    """Where ChainThread keeps local state: $CHAINTHREAD_HOME or ~/.chainthread."""
    override = os.environ.get("CHAINTHREAD_HOME")
    return Path(override) if override else Path.home() / ".chainthread"


def load_or_create_private_key(path: Path | str | None = None) -> Ed25519PrivateKey:
    """Load the private key at `path`, creating it only if it does not exist.

    An existing file that cannot be parsed is an error. It is never replaced.
    """
    key_path = Path(path) if path is not None else data_dir() / "signing_key.pem"
    if key_path.exists():
        return _load(key_path)

    key_path.parent.mkdir(parents=True, exist_ok=True)
    private_key = generate_private_key()
    pem = private_key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )
    try:
        # O_EXCL: fail instead of overwriting if the file appears meanwhile.
        fd = os.open(
            key_path,
            os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0),
            0o600,
        )
    except FileExistsError:
        return _load(key_path)
    with os.fdopen(fd, "wb") as handle:
        handle.write(pem)
        handle.flush()
        os.fsync(handle.fileno())
    return private_key


def _load(key_path: Path) -> Ed25519PrivateKey:
    if os.name != "nt":
        mode = stat.S_IMODE(key_path.stat().st_mode)
        if mode & 0o077:
            raise KeyFileError(
                f"{key_path} is accessible by other users (mode {oct(mode)}); "
                "run: chmod 600 on it"
            )
    try:
        data = key_path.read_bytes()
        key = serialization.load_pem_private_key(data, password=None)
    except (OSError, ValueError, TypeError) as exc:
        raise KeyFileError(f"cannot read private key at {key_path}: {exc}") from None
    if not isinstance(key, Ed25519PrivateKey):
        raise KeyFileError(f"{key_path} is not an Ed25519 private key")
    return key