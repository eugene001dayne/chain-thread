import os

import pytest
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from chainthread.attest.keys import (
    InvalidKeyError,
    KeyFileError,
    b64url_decode,
    b64url_encode,
    data_dir,
    generate_private_key,
    key_id,
    load_or_create_private_key,
    public_jwk,
    public_key_from_jwk,
)

posix_only = pytest.mark.skipif(os.name == "nt", reason="POSIX permission bits")


# ---------- known-answer tests from the RFCs ----------

def test_rfc8032_test_vector_1():
    # RFC 8032 section 7.1, TEST 1 (empty message)
    seed = bytes.fromhex(
        "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60"
    )
    key = Ed25519PrivateKey.from_private_bytes(seed)
    assert public_jwk(key.public_key())["x"] == b64url_encode(
        bytes.fromhex(
            "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a"
        )
    )
    assert key.sign(b"") == bytes.fromhex(
        "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e065224901555f"
        "b8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b"
    )


def test_rfc8037_jwk_thumbprint_vector():
    # RFC 8037 appendix A.3
    jwk = {"kty": "OKP", "crv": "Ed25519",
           "x": "11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo"}
    public_key = public_key_from_jwk(jwk)
    assert key_id(public_key) == "kPrK_qmxVWaYVA9wwBF6Iuo3vVzz7TxHCTwXBygrS4k"


# ---------- sign / verify behaviour ----------

def test_sign_and_verify_roundtrip():
    key = generate_private_key()
    sig = key.sign(b"message")
    key.public_key().verify(sig, b"message")
    with pytest.raises(InvalidSignature):
        key.public_key().verify(sig, b"messagE")


def test_wrong_key_does_not_verify():
    sig = generate_private_key().sign(b"m")
    with pytest.raises(InvalidSignature):
        generate_private_key().public_key().verify(sig, b"m")


# ---------- key ids and JWKs ----------

def test_key_id_is_stable_and_unique():
    a, b = generate_private_key(), generate_private_key()
    assert key_id(a.public_key()) == key_id(a.public_key())
    assert key_id(a.public_key()) != key_id(b.public_key())


def test_jwk_roundtrip():
    key = generate_private_key().public_key()
    again = public_key_from_jwk(public_jwk(key))
    assert key_id(again) == key_id(key)


def test_jwk_extra_members_are_ignored():
    jwk = dict(public_jwk(generate_private_key().public_key()), kid="x", use="sig")
    public_key_from_jwk(jwk)


@pytest.mark.parametrize(
    "bad",
    [
        None,
        {},
        {"kty": "RSA", "crv": "Ed25519", "x": "AA"},
        {"kty": "OKP", "crv": "X25519", "x": "AA"},
        {"kty": "OKP", "crv": "Ed25519"},
        {"kty": "OKP", "crv": "Ed25519", "x": "AAAA"},  # too short
    ],
)
def test_bad_jwks_are_rejected(bad):
    with pytest.raises(InvalidKeyError):
        public_key_from_jwk(bad)


# ---------- base64url strictness ----------

def test_b64url_roundtrip():
    for raw in (b"", b"a", b"ab", b"abc", bytes(range(256))):
        assert b64url_decode(b64url_encode(raw)) == raw


@pytest.mark.parametrize("bad", ["ab=", "a+b/", "a b", "A", "QQ==", "QR"])
def test_b64url_rejects_bad_input(bad):
    # "QR" is non-canonical: it decodes to b"A" but "QQ" is the canonical form
    with pytest.raises(InvalidKeyError):
        b64url_decode(bad)


# ---------- key file handling ----------

def test_create_then_load_returns_same_key(tmp_path):
    path = tmp_path / "keys" / "signing_key.pem"
    first = load_or_create_private_key(path)
    second = load_or_create_private_key(path)
    assert key_id(first.public_key()) == key_id(second.public_key())
    assert path.read_bytes().startswith(b"-----BEGIN PRIVATE KEY-----")


@posix_only
def test_new_key_file_is_private(tmp_path):
    path = tmp_path / "signing_key.pem"
    load_or_create_private_key(path)
    assert (path.stat().st_mode & 0o777) == 0o600


@posix_only
def test_key_file_readable_by_others_is_refused(tmp_path):
    path = tmp_path / "signing_key.pem"
    load_or_create_private_key(path)
    path.chmod(0o644)
    with pytest.raises(KeyFileError):
        load_or_create_private_key(path)


def test_corrupt_key_file_is_never_replaced(tmp_path):
    path = tmp_path / "signing_key.pem"
    path.write_bytes(b"not a key")
    if os.name != "nt":
        path.chmod(0o600)
    with pytest.raises(KeyFileError):
        load_or_create_private_key(path)
    assert path.read_bytes() == b"not a key"


def test_wrong_key_type_is_refused(tmp_path):
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import ec

    path = tmp_path / "signing_key.pem"
    ec_key = ec.generate_private_key(ec.SECP256R1())
    path.write_bytes(
        ec_key.private_bytes(
            serialization.Encoding.PEM,
            serialization.PrivateFormat.PKCS8,
            serialization.NoEncryption(),
        )
    )
    if os.name != "nt":
        path.chmod(0o600)
    with pytest.raises(KeyFileError):
        load_or_create_private_key(path)


def test_data_dir_honours_environment(monkeypatch, tmp_path):
    monkeypatch.setenv("CHAINTHREAD_HOME", str(tmp_path))
    assert data_dir() == tmp_path
    monkeypatch.delenv("CHAINTHREAD_HOME")
    assert data_dir().name == ".chainthread"