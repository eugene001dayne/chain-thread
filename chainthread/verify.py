"""Verify an attestation, a chain or a bundle, offline.

    python -m chainthread.verify BUNDLE.json --key server-keys.json

It reads the file, trusts ONLY the public keys you name with --key, and prints
the result as JSON. It makes no network connection and never starts or asks the
server. Only the standard library and `cryptography` are used.

Exit codes: 0 verified, 1 did not verify, 2 usage error or unreadable input.

Why --key is required: a bundle carries the server's public keys, but anyone who
forges a bundle can include their own, so keys inside it prove nothing. Get the
key from somewhere you trust (for example the server's
/.well-known/chainthread-keys, fetched over a channel you trust) and pass it.

Why a checkpoint matters: a chain can be verified record by record, but only a
checkpoint (a signed chain head) you saved earlier, outside the server, shows
that nothing was cut off the end or rewritten (docs/proofs.md). Pass it with
--checkpoint, or its bare head with --pinned-head.
"""

from __future__ import annotations

import argparse
import json
import sys
from typing import Any, Sequence, TextIO

from .attest.bundle import InputError, verify_request
from .attest.keys import InvalidKeyError, key_id, public_key_from_jwk
from .attest.strict_json import StrictJSONError, loads_strict

__all__ = ["main"]

MAX_FILE_BYTES = 64 * 1024 * 1024


class _InputProblem(Exception):
    """A file could not be read or understood (exit code 2)."""


def _clean(text: Any, limit: int = 300) -> str:
    """Printable text for the terminal. Messages can quote signed data, so
    control characters (such as terminal escape codes) are never echoed."""
    out = "".join(ch if ch.isprintable() else "?" for ch in str(text))
    return out if len(out) <= limit else out[: limit - 3] + "..."


def _read_json(path: str, what: str, stdin: TextIO | None = None) -> Any:
    try:
        if path == "-":
            stream = (stdin or sys.stdin).buffer
            data = stream.read(MAX_FILE_BYTES + 1)
        else:
            with open(path, "rb") as handle:
                data = handle.read(MAX_FILE_BYTES + 1)
    except OSError as exc:
        raise _InputProblem(f"cannot read {what} {path!r}: {exc.strerror or exc}") from None
    if len(data) > MAX_FILE_BYTES:
        raise _InputProblem(f"{what} {path!r} is larger than {MAX_FILE_BYTES // (1024 * 1024)} MiB")
    try:
        value = loads_strict(data)
    except StrictJSONError as exc:
        hint = ""
        if data.startswith((b"\xef\xbb\xbf", b"\xff\xfe", b"\xfe\xff")):
            hint = " (the file starts with a byte order mark: save it as UTF-8 without BOM)"
        raise _InputProblem(f"{what} {path!r} is not acceptable JSON: {_clean(exc)}{hint}") from None
    _refuse_error_reply(value, path, what)
    return value


def _refuse_error_reply(value: Any, path: str, what: str) -> None:
    """A file saved from a failed request holds the server's error, not data.
    Say what the server answered instead of "not a bundle"."""
    if not (isinstance(value, dict) and set(value) == {"error"}):
        return
    error = value["error"]
    if not (isinstance(error, dict) and "code" in error and "message" in error):
        return
    advice = " Fetch it again with a valid API key." if error["code"] == "unauthorized" else ""
    raise _InputProblem(
        f"{what} {path!r} holds an error reply from the server, not the data: "
        f"{_clean(error['code'])}: {_clean(error['message'])}.{advice}"
    )


def _jwks(value: Any, path: str) -> list:
    """Accept one JWK, a JWK set ({"keys": [...]}) or a list of JWKs."""
    if isinstance(value, dict) and isinstance(value.get("keys"), list):
        return value["keys"]
    if isinstance(value, dict) and "kty" in value:
        return [value]
    if isinstance(value, list):
        return value
    raise _InputProblem(f"key file {path!r} must hold a public JWK, a JWK set or a list of JWKs")


def _unwrap(value: Any, name: str) -> Any:
    """A saved /head response is {"head": ..., "checkpoint": ...}; take the part asked for."""
    if isinstance(value, dict) and name in value:
        return value[name]
    return value


def _bundle_key_ids(bundle: Any) -> list[str]:
    ids = []
    for jwk in bundle.get("keys", []) if isinstance(bundle, dict) and isinstance(bundle.get("keys"), list) else []:
        try:
            ids.append(key_id(public_key_from_jwk(jwk)))
        except (InvalidKeyError, TypeError, ValueError):
            continue
    return ids


def _mode(document: Any) -> str:
    if isinstance(document, list):
        return "chain"
    if isinstance(document, dict) and "bundle_version" in document:
        return "bundle"
    if isinstance(document, dict) and "payloadType" in document and "signatures" in document:
        return "envelope"
    raise _InputProblem("the file is not a bundle, a list of attestations or a single attestation")


def _completeness(mode: str, document: Any, external: bool) -> dict:
    if external:
        return {"basis": "external", "note": "Checked against a checkpoint or head you supplied, so a chain "
                "cut short or rewritten before that point would be caught."}
    if mode == "bundle" and isinstance(document, dict) and document.get("checkpoint") is not None:
        return {"basis": "bundle", "note": "Checked only against the checkpoint inside the bundle. Whoever made "
                "the bundle could have cut the chain and signed a new checkpoint, so this does not prove the chain "
                "is complete. Save a checkpoint outside the server and pass it with --checkpoint."}
    if mode == "envelope":
        return {"basis": "none", "note": "A single attestation says nothing about the rest of its chain."}
    return {"basis": "none", "note": "No checkpoint was available, so completeness was not checked."}


def _summary(result: dict) -> str:
    if result["ok"]:
        if result["mode"] == "envelope":
            record = result["record"]
            return f"VERIFIED: attestation {record['seq']} of chain {_clean(record['chain_id'])}, signed by a trusted key"
        head = result["head"]
        return (f"VERIFIED: {result['verified']} record(s) of chain {_clean(head['chain_id'])}, "
                f"head at sequence {head['seq']}")
    error = result["error"]
    where = "" if error.get("index") is None else f"record {error['index'] + 1}: "
    return f"NOT VERIFIED: {where}{_clean(error['code'])}: {_clean(error['message'])}"


def _parser(prog: str) -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog=prog,
        description="Verify a ChainThread bundle, chain or attestation offline, trusting only the keys you give.",
        allow_abbrev=False,
    )
    parser.add_argument("file", help="the bundle, list of attestations or single attestation (JSON); - for stdin")
    parser.add_argument("--key", action="append", dest="keys", default=[], metavar="FILE",
                        help="a public key you trust: a JWK, a JWK set or a list of JWKs (repeatable, required)")
    parser.add_argument("--checkpoint", metavar="FILE",
                        help="a signed checkpoint you saved earlier (the envelope, or a saved /head response)")
    parser.add_argument("--pinned-head", metavar="FILE", dest="pinned_head",
                        help='an unsigned head you recorded: {"chain_id", "seq", "record_hash"}')
    parser.add_argument("--chain-id", metavar="ID", dest="chain_id", help="the chain id you expect")
    return parser


def main(argv: Sequence[str] | None = None, *, stdin: TextIO | None = None,
         out: TextIO | None = None, err: TextIO | None = None, prog: str = "python -m chainthread.verify") -> int:
    out = sys.stdout if out is None else out
    err = sys.stderr if err is None else err
    args = _parser(prog).parse_args(argv)
    try:
        if not args.keys:
            raise _InputProblem("at least one --key is required: say which public key you trust "
                                "(keys inside the bundle are never trusted automatically)")
        if args.checkpoint and args.pinned_head:
            raise _InputProblem("give --checkpoint or --pinned-head, not both")
        document = _read_json(args.file, "input", stdin)
        mode = _mode(document)
        request: dict[str, Any] = {mode: document}
        trusted: list = []
        for path in args.keys:
            trusted.extend(_jwks(_read_json(path, "key file"), path))
        request["trusted_keys"] = trusted
        if args.checkpoint:
            request["checkpoint"] = _unwrap(_read_json(args.checkpoint, "checkpoint file"), "checkpoint")
        if args.pinned_head:
            request["pinned_head"] = _unwrap(_read_json(args.pinned_head, "pinned head file"), "head")
        if args.chain_id:
            request["chain_id"] = args.chain_id
        result = verify_request(request, {})
    except _InputProblem as exc:
        err.write(f"chainthread-verify: {_clean(exc, 600)}\n")
        return 2
    except InputError as exc:
        err.write(f"chainthread-verify: {_clean(exc.message, 600)}\n")
        return 2

    result["completeness"] = _completeness(mode, document, bool(args.checkpoint or args.pinned_head))
    if mode == "bundle":
        result["bundle_key_ids"] = _bundle_key_ids(document)
    out.write(json.dumps(result, indent=2) + "\n")
    err.write(_summary(result) + "\n")
    if result["ok"] and result["completeness"]["basis"] != "external" and mode != "envelope":
        err.write("NOTE: " + result["completeness"]["note"] + "\n")
    return 0 if result["ok"] else 1


if __name__ == "__main__":
    sys.exit(main())
