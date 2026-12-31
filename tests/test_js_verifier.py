"""The JavaScript verifier must give the same answers as the Python one (V7).

Both run on the same files. They must agree on the exit code and on the whole
JSON result except the wording of error messages. Many inputs are malformed
records signed with the TRUSTED key, so that the signature check cannot hide a
difference in how the two parse what was signed.
"""

import base64
import copy
import hashlib
import io
import json
import os
import random
import re
import shutil
import subprocess
from pathlib import Path
from unittest import mock

import pytest

from chainthread import verify as verify_module
from chainthread.attest import dsse
from chainthread.attest.canonical import CanonicalizationError, canonicalize
from chainthread.attest.keys import generate_private_key, key_id, public_jwk
from chainthread.attest.store import Store
from chainthread.server.service import Service
from chainthread.verify import main as python_main

ROOT = Path(__file__).resolve().parent.parent
NODE = shutil.which("node")
TYPE = "application/vnd.in-toto+json"

if NODE is None and not os.environ.get("CI"):
    pytestmark = pytest.mark.skip(reason="Node.js is not installed")


JUNK = [
    None, True, False, 0, -1, 1, 2, 3, 2**53 - 1, 2**53, "", "x", "1", "pass", "fail", "PASS", [], [1], {}, {"a": 1},
    "a" * 64, "A" * 64, "a" * 63, "a" * 128, "a" * 129, "a" * 256, "a" * 257, "\U0001F600" * 256, "\U0001F600" * 257,
    "with\nnewline", "nul\x00", "del\x7f", "caf\u00e9", "\u2028", "lone\ud800", "-leading", "a.b_c-1",
    "2024-02-29T23:59:59.999Z", "2026-02-29T00:00:00.000Z", "2026-13-01T00:00:00.000Z", "0000-01-01T00:00:00.000Z",
    "2026-01-01T24:00:00.000Z", "2026-01-01T00:00:60.000Z", "2026-01-01T00:00:00.000+00:00",
    "2026-01-01T00:00:00.000Z\n", "\u0662\u0660\u0662\u0666-01-01T00:00:00.000Z",
    "urn:chainthread:envelope:", "urn:chainthread:envelope:ok", "urn:chainthread:chain:ok",
    "application/vnd.in-toto+json", "__proto__", "constructor",
]


def as_bytes(value):
    """Canonical bytes when the value allows it, otherwise the closest plain JSON."""
    try:
        return canonicalize(value)
    except CanonicalizationError:
        return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode()


def paths_of(value, prefix=()):
    if isinstance(value, dict):
        for name, item in value.items():
            yield prefix + (name,)
            yield from paths_of(item, prefix + (name,))
    elif isinstance(value, list):
        for index, item in enumerate(value):
            yield prefix + (index,)
            yield from paths_of(item, prefix + (index,))


def changed(document, path, action, new=None):
    out = copy.deepcopy(document)
    target = out
    for step in path[:-1]:
        target = target[step]
    if action == "delete":
        del target[path[-1]]
    else:
        target[path[-1]] = new
    return out


def statement_mutations(statement):
    for path in paths_of(statement):
        yield changed(statement, path, "delete")
        for junk in JUNK:
            yield changed(statement, path, "set", junk)
    for path in [()] + [p for p in paths_of(statement)]:
        target = statement
        for step in path:
            target = target[step]
        if isinstance(target, dict):
            for name in ("extra", "__proto__", "name", "version"):
                if name not in target:
                    out = copy.deepcopy(statement)
                    node = out
                    for step in path:
                        node = node[step]
                    node[name] = "x"
                    yield out


def byte_mutations(data, rng, count):
    alphabet = b'{}[]",:0123456789.-+eE \\/u abcdefxyz\x00\x01\xc3\xa9\xef\xbb\xbf\xff'
    for _ in range(count):
        out = bytearray(data)
        for _ in range(rng.choice((1, 1, 1, 2, 3))):
            spot = rng.randrange(len(out))
            kind = rng.randrange(4)
            if kind == 0:
                out[spot] = rng.choice(alphabet)
            elif kind == 1:
                out.insert(spot, rng.choice(alphabet))
            elif kind == 2:
                del out[spot]
            else:
                out[spot:spot] = out[spot:spot + rng.randrange(1, 12)]
        yield bytes(out)


def build_corpus(folder):
    """Returns ([(category, label, argv)], {file name: bytes}).

    The inputs are kept in memory and served to both verifiers as files, so the
    test does not write thousands of small files (slow on Windows)."""
    rng = random.Random(20261230)
    key, stranger = generate_private_key(), generate_private_key()
    svc = Service(Store(folder / "ct.db"), key, version="0.11.0-test")
    chain_id = svc.create_chain({"name": "demo"})["chain_id"]
    for number in range(4):
        svc.create_envelope(json.dumps({
            "chain_id": chain_id, "sender_id": "a", "sender_role": "r", "receiver_id": "b", "receiver_role": "s",
            "summary": "x", "payload": {"n": number},
            "contract": {"required_fields": ["n"] if number != 2 else ["absent"]},
        }).encode())
    bundle = svc.proofs.bundle(chain_id)
    head = svc.proofs.head(chain_id)
    records = bundle["attestations"]
    statements = [json.loads(base64.b64decode(r["payload"])) for r in records]
    checkpoint_statement = json.loads(base64.b64decode(head["checkpoint"]["payload"]))

    cases, files = [], {}

    def put(content):
        name = f"mem-{len(files)}.json"
        files[name] = content if isinstance(content, bytes) else json.dumps(content).encode()
        return name

    keys = put({"keys": [public_jwk(key.public_key())]})

    def case(category, label, document, *extra, key_file=None):
        cases.append((category, label, [put(document), "--key", key_file or keys, *extra]))

    def sign(payload, signer=key, payload_type=TYPE):
        return dsse.sign(payload, payload_type, signer)

    def rechain(edited, start):
        """Re-sign records from `start`, keeping each prev pointing at the one before."""
        out = copy.deepcopy(records)
        previous = canonicalize(statements[start - 1]) if start else None
        for index in range(start, len(statements)):
            statement = copy.deepcopy(edited.get(index, statements[index]))
            if index not in edited and previous is not None:
                statement["predicate"]["prev"] = hashlib.sha256(previous).hexdigest()
            previous = as_bytes(statement)
            out[index] = sign(previous)
        return out

    pin = head["head"]

    # --- good inputs
    case("good", "bundle", bundle)
    case("good", "chain", records)
    case("good", "envelope", records[2])
    case("good", "bundle+checkpoint", bundle, "--checkpoint", put(head))
    case("good", "bundle+bare checkpoint", bundle, "--checkpoint", put(head["checkpoint"]))
    case("good", "bundle+pin", bundle, "--pinned-head", put(pin))
    case("good", "bundle+chain id", bundle, "--chain-id", chain_id)
    case("good", "no checkpoint", dict(bundle, checkpoint=None))
    case("good", "chain of strings", [json.dumps(r) for r in records])
    vectors = json.loads((ROOT / "tests" / "vectors" / "attestation-v1.json").read_text(encoding="utf-8"))
    case("good", "golden vectors", [r["envelope"] for r in vectors["records"]], key_file=put(vectors["key"]["publicJwk"]))

    # --- unsigned packaging
    def edit(label, change, base=bundle):
        document = copy.deepcopy(base)
        change(document)
        case("packaging", label, document)

    first = records[0]
    for index in (0, 1, 3):
        for field, values in (
            ("payload", [None, 5, "", "AAAA", "A", "====", "AB==", first["payload"].rstrip("="),
                         first["payload"].replace("+", "-").replace("/", "_"), first["payload"] + "\n",
                         " " + first["payload"], records[index]["payload"][:-4],
                         records[index]["payload"].replace("+", "-").replace("/", "_")]),
            ("payloadType", [None, "", 5, "text/plain", TYPE + " ", "lone\ud800"]),
            ("signatures", [None, [], {}, "x", [5], [{}], [{"sig": 5}], [{"sig": ""}], [{"sig": "AAAA"}]]),
        ):
            for value in values:
                edit(f"{index}.{field}={value!r:.40}", lambda d: d["attestations"][index].__setitem__(field, value))
        good = records[index]["signatures"][0]
        for label, signatures in (
            ("no keyid", [{"sig": good["sig"]}]), ("null keyid", [{"sig": good["sig"], "keyid": None}]),
            ("number keyid", [{"sig": good["sig"], "keyid": 5}]), ("other keyid", [{"sig": good["sig"], "keyid": "x" * 43}]),
            ("bad then good", [{"sig": "AAAA", "keyid": good["keyid"]}, good]),
            ("good then junk", [good, {"sig": "AAAA"}]), ("extra member", [dict(good, other=1)]),
            ("wrong signature", [dict(good, sig=records[(index + 1) % 4]["signatures"][0]["sig"])]),
        ):
            edit(f"{index}.{label}", lambda d: d["attestations"][index].__setitem__("signatures", signatures))
        edit(f"{index}.extra envelope field", lambda d: d["attestations"][index].__setitem__("more", 1))
        for item in (5, "x", "{}", None, [], {}, True):
            edit(f"{index}.item={item!r}", lambda d: d["attestations"].__setitem__(index, item))
        edit(f"{index}.deleted", lambda d: d["attestations"].pop(index))
        edit(f"{index}.duplicated", lambda d: d["attestations"].insert(index, d["attestations"][index]))
    edit("swapped", lambda d: d["attestations"].reverse())
    edit("emptied", lambda d: d.__setitem__("attestations", []))
    edit("emptied, no checkpoint", lambda d: d.update(attestations=[], checkpoint=None))

    # --- the bundle's own shape
    for field, values in (
        ("bundle_version", [True, False, 0, 2, "1", None]), ("chain_id", [None, 5, "", "other", [chain_id]]),
        ("attestations", [None, {}, "x"]), ("checkpoint", [5, "x", {}, [], records[0]]),
        ("keys", [None, 5, "x", [5], [{"kty": "RSA"}], []]), ("created_at", [None, 5]),
    ):
        for value in values:
            case("bundle shape", f"{field}={value!r:.30}", dict(bundle, **{field: value}))
        case("bundle shape", f"no {field}", {k: v for k, v in bundle.items() if k != field})
    case("bundle shape", "extra", dict(bundle, extra=1))
    case("bundle shape", "__proto__", dict(bundle, **{"__proto__": 1}))

    # --- signed records that break the format rules
    for number, statement in enumerate(statement_mutations(statements[1])):
        case("signed statement", f"#{number}", sign(as_bytes(statement)))
    for number, statement in enumerate(statement_mutations(statements[0])):
        if number % 9 == 0:
            case("signed statement", f"first#{number}", sign(as_bytes(statement)))
    text = canonicalize(statements[1])
    for label, payload in (
        ("duplicate key", text.replace(b'"seq":2', b'"seq":2,"seq":2')), ("bom", b"\xef\xbb\xbf" + text),
        ("leading space", b" " + text), ("trailing space", text + b" "), ("trailing data", text + b"{}"),
        ("negative zero", text.replace(b'"violationCount":0', b'"violationCount":-0')),
        ("float", text.replace(b'"seq":2', b'"seq":2.0')), ("exponent", text.replace(b'"seq":2', b'"seq":2e0')),
        ("leading zero", text.replace(b'"seq":2', b'"seq":02')), ("huge", text.replace(b'"seq":2', b'"seq":' + b"9" * 40)),
        ("nan", text.replace(b'"seq":2', b'"seq":NaN')), ("infinity", text.replace(b'"seq":2', b'"seq":-Infinity')),
        ("escaped slash", text.replace(b"/", b"\\/", 1)), ("escaped letter", text.replace(b"chainthread", b"\\u0063hainthread", 1)),
        ("bad utf-8", text.replace(b"chainthread", b"chain\xffhread", 1)), ("surrogate bytes", text.replace(b"chainthread", b"\xed\xa0\x80", 1)),
        ("truncated", text[:-1]), ("empty", b""), ("array", b"[]"), ("string", b'"x"'), ("deep", b"[" * 2000 + b"]" * 2000),
    ):
        case("signed bytes", label, sign(payload))
    for number, payload in enumerate(byte_mutations(text, rng, 350)):
        case("signed bytes", f"random#{number}", sign(payload))
    case("signed bytes", "wrong type", sign(text, payload_type="text/plain"))
    case("signed bytes", "stranger signs", sign(text, stranger))
    lied = copy.deepcopy(statements[1])
    lied["predicate"]["kid"] = key_id(stranger.public_key())
    case("signed bytes", "kid of another key", sign(as_bytes(lied)))
    case("signed bytes", "kid of another key, both trusted", sign(as_bytes(lied)),
         key_file=put([public_jwk(key.public_key()), public_jwk(stranger.public_key())]))

    # --- chain rules, with every record validly signed
    for label, index, path, value in (
        ("seq gap", 2, ("predicate", "seq"), 9), ("seq repeat", 2, ("predicate", "seq"), 2),
        ("wrong prev", 2, ("predicate", "prev"), "0" * 64), ("other chain", 2, ("predicate", "chainId"), "other"),
        ("first is not 1", 0, ("predicate", "seq"), 2), ("result flipped", 3, ("predicate", "evaluation", "violationCount"), 5),
    ):
        edited = changed(statements[index], path, "set", value)
        if label == "first is not 1":
            edited["predicate"]["prev"] = "0" * 64
        case("chain rules", label, rechain({index: edited}, index))
    case("chain rules", "rewritten history", dict(bundle, checkpoint=None, attestations=rechain(
        {1: changed(statements[1], ("predicate", "issuedAt"), "set", "2020-01-01T00:00:00.000Z")}, 1)),
        "--checkpoint", put(head))
    case("chain rules", "starts at 2", records[1:])

    # --- pinned heads
    for label, value in (
        ("hash", dict(pin, record_hash="0" * 64)), ("too new", dict(pin, seq=99)), ("older", dict(pin, seq=2)),
        ("older right", dict(pin, seq=2, record_hash=dsse_hash(statements[1]))), ("zero", dict(pin, seq=0)),
        ("bool", dict(pin, seq=True)), ("string seq", dict(pin, seq="4")), ("extra", dict(pin, x=1)),
        ("other chain", dict(pin, chain_id="other")), ("upper", dict(pin, record_hash=pin["record_hash"].upper())),
        ("missing", {"seq": 4}), ("not an object", 5),
    ):
        case("pins", label, bundle, "--pinned-head", put(value))
    case("pins", "cut chain", dict(bundle, attestations=records[:2], checkpoint=None), "--checkpoint", put(head))
    case("pins", "empty chain with pin", [], "--pinned-head", put(pin))
    case("pins", "both", bundle, "--pinned-head", put(pin), "--checkpoint", put(head))
    case("pins", "on an envelope", records[0], "--checkpoint", put(head))

    # --- signed checkpoints that break the rules
    for number, statement in enumerate(statement_mutations(checkpoint_statement)):
        if number % 3 == 0:
            case("checkpoint", f"#{number}", bundle, "--checkpoint", put(sign(as_bytes(statement))))
    case("checkpoint", "inside the bundle, forged", dict(bundle, checkpoint=sign(canonicalize(checkpoint_statement), stranger)))
    case("checkpoint", "an attestation given as one", bundle, "--checkpoint", put(records[3]))

    # --- keys
    jwk = public_jwk(key.public_key())
    for label, value in (
        ("single", jwk), ("list", [jwk]), ("stranger", [public_jwk(stranger.public_key())]), ("empty", []),
        ("21", [jwk] * 21), ("20", [jwk] * 20), ("rsa", [{"kty": "RSA"}]), ("padded", [dict(jwk, x=jwk["x"] + "=")]),
        ("short", [dict(jwk, x="AAAA")]), ("newline", [dict(jwk, x=jwk["x"] + "\n")]), ("number", [dict(jwk, x=5)]),
        ("curve", [dict(jwk, crv="X25519")]), ("extra members", [dict(jwk, kid="whatever", use="sig")]),
        ("junk", [5]), ("not a key file", {"nothing": 1}), ("scalar", 5),
    ):
        case("keys", label, bundle, key_file=put(value))

    # --- the input file itself
    raw = json.dumps(bundle).encode()
    for label, content in (
        ("bom", b"\xef\xbb\xbf" + raw), ("utf-16", json.dumps(bundle).encode("utf-16")), ("duplicate key", b'{"a":1,"a":2}'),
        ("float", b"[1.5]"), ("empty", b""), ("half", raw[: len(raw) // 2]), ("error reply", b'{"error":{"code":"unauthorized","message":"m"}}'),
        ("scalar", b"5"), ("unrelated object", b'{"hello":1}'), ("padded with space", b"\n\t " + raw + b" \r\n"),
    ):
        case("input file", label, content)
    # A good bundle with one flaw outside the signed parts: a lenient parser would
    # accept these, because nothing later looks at the flawed member.
    def with_member(member):
        return raw[:-1] + b"," + member + b"}"

    no_keys = json.dumps({k: v for k, v in bundle.items() if k != "keys"}).encode()
    for label, content in (
        ("duplicate member", with_member(b'"chain_id":' + json.dumps(chain_id).encode())),
        ("float in keys", no_keys[:-1] + b',"keys":[1.5]}'), ("huge in keys", no_keys[:-1] + b',"keys":[9007199254740993]}'),
        ("largest safe in keys", no_keys[:-1] + b',"keys":[9007199254740991]}'),
        ("nan in keys", no_keys[:-1] + b',"keys":[NaN]}'), ("trailing text", raw + b"x"), ("two documents", raw + raw),
        ("deep in keys", no_keys[:-1] + b',"keys":' + b"[" * 100 + b"]" * 100 + b"}"),
    ):
        case("input file", label, content)

    nasty = "\\u001b]0;owned\\u0007\\u0000"  # JSON escapes: valid JSON that decodes to control characters
    case("input file", "error reply with control characters",
         ('{"error":{"code":"%s","message":"%s"}}' % (nasty, nasty)).encode())
    case("input file", "error reply unauthorized", {"error": {"code": "unauthorized", "message": "m"}})
    case("chain rules", "control characters in the expected id", bundle, "--chain-id", "a\x1b[31m")

    # --- one of each thing the parsers must not be lenient about
    lied_checkpoint = copy.deepcopy(checkpoint_statement)
    lied_checkpoint["predicate"]["kid"] = key_id(stranger.public_key())
    case("checkpoint", "kid of another key, both trusted", bundle, "--checkpoint", put(sign(as_bytes(lied_checkpoint))),
         key_file=put([public_jwk(key.public_key()), public_jwk(stranger.public_key())]))
    # The same 32 bytes written with different unused bits in the last character.
    alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
    x = jwk["x"]
    other_spelling = x[:-1] + alphabet[alphabet.index(x[-1]) ^ 1]
    case("keys", "second spelling of the same key", bundle, key_file=put([dict(jwk, x=other_spelling)]))

    for number, content in enumerate(byte_mutations(raw, rng, 250)):
        case("input file", f"random#{number}", content)
    return cases, files


def dsse_hash(statement):
    return hashlib.sha256(canonicalize(statement)).hexdigest()


def comparable(code, output):
    """Everything that must match: the exit code and the result without message wording."""
    if not output:
        return code, None
    result = json.loads(output)
    if isinstance(result.get("error"), dict):
        result["error"].pop("message", None)
    if isinstance(result.get("checkpoint"), dict):
        result["checkpoint"].pop("error", None)
    return code, result


@pytest.fixture(scope="module")
def outcomes(tmp_path_factory):
    if NODE is None:
        pytest.fail("Node.js is required in CI but was not found")
    folder = tmp_path_factory.mktemp("corpus")
    cases, files = build_corpus(folder)
    request = folder / "cases.json"
    request.write_text(json.dumps({
        "files": {name: base64.b64encode(data).decode() for name, data in files.items()},
        "cases": [{"argv": argv} for _, _, argv in cases],
    }), encoding="utf-8")
    node = subprocess.run([NODE, str(ROOT / "tests" / "js_harness.js"), str(request)],
                          capture_output=True, text=True, encoding="utf-8", timeout=600)
    assert node.returncode == 0, node.stderr[-2000:]

    def open_from_memory(path, mode="r"):
        assert mode == "rb"
        return io.BytesIO(files[path])

    rows = []
    with mock.patch.object(verify_module, "open", open_from_memory, create=True):
        for (category, label, argv), js in zip(cases, json.loads(node.stdout)):
            out, err = io.StringIO(), io.StringIO()
            code = python_main(argv, out=out, err=err)
            rows.append((category, label, comparable(code, out.getvalue()), js, err.getvalue()))
    return rows


CATEGORIES = ["good", "packaging", "bundle shape", "signed statement", "signed bytes", "chain rules", "pins",
              "checkpoint", "keys", "input file"]


@pytest.mark.parametrize("category", CATEGORIES)
def test_both_verifiers_agree(outcomes, category):
    rows = [row for row in outcomes if row[0] == category]
    assert rows, category
    different = []
    for _, label, python, js, _ in rows:
        assert js["code"] != "crash", f"{label}: {js['err'][:600]}"
        if comparable(js["code"], js["out"]) != python:
            different.append(f"{label}\n  python: {str(python)[:300]}\n  node:   {js['code']} {js['out'][:300]} {js['err'][:200]}")
    assert not different, f"{len(different)} of {len(rows)} differ:\n" + "\n".join(different[:5])


def test_the_inputs_reach_every_kind_of_answer(outcomes):
    """Agreement would mean little if every case failed the same early way."""
    codes, errors, passed = set(), set(), 0
    for _, _, (code, result), _, _ in outcomes:
        codes.add(code)
        if result and result["ok"]:
            passed += 1
        elif result:
            errors.add(result["error"]["code"])
    assert codes == {0, 1, 2}
    assert errors >= {"signature", "malformed", "chain_id", "sequence", "link", "truncated", "head_mismatch",
                      "empty", "checkpoint"}, errors
    assert passed >= 40 and len(outcomes) >= 1500


def test_neither_output_carries_control_characters(outcomes):
    for _, label, _, js, python_err in outcomes:
        assert not any(ch in js["err"] + python_err for ch in "\x1b\x07\x00"), label


def test_both_say_when_a_file_is_a_saved_error_reply(outcomes):
    rows = [row for row in outcomes if row[1].startswith("error reply")]
    assert len(rows) >= 3
    for _, label, _, js, python_err in rows:
        for text in (js["err"], python_err):
            assert "error reply from the server" in text, label
            assert ("valid API key" in text) == ("unauthorized" in text), label


def test_the_command_runs_on_its_own(tmp_path):
    if NODE is None:
        pytest.fail("Node.js is required in CI but was not found")
    vectors = json.loads((ROOT / "tests" / "vectors" / "attestation-v1.json").read_text(encoding="utf-8"))
    chain = tmp_path / "chain.json"
    chain.write_text(json.dumps([r["envelope"] for r in vectors["records"]]), encoding="utf-8")
    key = tmp_path / "key.json"
    key.write_text(json.dumps(vectors["key"]["publicJwk"]), encoding="utf-8")
    script = str(ROOT / "sdk-js" / "verify.js")

    good = subprocess.run([NODE, script, str(chain), "--key", str(key)], capture_output=True, text=True, encoding="utf-8", timeout=120)
    assert good.returncode == 0, good.stderr
    assert json.loads(good.stdout)["verified"] == len(vectors["records"])
    piped = subprocess.run([NODE, script, "-", f"--key={key}"], input=chain.read_text(encoding="utf-8"),
                           capture_output=True, text=True, encoding="utf-8", timeout=120)
    assert piped.returncode == 0, piped.stderr
    for arguments, message in (([str(chain)], "--key is required"), ([], "no input file"),
                               ([str(chain), "--ke", str(key)], "unknown option"),
                               ([str(chain), "--key"], "needs a value"), ([str(chain), str(chain), "--key", str(key)], "one input"),
                               ([str(tmp_path / "nope"), "--key", str(key)], "cannot read input")):
        result = subprocess.run([NODE, script, *arguments], capture_output=True, text=True, encoding="utf-8", timeout=120)
        assert result.returncode == 2 and message in result.stderr, (arguments, result.stderr)
    assert subprocess.run([NODE, script, "--help"], capture_output=True, text=True, encoding="utf-8", timeout=120).returncode == 0


def test_the_javascript_verifier_uses_only_node_itself():
    source = (ROOT / "sdk-js" / "verify.js").read_text(encoding="utf-8")
    assert sorted(set(re.findall(r"require\('([^']+)'\)", source))) == ["crypto", "fs"]
