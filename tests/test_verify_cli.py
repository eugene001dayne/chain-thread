import copy
import io
import json
import socket
import subprocess
import sys

import pytest

from chainthread import verify as verify_module
from chainthread.attest.keys import generate_private_key, key_id, public_jwk
from chainthread.attest.store import Store
from chainthread.server.service import Service
from chainthread.verify import main


class Stdin:
    """A stand-in for sys.stdin that has a binary buffer."""

    def __init__(self, data: bytes):
        self.buffer = io.BytesIO(data)


@pytest.fixture()
def key():
    return generate_private_key()


@pytest.fixture()
def svc(tmp_path, key):
    return Service(Store(tmp_path / "ct.db"), key, version="0.11.0-test")


def envelope_body(chain_id):
    return json.dumps({
        "chain_id": chain_id, "sender_id": "a", "sender_role": "r", "receiver_id": "b",
        "receiver_role": "s", "summary": "x", "payload": {"amount": 5},
    }).encode()


@pytest.fixture()
def chain(svc):
    chain_id = svc.create_chain({"name": "demo"})["chain_id"]
    for _ in range(4):
        svc.create_envelope(envelope_body(chain_id))
    return chain_id


@pytest.fixture()
def bundle(svc, chain):
    return svc.proofs.bundle(chain)


@pytest.fixture()
def head(svc, chain):
    """A saved GET /chains/{id}/head response: the thing a user keeps."""
    return svc.proofs.head(chain)


def write(tmp_path, name, data):
    path = tmp_path / name
    path.write_text(json.dumps(data), encoding="utf-8")
    return str(path)


@pytest.fixture()
def keys_file(tmp_path, svc):
    return write(tmp_path, "keys.json", svc.proofs.public_jwks())


def run(*argv, stdin=None):
    out, err = io.StringIO(), io.StringIO()
    code = main(list(argv), stdin=stdin, out=out, err=err)
    text = out.getvalue()
    return code, (json.loads(text) if text else None), err.getvalue()


# ---------- a good bundle ----------

def test_a_good_bundle_verifies_and_says_how_complete_that_proof_is(tmp_path, bundle, keys_file, chain):
    code, result, err = run(write(tmp_path, "b.json", bundle), "--key", keys_file)
    assert code == 0 and result["ok"] is True
    assert result["mode"] == "bundle" and result["verified"] == 4
    assert result["head"]["seq"] == 4 and result["head"]["chain_id"] == chain
    assert result["completeness"]["basis"] == "bundle"
    assert "VERIFIED: 4 record(s)" in err and "NOTE:" in err and "does not prove" in err


def test_the_keys_in_the_bundle_are_shown_next_to_the_keys_you_trust(tmp_path, bundle, keys_file, key):
    _, result, _ = run(write(tmp_path, "b.json", bundle), "--key", keys_file)
    assert result["bundle_key_ids"] == result["trusted_key_ids"] == [key_id(key.public_key())]


def test_a_checkpoint_you_saved_earlier_gives_the_strong_answer(tmp_path, bundle, keys_file, head):
    code, result, err = run(write(tmp_path, "b.json", bundle), "--key", keys_file,
                            "--checkpoint", write(tmp_path, "head.json", head))
    assert code == 0 and result["completeness"]["basis"] == "external"
    assert "NOTE:" not in err


def test_a_bare_checkpoint_envelope_works_too(tmp_path, bundle, keys_file, head):
    code, result, _ = run(write(tmp_path, "b.json", bundle), "--key", keys_file,
                          "--checkpoint", write(tmp_path, "cp.json", head["checkpoint"]))
    assert code == 0 and result["completeness"]["basis"] == "external"


def test_an_unsigned_pinned_head_works_as_a_saved_response_or_bare(tmp_path, bundle, keys_file, head):
    for name, content in (("saved.json", head), ("bare.json", head["head"])):
        code, result, _ = run(write(tmp_path, "b.json", bundle), "--key", keys_file,
                              "--pinned-head", write(tmp_path, name, content))
        assert code == 0 and result["completeness"]["basis"] == "external", name


# ---------- the point of a saved checkpoint ----------

def test_a_chain_cut_short_is_caught_only_with_the_saved_checkpoint(tmp_path, bundle, keys_file, head):
    cut = copy.deepcopy(bundle)
    cut["attestations"] = cut["attestations"][:2]
    cut["checkpoint"] = None  # whoever cut it also dropped the checkpoint
    path = write(tmp_path, "cut.json", cut)
    code, result, err = run(path, "--key", keys_file)
    assert code == 0 and result["verified"] == 2 and result["completeness"]["basis"] == "none"
    assert "completeness was not checked" in err
    code, result, err = run(path, "--key", keys_file, "--checkpoint", write(tmp_path, "head.json", head))
    assert code == 1 and result["error"]["code"] == "truncated"
    assert "NOT VERIFIED: truncated" in err


def test_a_rewritten_history_is_caught_by_the_pinned_head(tmp_path, bundle, keys_file, head):
    pin = dict(head["head"], record_hash="0" * 64)
    code, result, _ = run(write(tmp_path, "b.json", bundle), "--key", keys_file,
                          "--pinned-head", write(tmp_path, "pin.json", pin))
    assert code == 1 and result["ok"] is False and result["error"]["code"] != "ok"


# ---------- tampering: the answer must match the server's own ----------

def flip_signature(b):
    sig = b["attestations"][1]["signatures"][0]["sig"]
    b["attestations"][1]["signatures"][0]["sig"] = ("A" if sig[0] != "A" else "B") + sig[1:]


def alter_payload(b):
    payload = b["attestations"][2]["payload"]
    b["attestations"][2]["payload"] = ("A" if payload[0] != "A" else "B") + payload[1:]


def swap_records(b):
    b["attestations"][1], b["attestations"][2] = b["attestations"][2], b["attestations"][1]


def drop_middle(b):
    del b["attestations"][1]


def duplicate_record(b):
    b["attestations"].insert(2, copy.deepcopy(b["attestations"][1]))


def append_a_copy_of_the_first(b):
    b["attestations"].append(copy.deepcopy(b["attestations"][0]))


def empty_signatures(b):
    b["attestations"][0]["signatures"] = []


def wrong_payload_type(b):
    b["attestations"][0]["payloadType"] = "text/plain"


TAMPERS = [flip_signature, alter_payload, swap_records, drop_middle, duplicate_record,
           append_a_copy_of_the_first, empty_signatures, wrong_payload_type]


@pytest.mark.parametrize("tamper", TAMPERS, ids=lambda f: f.__name__)
def test_every_tampering_is_refused_with_the_same_answer_as_the_server(tmp_path, svc, bundle, keys_file, tamper):
    forged = copy.deepcopy(bundle)
    tamper(forged)
    code, cli, _ = run(write(tmp_path, "b.json", forged), "--key", keys_file)
    assert code == 1 and cli["ok"] is False
    server = svc.proofs.verify({"bundle": forged})  # the server trusting its own key
    for field in ("ok", "verified", "error", "head", "trusted_key_ids"):
        assert cli[field] == server[field], field


def test_untouched_input_gets_the_same_answer_from_both_too(tmp_path, svc, bundle, keys_file):
    code, cli, _ = run(write(tmp_path, "b.json", bundle), "--key", keys_file)
    server = svc.proofs.verify({"bundle": bundle})
    assert code == 0 and all(cli[f] == server[f] for f in ("ok", "verified", "error", "head"))


def test_a_wrong_chain_id_is_refused(tmp_path, bundle, keys_file):
    code, result, _ = run(write(tmp_path, "b.json", bundle), "--key", keys_file, "--chain-id", "other")
    assert code == 1 and result["error"]["code"] == "chain_id"


# ---------- keys: only the ones you name are trusted ----------

def test_keys_inside_the_bundle_are_never_trusted(tmp_path):
    attacker_store = Store(tmp_path / "attacker.db")
    attacker_key = generate_private_key()
    attacker = Service(attacker_store, attacker_key, version="evil")
    chain_id = attacker.create_chain({"name": "forged"})["chain_id"]
    attacker.create_envelope(envelope_body(chain_id))
    forged = attacker.proofs.bundle(chain_id)  # signed by the attacker, carries the attacker's key
    honest_key = write(tmp_path, "honest.json", {"keys": [public_jwk(generate_private_key().public_key())]})
    code, result, _ = run(write(tmp_path, "forged.json", forged), "--key", honest_key)
    assert code == 1 and result["ok"] is False
    assert result["bundle_key_ids"] != result["trusted_key_ids"]
    # ...and the attacker's own key verifies it, which is why the key must come from you.
    own = write(tmp_path, "attacker-key.json", forged["keys"])
    assert run(write(tmp_path, "forged.json", forged), "--key", own)[0] == 0


def test_a_key_is_required(tmp_path, bundle):
    code, result, err = run(write(tmp_path, "b.json", bundle))
    assert code == 2 and result is None and "--key is required" in err


@pytest.mark.parametrize("shape", ["jwk", "set", "list"])
def test_key_files_may_be_a_jwk_a_set_or_a_list(tmp_path, bundle, key, shape):
    jwk = public_jwk(key.public_key())
    content = {"jwk": jwk, "set": {"keys": [jwk]}, "list": [jwk]}[shape]
    code, result, _ = run(write(tmp_path, "b.json", bundle), "--key", write(tmp_path, "k.json", content))
    assert code == 0 and result["trusted_key_ids"] == [key_id(key.public_key())]


def test_several_key_files_are_combined(tmp_path, bundle, key):
    other = write(tmp_path, "other.json", public_jwk(generate_private_key().public_key()))
    mine = write(tmp_path, "mine.json", public_jwk(key.public_key()))
    code, result, _ = run(write(tmp_path, "b.json", bundle), "--key", other, "--key", mine)
    assert code == 0 and len(result["trusted_key_ids"]) == 2


def test_a_bad_key_is_a_usage_error_not_a_verification_failure(tmp_path, bundle):
    code, result, err = run(write(tmp_path, "b.json", bundle), "--key", write(tmp_path, "k.json", {"keys": [{"kty": "RSA"}]}))
    assert code == 2 and result is None and "Ed25519" in err


@pytest.mark.parametrize("content", [5, "text", {"nothing": 1}, {"keys": "no"}])
def test_key_files_of_the_wrong_kind_are_refused(tmp_path, bundle, content):
    code, _, err = run(write(tmp_path, "b.json", bundle), "--key", write(tmp_path, "k.json", content))
    assert code == 2 and "key file" in err


# ---------- what the input can be ----------

def test_a_list_of_attestations_verifies_as_a_chain(tmp_path, bundle, keys_file):
    code, result, _ = run(write(tmp_path, "c.json", bundle["attestations"]), "--key", keys_file)
    assert code == 0 and result["mode"] == "chain" and result["verified"] == 4
    assert "bundle_key_ids" not in result and result["completeness"]["basis"] == "none"


def test_a_single_attestation_verifies(tmp_path, bundle, keys_file):
    code, result, err = run(write(tmp_path, "e.json", bundle["attestations"][2]), "--key", keys_file)
    assert code == 0 and result["mode"] == "envelope" and result["record"]["seq"] == 3
    assert "VERIFIED: attestation 3" in err and "NOTE:" not in err


def test_a_single_forged_attestation_is_refused(tmp_path, bundle, keys_file):
    forged = copy.deepcopy(bundle["attestations"][0])
    forged["signatures"][0]["sig"] = "AAAA" + forged["signatures"][0]["sig"][4:]
    code, result, _ = run(write(tmp_path, "e.json", forged), "--key", keys_file)
    assert code == 1 and result["ok"] is False and result["error"]["code"] == "signature"


def test_input_can_come_from_standard_input(tmp_path, bundle, keys_file):
    code, result, _ = run("-", "--key", keys_file, stdin=Stdin(json.dumps(bundle).encode()))
    assert code == 0 and result["verified"] == 4


@pytest.mark.parametrize("document", [{"hello": 1}, 5, "text", None, {"payloadType": "x"}])
def test_unrecognised_documents_are_a_usage_error(tmp_path, keys_file, document):
    code, result, err = run(write(tmp_path, "x.json", document), "--key", keys_file)
    assert code == 2 and result is None and "not a bundle" in err


def test_checkpoint_options_do_not_apply_to_a_single_attestation(tmp_path, bundle, keys_file, head):
    code, _, err = run(write(tmp_path, "e.json", bundle["attestations"][0]), "--key", keys_file,
                       "--checkpoint", write(tmp_path, "h.json", head))
    assert code == 2 and "apply to chains and bundles" in err


def test_checkpoint_and_pinned_head_cannot_be_combined(tmp_path, bundle, keys_file, head):
    code, _, err = run(write(tmp_path, "b.json", bundle), "--key", keys_file,
                       "--checkpoint", write(tmp_path, "h.json", head), "--pinned-head", write(tmp_path, "p.json", head["head"]))
    assert code == 2 and "not both" in err


def test_a_checkpoint_that_does_not_verify_fails_the_run(tmp_path, bundle, keys_file, head):
    bad = copy.deepcopy(head)
    sig = bad["checkpoint"]["signatures"][0]["sig"]
    bad["checkpoint"]["signatures"][0]["sig"] = ("A" if sig[0] != "A" else "B") + sig[1:]
    code, result, _ = run(write(tmp_path, "b.json", bundle), "--key", keys_file, "--checkpoint", write(tmp_path, "h.json", bad))
    assert code == 1 and result["error"]["code"] == "checkpoint"


# ---------- a saved error reply is recognised ----------

UNAUTHORIZED = {"error": {"code": "unauthorized", "message": "a valid API key is required"}}


@pytest.mark.parametrize("which", ["input", "key file", "checkpoint file", "pinned head file"])
def test_a_saved_error_reply_says_what_the_server_answered(tmp_path, bundle, keys_file, which):
    good = write(tmp_path, "b.json", bundle)
    reply = write(tmp_path, "reply.json", UNAUTHORIZED)
    argv = {
        "input": [reply, "--key", keys_file],
        "key file": [good, "--key", reply],
        "checkpoint file": [good, "--key", keys_file, "--checkpoint", reply],
        "pinned head file": [good, "--key", keys_file, "--pinned-head", reply],
    }[which]
    code, result, err = run(*argv)
    assert code == 2 and result is None
    assert which in err and "error reply from the server" in err
    assert "unauthorized: a valid API key is required" in err and "Fetch it again with a valid API key" in err


def test_other_server_errors_are_reported_without_the_key_advice(tmp_path, keys_file):
    reply = {"error": {"code": "not_found", "message": "no such chain", "problems": []}}
    code, _, err = run(write(tmp_path, "r.json", reply), "--key", keys_file)
    assert code == 2 and "not_found: no such chain" in err and "API key" not in err


@pytest.mark.parametrize("document", [
    {"error": "text"}, {"error": {"code": "x"}}, {"error": {"message": "x"}},
    {"error": {"code": "x", "message": "y"}, "other": 1},
])
def test_things_that_only_look_a_bit_like_an_error_reply_are_just_unrecognised(tmp_path, keys_file, document):
    code, _, err = run(write(tmp_path, "r.json", document), "--key", keys_file)
    assert code == 2 and "not a bundle" in err and "error reply" not in err


def test_control_characters_in_an_error_reply_are_not_echoed(tmp_path, keys_file):
    reply = {"error": {"code": "x\u001b[2J", "message": "\u001b]0;owned\u0007"}}
    _, _, err = run(write(tmp_path, "r.json", reply), "--key", keys_file)
    assert "\x1b" not in err and "\x07" not in err


# ---------- unreadable input ----------

def test_a_missing_file_is_a_usage_error(tmp_path, keys_file):
    code, _, err = run(str(tmp_path / "nope.json"), "--key", keys_file)
    assert code == 2 and "cannot read input" in err


def test_a_missing_key_file_is_a_usage_error(tmp_path, bundle):
    code, _, err = run(write(tmp_path, "b.json", bundle), "--key", str(tmp_path / "nope.json"))
    assert code == 2 and "cannot read key file" in err


@pytest.mark.parametrize("raw", [b"{", b"", b'{"a": 1, "a": 2}', b"[1.5]", b"\xff\xfe"])
def test_input_that_is_not_acceptable_json_is_refused(tmp_path, keys_file, raw):
    path = tmp_path / "bad.json"
    path.write_bytes(raw)
    code, result, err = run(str(path), "--key", keys_file)
    assert code == 2 and result is None and "not acceptable JSON" in err


def test_a_byte_order_mark_gets_a_helpful_message(tmp_path, bundle, keys_file):
    path = tmp_path / "bom.json"
    path.write_bytes(b"\xef\xbb\xbf" + json.dumps(bundle).encode())
    code, _, err = run(str(path), "--key", keys_file)
    assert code == 2 and "byte order mark" in err and "without BOM" in err


def test_a_file_over_the_size_limit_is_refused(tmp_path, bundle, keys_file, monkeypatch):
    monkeypatch.setattr(verify_module, "MAX_FILE_BYTES", 100)
    code, _, err = run(write(tmp_path, "b.json", bundle), "--key", keys_file)
    assert code == 2 and "larger than" in err


def test_a_bundle_over_the_record_limit_is_refused(tmp_path, bundle, keys_file):
    big = copy.deepcopy(bundle)
    big["attestations"] = big["attestations"] * 1300  # 5200 records
    code, _, err = run(write(tmp_path, "big.json", big), "--key", keys_file)
    assert code == 2 and "at most 5000" in err


# ---------- output hygiene and independence ----------

def test_terminal_escape_codes_in_messages_are_never_echoed(tmp_path, bundle, keys_file):
    nasty = "\x1b[31mred\x1b]0;title\x07"
    code, result, err = run(write(tmp_path, "b.json", bundle), "--key", keys_file, "--chain-id", nasty)
    assert code == 1
    assert "\x1b" not in err and "\x07" not in err
    assert "\x1b" not in json.dumps(result).replace("\\u001b", "")  # the JSON escapes it


def test_standard_output_is_only_the_json_result(tmp_path, bundle, keys_file):
    out, err = io.StringIO(), io.StringIO()
    main([write(tmp_path, "b.json", bundle), "--key", keys_file], out=out, err=err)
    assert out.getvalue().startswith("{") and json.loads(out.getvalue())["ok"] is True
    assert "VERIFIED" in err.getvalue() and "VERIFIED" not in out.getvalue()


def test_it_works_with_the_network_unavailable(tmp_path, bundle, keys_file, monkeypatch):
    def no_network(*args, **kwargs):
        raise AssertionError("verification tried to use the network")

    monkeypatch.setattr(socket.socket, "connect", no_network)
    monkeypatch.setattr(socket, "getaddrinfo", no_network)
    assert run(write(tmp_path, "b.json", bundle), "--key", keys_file)[0] == 0


def test_options_cannot_be_abbreviated():
    with pytest.raises(SystemExit):
        main(["x.json", "--ke", "k.json"])


def test_the_module_can_be_run_with_python_dash_m(tmp_path, bundle, keys_file):
    path = write(tmp_path, "b.json", bundle)
    result = subprocess.run([sys.executable, "-m", "chainthread.verify", path, "--key", keys_file],
                            capture_output=True, text=True, timeout=120)
    assert result.returncode == 0, result.stderr
    assert json.loads(result.stdout)["ok"] is True
    bad = subprocess.run([sys.executable, "-m", "chainthread.verify", path],
                         capture_output=True, text=True, timeout=120)
    assert bad.returncode == 2 and "--key is required" in bad.stderr


# ---------- text printed to the terminal ----------

def test_clean_replaces_control_characters_and_shortens_long_text():
    assert verify_module._clean("a\x1b[31mb\x07c\nd") == "a?[31mb?c?d"
    assert verify_module._clean("x" * 1000) == "x" * 297 + "..."
    assert verify_module._clean("x" * 20, limit=20) == "x" * 20


def test_the_summary_never_carries_control_characters_from_the_data():
    failed = {"ok": False, "mode": "bundle",
              "error": {"index": 0, "code": "bad\x1b", "message": "\x1b]0;owned\x07 text"}}
    assert "\x1b" not in verify_module._summary(failed) and "\x07" not in verify_module._summary(failed)
    good = {"ok": True, "mode": "bundle", "verified": 1, "head": {"chain_id": "c\x1b[2J", "seq": 1}}
    assert "\x1b" not in verify_module._summary(good)
    single = {"ok": True, "mode": "envelope", "record": {"seq": 1, "chain_id": "c\x1b[2J"}}
    assert "\x1b" not in verify_module._summary(single)


# ---------- the golden vectors (the reference other languages must match) ----------

def test_the_golden_vectors_verify_offline(tmp_path):
    from pathlib import Path

    vectors = json.loads((Path(__file__).parent / "vectors" / "attestation-v1.json").read_text(encoding="utf-8"))
    chain = [record["envelope"] for record in vectors["records"]]
    key_path = write(tmp_path, "vector-key.json", vectors["key"]["publicJwk"])
    last = vectors["records"][-1]
    code, result, _ = run(write(tmp_path, "chain.json", chain), "--key", key_path)
    assert code == 0 and result["verified"] == len(chain)
    assert result["head"]["record_hash"] == last["recordHash"]
    assert result["trusted_key_ids"] == [vectors["key"]["keyId"]]
    pin = {"chain_id": last["fields"]["chain_id"], "seq": len(chain), "record_hash": last["recordHash"]}
    code, result, _ = run(write(tmp_path, "chain.json", chain), "--key", key_path,
                          "--pinned-head", write(tmp_path, "pin.json", pin))
    assert code == 0 and result["completeness"]["basis"] == "external"
    wrong_key = write(tmp_path, "other.json", public_jwk(generate_private_key().public_key()))
    assert run(write(tmp_path, "chain.json", chain), "--key", wrong_key)[0] == 1
