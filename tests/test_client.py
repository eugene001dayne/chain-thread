import hashlib
import json
import socket
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest
import uvicorn

from chainthread import ChainThread, ChainThreadError
from chainthread.attest.bundle import verify_request
from chainthread.attest.keys import generate_private_key
from chainthread.attest.store import Store
from chainthread.client import DEFAULT_URL
from chainthread.server.app import create_app
from chainthread.server.auth import ApiKeys
from chainthread.server.service import Service


@pytest.fixture(scope="module")
def server(tmp_path_factory):
    """A real server on a free local port: (address, API key)."""
    folder = tmp_path_factory.mktemp("server")
    store = Store(folder / "ct.db")
    api_keys = ApiKeys(store)
    secret = api_keys.create("client tests")[1]
    app = create_app(Service(store, generate_private_key(), version="0.11.0-test"), api_keys=api_keys)
    running = uvicorn.Server(uvicorn.Config(app, host="127.0.0.1", port=0, log_level="critical"))
    thread = threading.Thread(target=running.run, daemon=True)
    thread.start()
    deadline = time.time() + 30
    while not running.started:
        assert time.time() < deadline and thread.is_alive(), "the test server did not start"
        time.sleep(0.01)
    port = running.servers[0].sockets[0].getsockname()[1]
    yield f"http://127.0.0.1:{port}", secret
    running.should_exit = True
    thread.join(timeout=30)


@pytest.fixture(autouse=True)
def clean_environment(monkeypatch):
    for name in ("CHAINTHREAD_API_KEY", "CHAINTHREAD_URL"):
        monkeypatch.delenv(name, raising=False)


@pytest.fixture()
def ct(server):
    url, secret = server
    with ChainThread(api_key=secret, base_url=url) as client:
        yield client


def hand_off(ct, chain_id, payload, **extra):
    return ct.send_envelope(chain_id, "planner", "plan", "writer", "write", payload, "a handoff", **extra)


# ---------- the whole journey ----------

def test_a_handoff_from_creation_to_offline_verification(ct):
    assert ct.health()["status"] == "ok"
    chain = ct.create_chain("invoices", description="demo", tags={"team": "billing"})
    chain_id = chain["chain_id"]
    assert ct.get_chain(chain_id)["name"] == "invoices"
    assert any(c["chain_id"] == chain_id for c in _items(ct.list_chains()))

    contract = {"required_fields": ["total"], "on_fail": "block"}
    passed = hand_off(ct, chain_id, {"total": 42, "note": "café ☕"}, contract=contract,
                      provenance=[{"field": "total", "source": "erp"}])
    blocked = hand_off(ct, chain_id, {"nothing": True}, contract=contract)
    assert passed["status"] == "delivered" and blocked["status"] == "blocked"

    stored = ct.get_envelope(passed["envelope_id"])
    sent_bytes = json.dumps({"total": 42, "note": "café ☕"}, ensure_ascii=False, separators=(",", ":")).encode()
    assert stored["payload_sha256"] == hashlib.sha256(sent_bytes).hexdigest()  # what was sent is what was attested
    assert len(_items(ct.get_chain_envelopes(chain_id, limit=1))) == 1
    ct.validate_envelope(passed["envelope_id"])
    assert len(_items(ct.get_violations(chain_id=chain_id))) == 1

    assert len(_items(ct.get_attestations(chain_id))) == 3
    assert len(_items(ct.get_attestations(chain_id, after_seq=2, limit=5))) == 1
    assert ct.get_attestation(chain_id, 2)["seq"] == 2
    head, bundle = ct.get_head(chain_id), ct.get_bundle(chain_id)
    assert ct.verify_chain(chain_id)["ok"] is True
    assert ct.verify_chain(chain_id, pinned_head=head["head"])["ok"] is True
    assert ct.verify_chain(chain_id, pinned_head=dict(head["head"], record_hash="0" * 64))["ok"] is False
    assert _items(ct.get_violations(chain_id="no-such-chain")) == []
    assert ct.verify(bundle=bundle, checkpoint=head["checkpoint"])["ok"] is True
    assert ct.verify(chain=bundle["attestations"], chain_id="other")["ok"] is False

    offline = verify_request({"bundle": bundle, "trusted_keys": ct.public_keys()["keys"],
                              "checkpoint": head["checkpoint"]}, {})
    assert offline["ok"] is True and offline["verified"] == 3


def _items(answer):
    """The list inside a list answer, whatever the key is called."""
    if isinstance(answer, list):
        return answer
    lists = [value for value in answer.values() if isinstance(value, list)]
    assert len(lists) == 1, answer
    return lists[0]


def test_pii_helpers(ct):
    found = ct.scan_pii({"note": "write to alice@example.com"}, redact=True)
    assert found["pii_detected"] and found["redacted_payload"] == {"note": "write to [REDACTED_EMAIL]"}
    assert ct.redact_payload({"note": "alice@example.com"})["redacted_payload"] == {"note": "[REDACTED_EMAIL]"}


# ---------- errors ----------

def test_server_errors_carry_the_status_and_code(ct, server):
    with pytest.raises(ChainThreadError) as info:
        ct.get_chain("no-such-chain")
    assert info.value.status == 404 and info.value.code == "chain_not_found"
    with pytest.raises(ChainThreadError) as info:
        ct.create_chain("")
    assert info.value.status == 422
    with ChainThread(api_key="ctk_" + "a" * 43, base_url=server[0]) as wrong:
        with pytest.raises(ChainThreadError) as info:
            wrong.list_chains()
        assert info.value.status == 401 and info.value.code == "unauthorized"
        assert "ctk_" not in str(info.value)


def test_without_a_key_only_the_open_routes_are_called(server):
    with ChainThread(base_url=server[0]) as anonymous:
        assert anonymous.health()["status"] == "ok" and anonymous.public_keys()["keys"]
        with pytest.raises(ChainThreadError) as info:
            anonymous.list_chains()
        assert info.value.code == "missing_api_key" and info.value.status is None
        assert "chainthread keys create" in str(info.value)


def test_the_key_and_address_can_come_from_the_environment(server, monkeypatch):
    url, secret = server
    monkeypatch.setenv("CHAINTHREAD_API_KEY", secret)
    monkeypatch.setenv("CHAINTHREAD_URL", url)
    with ChainThread() as client:
        assert client.base_url == url
        assert client.create_chain("from the environment")["chain_id"]


def test_the_default_address_is_the_local_server():
    assert DEFAULT_URL == "http://127.0.0.1:8765"
    with ChainThread() as client:
        assert client.base_url == DEFAULT_URL


def test_a_server_that_is_not_running_gives_a_helpful_error():
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        port = probe.getsockname()[1]
    with ChainThread(api_key="k", base_url=f"http://127.0.0.1:{port}", timeout=5) as client:
        with pytest.raises(ChainThreadError) as info:
            client.health()
    assert info.value.code in ("connection_error", "timeout")
    if info.value.code == "connection_error":
        assert "chainthread serve" in str(info.value)


def test_a_server_that_never_answers_times_out():
    with socket.socket() as silent:
        silent.bind(("127.0.0.1", 0))
        silent.listen(1)
        with ChainThread(api_key="k", base_url=f"http://127.0.0.1:{silent.getsockname()[1]}", timeout=0.3) as client:
            started = time.time()
            with pytest.raises(ChainThreadError) as info:
                client.health()
            assert time.time() - started < 10  # the timeout asked for, not the 30 s default
    assert info.value.code == "timeout"


# ---------- keeping the key safe ----------

class Recorder(BaseHTTPRequestHandler):
    """A stand-in server: records requests and answers what it is told to."""

    status, headers_to_send, body, seen = 200, {}, b"{}", []

    def do_GET(self):
        type(self).seen.append((self.path, self.headers.get("Authorization")))
        self.send_response(type(self).status)
        for name, value in type(self).headers_to_send.items():
            self.send_header(name, value)
        self.send_header("Content-Length", str(len(type(self).body)))
        self.end_headers()
        self.wfile.write(type(self).body)

    def log_message(self, *args):
        pass


@pytest.fixture()
def stand_in():
    def start(status=200, headers=None, body=b"{}"):
        handler = type("Handler", (Recorder,), {"status": status, "headers_to_send": headers or {}, "body": body, "seen": []})
        httpd = ThreadingHTTPServer(("127.0.0.1", 0), handler)
        threading.Thread(target=httpd.serve_forever, daemon=True).start()
        running.append(httpd)
        return f"http://127.0.0.1:{httpd.server_address[1]}", handler

    running = []
    yield start
    for httpd in running:
        httpd.shutdown()
        httpd.server_close()


def test_redirects_are_not_followed(stand_in):
    elsewhere, other = stand_in()
    url, first = stand_in(status=307, headers={"Location": f"{elsewhere}/chains"})
    with ChainThread(api_key="secret-key", base_url=url) as client:
        with pytest.raises(ChainThreadError) as info:
            client.list_chains()
    assert info.value.status == 307 and info.value.code == "invalid_response"
    assert other.seen == []


@pytest.mark.parametrize("status,body", [(200, b"<html>hi</html>"), (502, b"bad gateway"), (404, b'{"detail":"nope"}')])
def test_answers_that_are_not_from_chainthread_are_reported_as_such(stand_in, status, body):
    url, _ = stand_in(status=status, body=body)
    with ChainThread(api_key="k", base_url=url) as client:
        with pytest.raises(ChainThreadError) as info:
            client.list_chains()
    assert info.value.code == "invalid_response" and info.value.status == status


def test_local_calls_never_go_through_a_proxy(server, monkeypatch):
    url, secret = server
    for name in ("HTTP_PROXY", "http_proxy", "ALL_PROXY", "all_proxy"):
        monkeypatch.setenv(name, "http://127.0.0.1:9")  # nothing listens there
    for name in ("NO_PROXY", "no_proxy"):
        monkeypatch.delenv(name, raising=False)
    with ChainThread(api_key=secret, base_url=url, timeout=10) as client:
        assert client.list_chains() is not None


@pytest.mark.parametrize("url", ["http://example.com", "http://192.168.1.5:8765", "http://0.0.0.0:8765"])
def test_the_key_is_never_sent_in_clear_text_to_another_machine(url):
    with pytest.raises(ValueError, match="plain HTTP"):
        ChainThread(api_key="k", base_url=url)
    ChainThread(api_key="k", base_url=url, allow_insecure_http=True).close()


@pytest.mark.parametrize("url", ["https://example.com", "https://example.com/chainthread/", "http://localhost:1", "http://[::1]:1"])
def test_safe_addresses_are_accepted(url):
    with ChainThread(api_key="k", base_url=url) as client:
        assert client.base_url == url.rstrip("/")


@pytest.mark.parametrize("url", ["example.com", "ftp://example.com", "https://", "https://user:pw@example.com",
                                 "https://example.com?x=1", "https://example.com#x"])
def test_bad_addresses_are_refused(url):
    with pytest.raises(ValueError, match="base_url"):
        ChainThread(api_key="k", base_url=url)


def test_a_path_prefix_is_kept(stand_in):
    url, handler = stand_in(body=b"[]")
    with ChainThread(api_key="k", base_url=url + "/ct") as client:
        client.list_chains()
    assert handler.seen == [("/ct/chains", "Bearer k")]


@pytest.mark.parametrize("identifier,path", [
    ("a/b", "/chains/a%2Fb"), ("../health", "/chains/..%2Fhealth"), ("x?y=1", "/chains/x%3Fy%3D1"), ("a b#c", "/chains/a%20b%23c"),
])
def test_an_id_cannot_change_which_route_is_called(stand_in, identifier, path):
    url, handler = stand_in()
    with ChainThread(api_key="k", base_url=url) as client:
        client.get_chain(identifier)
    assert handler.seen[0][0] == path


@pytest.mark.parametrize("identifier", ["", ".", "..", None, 5])
def test_ids_that_would_rewrite_the_path_are_refused(identifier):
    with ChainThread(api_key="k") as client:
        with pytest.raises(ValueError, match="non-empty id"):
            client.get_chain(identifier)


def test_the_key_does_not_show_when_the_client_is_printed():
    with ChainThread(api_key="ctk_very_secret") as client:
        assert "secret" not in repr(client) and "secret" not in str(client)


@pytest.mark.parametrize("value", [float("nan"), float("inf")])
def test_values_that_are_not_json_are_refused_before_sending(stand_in, value):
    url, handler = stand_in()
    with ChainThread(api_key="k", base_url=url) as client:
        with pytest.raises(ValueError):
            client.scan_pii({"x": value})
    assert handler.seen == []


# ---------- upgrading from 0.10 ----------

METHODS_IN_0_10 = """create_chain list_chains send_envelope get_envelope get_chain_envelopes validate_envelope
get_violations create_checkpoint get_checkpoints stats health list_dlq get_dlq_record patch_dlq reinject_dlq drop_dlq
get_lineage_trace get_chain_lineage analytics_chains analytics_agents analytics_confidence analytics_violations
respond_to_envelope get_envelope_responses create_webhook list_webhooks delete_webhook list_hitl get_hitl_checkpoint
decide_hitl create_registry_contract list_registry_contracts get_registry_contract_versions get_registry_contract
deprecate_registry_contract validate_against_registry diff_registry_contracts scan_pii redact_payload sign_envelope
verify_envelope trigger_testthread bridge_status get_policy_envelope list_reputation get_agent_reputation""".split()


def test_every_old_method_either_works_or_says_it_was_removed():
    with ChainThread(api_key="k") as client:
        removed = []
        for name in METHODS_IN_0_10:
            try:
                assert callable(getattr(client, name)), name
            except AttributeError as exc:
                assert "was removed in 0.11.0" in str(exc), name
                removed.append(name)
        assert len(removed) == 36 and len(METHODS_IN_0_10) == 46
        assert not hasattr(client, "list_dlq")
        with pytest.raises(AttributeError, match="no attribute 'nonsense'"):
            client.nonsense


def test_old_calls_that_changed_meaning_explain_themselves():
    with pytest.raises(ValueError, match="base_url="):
        ChainThread("http://localhost:8000")  # the first argument used to be the address
    with ChainThread(api_key="k") as client:
        with pytest.raises(ValueError, match="inside the contract"):
            client.send_envelope("c", "a", "b", "c", "d", {}, "s", on_fail="block")
