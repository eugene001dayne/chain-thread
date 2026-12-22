import json
import sqlite3

import pytest
from fastapi.testclient import TestClient

from chainthread.attest import dsse
from chainthread.attest.keys import generate_private_key, key_id
from chainthread.attest.store import Store
from chainthread.server import app as app_module
from chainthread.server.app import VERIFY_MAX_BODY_BYTES, create_app
from chainthread.server.auth import ApiKeys
from chainthread.server.service import MAX_BODY_BYTES, Service

JSON = {"content-type": "application/json"}


@pytest.fixture()
def key():
    return generate_private_key()


@pytest.fixture()
def store(tmp_path):
    return Store(tmp_path / "ct.db")


def authed_client(store, key):
    """A client for a fresh app over `store`, carrying a valid API key."""
    api_keys = ApiKeys(store)
    secret = api_keys.create("tests")[1]
    app = create_app(Service(store, key, version="0.11.0-test"), api_keys=api_keys)
    return TestClient(app, headers={"Authorization": f"Bearer {secret}"}, raise_server_exceptions=False)


@pytest.fixture()
def client(store, key):
    return authed_client(store, key)


@pytest.fixture()
def chain_id(client):
    cid = client.post("/chains", json={"name": "demo"}).json()["chain_id"]
    for i in range(4):
        client.post("/envelopes", content=json.dumps({
            "chain_id": cid, "sender_id": "a", "sender_role": "r", "receiver_id": "b", "receiver_role": "s",
            "summary": "s", "payload": {"n": i}}), headers=JSON)
    return cid


def post_verify(client, data):
    return client.post("/verify", content=json.dumps(data), headers=JSON)


def assert_error(response, status, code):
    assert response.status_code == status, response.text
    assert response.json()["error"]["code"] == code


# ---------- keys, attestations, head, bundle ----------

def test_public_keys(client, key):
    body = client.get("/.well-known/chainthread-keys").json()
    assert [k["kid"] for k in body["keys"]] == [key_id(key.public_key())]
    assert body["keys"][0]["alg"] == "EdDSA"


def test_list_and_get_attestations(client, chain_id):
    listed = client.get(f"/chains/{chain_id}/attestations").json()
    assert [a["seq"] for a in listed] == [1, 2, 3, 4]
    page = client.get(f"/chains/{chain_id}/attestations", params={"after_seq": 1, "limit": 2}).json()
    assert [a["seq"] for a in page] == [2, 3]
    one = client.get(f"/attestations/{chain_id}/3").json()
    assert one["seq"] == 3 and one["envelope"] == listed[2]["envelope"]


def test_attestation_errors(client, chain_id):
    assert_error(client.get("/chains/missing/attestations"), 404, "chain_not_found")
    assert_error(client.get(f"/attestations/{chain_id}/99"), 404, "attestation_not_found")
    assert_error(client.get(f"/attestations/{chain_id}/abc"), 422, "invalid_request")
    assert_error(client.get(f"/chains/{chain_id}/attestations", params={"limit": 0}), 422, "invalid_paging")
    assert_error(client.get(f"/chains/{chain_id}/attestations", params={"after_seq": "x"}), 422, "invalid_request")


def test_head_and_bundle(client, chain_id):
    head = client.get(f"/chains/{chain_id}/head").json()
    assert head["head"]["seq"] == 4 and head["checkpoint"]["payloadType"] == "application/vnd.in-toto+json"
    bundle = client.get(f"/chains/{chain_id}/bundle").json()
    assert bundle["bundle_version"] == 1 and len(bundle["attestations"]) == 4
    empty = client.post("/chains", json={"name": "empty"}).json()["chain_id"]
    assert_error(client.get(f"/chains/{empty}/head"), 404, "no_attestations")
    assert_error(client.get(f"/chains/{empty}/bundle"), 404, "no_attestations")
    assert_error(client.get("/chains/missing/head"), 404, "chain_not_found")


def test_verify_the_stored_chain(client, chain_id):
    result = client.get(f"/chains/{chain_id}/verify").json()
    assert result["ok"] is True and result["verified"] == 4 and result["head"]["seq"] == 4
    head = client.get(f"/chains/{chain_id}/head").json()["head"]
    ok = client.get(f"/chains/{chain_id}/verify", params={"pinned_seq": head["seq"], "pinned_hash": head["record_hash"]})
    assert ok.json()["ok"] is True
    bad = client.get(f"/chains/{chain_id}/verify", params={"pinned_seq": 2, "pinned_hash": "a" * 64}).json()
    assert bad["ok"] is False and bad["error"]["code"] == "head_mismatch"
    assert_error(client.get(f"/chains/{chain_id}/verify", params={"pinned_seq": 2}), 422, "invalid_pin")


# ---------- POST /verify ----------

def test_verify_endpoint_accepts_bundle_chain_and_envelope(client, chain_id):
    bundle = client.get(f"/chains/{chain_id}/bundle").json()
    assert post_verify(client, {"bundle": bundle}).json()["ok"] is True
    assert post_verify(client, {"chain": bundle["attestations"], "checkpoint": bundle["checkpoint"]}).json()["ok"] is True
    single = post_verify(client, {"envelope": bundle["attestations"][0]}).json()
    assert single["ok"] is True and single["record"]["seq"] == 1


def test_failed_verification_is_a_200_with_ok_false(client, chain_id):
    bundle = client.get(f"/chains/{chain_id}/bundle").json()
    del bundle["attestations"][2]
    response = post_verify(client, {"bundle": bundle})
    assert response.status_code == 200
    body = response.json()
    assert body["ok"] is False and body["error"]["code"] == "sequence" and body["error"]["index"] == 2


def test_a_malformed_verify_request_is_a_422(client):
    assert_error(post_verify(client, {}), 422, "invalid_request")
    assert_error(client.post("/verify", content=b"nope", headers=JSON), 422, "invalid_json")
    assert_error(client.post("/verify", content=b"{}", headers={"content-type": "text/plain"}), 415, "unsupported_media_type")


def test_verify_accepts_bodies_larger_than_the_normal_limit(client):
    padding = [{"junk": "x" * 60_000} for _ in range(40)]       # about 2.4 MB, over the 1 MiB default
    body = json.dumps({"chain": padding})
    assert len(body) > MAX_BODY_BYTES
    response = client.post("/verify", content=body, headers=JSON)
    assert response.status_code == 200 and response.json()["ok"] is False


def test_verify_has_its_own_size_limit(client, monkeypatch):
    monkeypatch.setattr(app_module, "VERIFY_MAX_BODY_BYTES", 1000)
    assert_error(client.post("/verify", content=b" " * 1001, headers=JSON), 413, "body_too_large")
    assert VERIFY_MAX_BODY_BYTES == 10 * 1024 * 1024


def test_an_attacker_bundle_with_its_own_key_is_refused_over_http(client, tmp_path):
    attacker = authed_client(Store(tmp_path / "a.db"), generate_private_key())
    cid = attacker.post("/chains", json={"name": "forged"}).json()["chain_id"]
    attacker.post("/envelopes", content=json.dumps({
        "chain_id": cid, "sender_id": "a", "sender_role": "r", "receiver_id": "b", "receiver_role": "s",
        "summary": "s", "payload": {}}), headers=JSON)
    forged = attacker.get(f"/chains/{cid}/bundle").json()
    assert post_verify(client, {"bundle": forged}).json()["ok"] is False
    assert post_verify(client, {"bundle": forged, "trusted_keys": forged["keys"]}).json()["ok"] is True


def test_end_to_end_a_saved_checkpoint_exposes_a_truncated_database(client, store, chain_id):
    saved = client.get(f"/chains/{chain_id}/head").json()                 # saved somewhere safe
    con = sqlite3.connect(store.path)
    for name in ("attestations_contiguous", "attestations_no_update", "attestations_no_delete"):
        con.execute(f"DROP TRIGGER {name}")
    con.execute("DELETE FROM attestations WHERE chain_id = ? AND seq = 4", (chain_id,))
    con.commit()
    con.close()
    assert client.get(f"/chains/{chain_id}/verify").json()["ok"] is True  # still looks fine alone
    remaining = client.get(f"/chains/{chain_id}/attestations").json()
    caught = post_verify(client, {"chain": [a["envelope"] for a in remaining], "checkpoint": saved["checkpoint"]}).json()
    assert caught["ok"] is False and caught["error"]["code"] == "truncated"
    pinned = client.get(f"/chains/{chain_id}/verify",
                        params={"pinned_seq": saved["head"]["seq"], "pinned_hash": saved["head"]["record_hash"]}).json()
    assert pinned["ok"] is False and pinned["error"]["code"] == "truncated"
