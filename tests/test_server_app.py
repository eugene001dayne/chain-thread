import asyncio
import json

import pytest
from fastapi.testclient import TestClient
from starlette.requests import Request

from chainthread.attest import dsse
from chainthread.attest.canonical import sha256_hex
from chainthread.attest.keys import generate_private_key, key_id
from chainthread.attest.statement import parse_statement
from chainthread.attest.store import SCHEMA_VERSION, Store
from chainthread.server import app as app_module
from chainthread.server.app import create_app
from chainthread.server.auth import ApiKeys
from chainthread.server.service import MAX_BODY_BYTES, Service

JSON = {"content-type": "application/json"}


@pytest.fixture()
def key():
    return generate_private_key()


@pytest.fixture()
def store(tmp_path):
    return Store(tmp_path / "ct.db")


@pytest.fixture()
def service(store, key):
    return Service(store, key, version="0.11.0-test")


@pytest.fixture()
def api_key(store):
    return ApiKeys(store).create("tests")[1]


@pytest.fixture()
def client(service, store, api_key):
    app = create_app(service, api_keys=ApiKeys(store))
    return TestClient(app, headers={"Authorization": f"Bearer {api_key}"}, raise_server_exceptions=False)


@pytest.fixture()
def chain_id(client):
    return client.post("/chains", json={"name": "demo"}).json()["chain_id"]


def envelope(chain_id, **overrides):
    body = {
        "chain_id": chain_id, "sender_id": "a", "sender_role": "planner",
        "receiver_id": "b", "receiver_role": "executor", "summary": "go",
        "payload": {"amount": 50},
    }
    body.update(overrides)
    return body


def post_envelope(client, chain_id, **overrides):
    return client.post("/envelopes", content=json.dumps(envelope(chain_id, **overrides)), headers=JSON)


STRICT = {"required_fields": ["amount"], "assertions": [{"field": "amount", "type": "range", "value": {"max": 10}}]}


def assert_error(response, status, code):
    assert response.status_code == status, response.text
    assert set(response.json()) == {"error"}
    assert response.json()["error"]["code"] == code
    assert isinstance(response.json()["error"]["message"], str)


# ---------- the API surface ----------

def test_the_route_surface_is_exactly_what_was_decided(client):
    paths = client.app.openapi()["paths"]
    surface = {(method.upper(), path) for path, item in paths.items() for method in item}
    assert surface == {
        ("GET", "/"), ("GET", "/health"),
        ("POST", "/chains"), ("GET", "/chains"), ("GET", "/chains/{chain_id}"),
        ("POST", "/envelopes"), ("GET", "/envelopes/{envelope_id}"),
        ("GET", "/chains/{chain_id}/envelopes"), ("POST", "/envelopes/{envelope_id}/validate"),
        ("GET", "/violations"),
        ("GET", "/.well-known/chainthread-keys"), ("GET", "/chains/{chain_id}/attestations"),
        ("GET", "/attestations/{chain_id}/{seq}"), ("GET", "/chains/{chain_id}/head"),
        ("GET", "/chains/{chain_id}/bundle"), ("GET", "/chains/{chain_id}/verify"), ("POST", "/verify"),
        ("POST", "/pii/scan"), ("POST", "/pii/redact"),
    }


def test_request_bodies_are_documented(client):
    paths = client.app.openapi()["paths"]
    chain_schema = paths["/chains"]["post"]["requestBody"]["content"]["application/json"]["schema"]
    envelope_schema = paths["/envelopes"]["post"]["requestBody"]["content"]["application/json"]["schema"]
    scan_schema = paths["/pii/scan"]["post"]["requestBody"]["content"]["application/json"]["schema"]
    redact_schema = paths["/pii/redact"]["post"]["requestBody"]["content"]["application/json"]["schema"]
    assert scan_schema["required"] == ["payload"] and redact_schema["required"] == ["payload"]
    assert set(scan_schema["properties"]) == {"payload", "redact"} and set(redact_schema["properties"]) == {"payload"}
    assert chain_schema["required"] == ["name"]
    assert set(envelope_schema["required"]) == {
        "chain_id", "sender_id", "sender_role", "receiver_id", "receiver_role", "summary", "payload",
    }


# ---------- root and health ----------

def test_root(client):
    body = client.get("/").json()
    assert body["name"] == "ChainThread" and body["docs"] is None


def test_health_reports_the_database_and_signing_key(client, key):
    body = client.get("/health").json()
    assert body == {
        "status": "ok", "database": "ok", "schema_version": SCHEMA_VERSION,
        "signing_key_id": key_id(key.public_key()),
    }


def test_health_says_unavailable_when_the_database_is_not_reachable(service, client, monkeypatch):
    def broken():
        raise RuntimeError("secret /home/user/path failure")

    monkeypatch.setattr(service, "health", broken)
    response = client.get("/health")
    assert_error(response, 503, "unavailable")
    assert "secret" not in response.text and "/home" not in response.text


# ---------- a whole flow over HTTP ----------

def test_full_flow(client, store, key, chain_id):
    created = post_envelope(client, chain_id, contract=dict(STRICT, on_fail="block"))
    assert created.status_code == 200
    result = created.json()
    assert result["status"] == "blocked" and result["attestation"]["seq"] == 1
    env_id = result["envelope_id"]

    view = client.get(f"/envelopes/{env_id}").json()
    assert view["status"] == "blocked" and view["payload"] == {"amount": 50}

    listed = client.get(f"/chains/{chain_id}/envelopes").json()
    assert [e["envelope_id"] for e in listed] == [env_id]

    again = client.post(f"/envelopes/{env_id}/validate")
    assert again.status_code == 200 and again.json()["attestation"]["seq"] == 2

    violations = client.get("/violations", params={"chain_id": chain_id}).json()
    assert len(violations) == 2 and {v["trigger"] for v in violations} == {"create", "revalidate"}

    chains = client.get("/chains").json()
    assert chains[0]["attestations"] == 2
    assert client.get(f"/chains/{chain_id}").json()["attestations"] == 2
    assert store.verify(chain_id, {key_id(key.public_key()): key.public_key()}).ok


def test_the_attested_input_is_the_exact_bytes_sent_over_http(client, chain_id):
    raw = (
        '{"chain_id":"%s","sender_id":"a","sender_role":"r","receiver_id":"b","receiver_role":"s",'
        '"summary":"x","payload":{ "b" : 1.0,"a":"caf\\u00e9" , "n":1e2 }}' % chain_id
    ).encode()
    result = client.post("/envelopes", content=raw, headers=JSON).json()
    exact = b'{ "b" : 1.0,"a":"caf\\u00e9" , "n":1e2 }'
    record = parse_statement(dsse.parse_envelope(result["attestation"]["envelope"]).payload)
    view = client.get(f"/envelopes/{result['envelope_id']}").json()
    assert record.input_sha256 == sha256_hex(exact) == view["payload_sha256"]


def test_paging_and_filters(client, chain_id):
    ids = [post_envelope(client, chain_id).json()["envelope_id"] for _ in range(4)]
    page = client.get(f"/chains/{chain_id}/envelopes", params={"limit": 2, "offset": 1}).json()
    assert [e["envelope_id"] for e in page] == ids[1:3]
    other = client.post("/chains", json={"name": "other"}).json()["chain_id"]
    post_envelope(client, other, contract=STRICT)
    assert client.get("/violations", params={"chain_id": chain_id}).json() == []
    assert len(client.get("/violations", params={"chain_id": other}).json()) == 1


def test_responses_are_json_and_not_cacheable(client, chain_id):
    for response in (client.get("/health"), client.get("/chains"), client.get("/nope"),
                     post_envelope(client, chain_id)):
        assert response.headers["content-type"].startswith("application/json")
        assert response.headers["cache-control"] == "no-store"
        assert response.headers["x-content-type-options"] == "nosniff"


# ---------- errors all look the same ----------

def test_unknown_route_and_wrong_method(client):
    assert_error(client.get("/nope"), 404, "not_found")
    assert_error(client.delete("/chains"), 405, "method_not_allowed")


def test_unknown_things_are_404(client, chain_id):
    assert_error(client.get("/chains/missing"), 404, "chain_not_found")
    assert_error(client.get("/envelopes/missing"), 404, "envelope_not_found")
    assert_error(client.get("/chains/missing/envelopes"), 404, "chain_not_found")
    assert_error(client.post("/envelopes/missing/validate"), 404, "envelope_not_found")
    assert_error(post_envelope(client, "missing"), 404, "chain_not_found")


def test_bad_query_parameters(client, chain_id):
    response = client.get(f"/chains/{chain_id}/envelopes", params={"limit": "abc"})
    assert_error(response, 422, "invalid_request")
    assert response.json()["error"]["problems"][0]["where"].endswith("limit")
    assert_error(client.get(f"/chains/{chain_id}/envelopes", params={"limit": 0}), 422, "invalid_paging")
    assert_error(client.get("/violations", params={"offset": -1}), 422, "invalid_paging")


@pytest.mark.parametrize("headers", [{}, {"content-type": "text/plain"}, {"content-type": "application/xml"}])
def test_posts_must_declare_json(client, chain_id, headers):
    body = json.dumps(envelope(chain_id))
    assert_error(client.post("/envelopes", content=body, headers=headers), 415, "unsupported_media_type")
    assert_error(client.post("/chains", content='{"name":"x"}', headers=headers), 415, "unsupported_media_type")


def test_a_charset_parameter_is_fine(client, chain_id):
    response = client.post("/envelopes", content=json.dumps(envelope(chain_id)),
                           headers={"content-type": "application/json; charset=utf-8"})
    assert response.status_code == 200


@pytest.mark.parametrize(
    "raw, code",
    [
        (b"not json", "invalid_json"),
        (b"", "invalid_json"),
        (b'{"payload":{"a":1,"a":2}}', "invalid_json"),
        (b'{"payload":{"a":NaN}}', "invalid_json"),
        (b"[]", "invalid_body"),
    ],
)
def test_bad_bodies_are_422(client, raw, code):
    assert_error(client.post("/envelopes", content=raw, headers=JSON), 422, code)


def test_chain_bodies_are_validated(client):
    assert_error(client.post("/chains", content=b"[]", headers=JSON), 422, "invalid_body")
    assert_error(client.post("/chains", content=b'{"name":""}', headers=JSON), 422, "invalid_field")
    assert_error(client.post("/chains", content=b'{"name":"x","extra":1}', headers=JSON), 422, "invalid_field")
    assert_error(client.post("/chains", content=b"nope", headers=JSON), 422, "invalid_json")


def test_envelope_validation_errors_come_through(client, chain_id):
    assert_error(post_envelope(client, chain_id, on_fail="block"), 422, "invalid_field")
    assert_error(post_envelope(client, chain_id, contract={"required_field": ["a"]}), 422, "invalid_contract")
    assert_error(post_envelope(client, chain_id, payload=[1]), 422, "invalid_field")


def test_oversized_body_is_refused_by_its_declared_length(client, chain_id):
    response = client.post("/envelopes", content=b" " * (MAX_BODY_BYTES + 1), headers=JSON)
    assert_error(response, 413, "body_too_large")


def test_oversized_streamed_body_is_refused_without_a_length(client, chain_id):
    def chunks():
        for _ in range(MAX_BODY_BYTES // 65536 + 2):
            yield b" " * 65536

    response = client.post("/envelopes", content=chunks(), headers=JSON)  # sent chunked
    assert_error(response, 413, "body_too_large")


def test_a_large_body_under_the_limit_is_accepted(client, chain_id):
    big = "x" * 900_000
    response = post_envelope(client, chain_id, payload={"blob": big})
    assert response.status_code == 200


def test_a_malformed_content_length_is_a_clean_400():
    scope = {"type": "http", "method": "POST", "path": "/", "headers": [
        (b"content-type", b"application/json"), (b"content-length", b"abc")]}

    async def receive():
        return {"type": "http.request", "body": b"", "more_body": False}

    request = Request(scope, receive)
    with pytest.raises(Exception) as err:
        asyncio.run(app_module._read_body(request))
    assert err.value.status == 400 and err.value.code == "bad_content_length"


# ---------- unexpected failures ----------

def test_unexpected_errors_never_leak_details(service, client, monkeypatch):
    def boom():
        raise RuntimeError("secret database password hunter2")

    monkeypatch.setattr(service, "list_chains", boom)
    response = client.get("/chains")
    assert_error(response, 500, "internal_error")
    assert "hunter2" not in response.text and "Traceback" not in response.text
    assert response.json()["error"]["message"] == "Internal server error"


def test_a_huge_declared_length_is_refused_before_reading_anything():
    scope = {"type": "http", "method": "POST", "path": "/", "headers": [
        (b"content-type", b"application/json"), (b"content-length", str(MAX_BODY_BYTES + 1).encode())]}

    async def receive():
        raise AssertionError("the body must not be read when the declared length is already too big")

    with pytest.raises(Exception) as err:
        asyncio.run(app_module._read_body(Request(scope, receive)))
    assert err.value.status == 413


def test_a_streamed_body_stops_being_read_at_the_limit():
    calls = {"n": 0}
    scope = {"type": "http", "method": "POST", "path": "/", "headers": [
        (b"content-type", b"application/json")]}

    async def receive():
        calls["n"] += 1
        assert calls["n"] < 100, "kept reading far past the size limit"
        return {"type": "http.request", "body": b" " * 65536, "more_body": True}

    with pytest.raises(Exception) as err:
        asyncio.run(app_module._read_body(Request(scope, receive)))
    assert err.value.status == 413
    assert calls["n"] <= MAX_BODY_BYTES // 65536 + 2
