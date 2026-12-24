import copy
import json

import pytest
from fastapi.testclient import TestClient

from chainthread.attest.keys import generate_private_key
from chainthread.attest.store import Store
from chainthread.server.app import create_app
from chainthread.server.auth import ApiKeys
from chainthread.server.service import MAX_BODY_BYTES, MAX_PAYLOAD_DEPTH, Service, ServiceError

JSON = {"content-type": "application/json"}
EMAIL = "alice@example.com"


@pytest.fixture()
def store(tmp_path):
    return Store(tmp_path / "ct.db")


@pytest.fixture()
def service(store):
    return Service(store, generate_private_key(), version="0.11.0-test")


@pytest.fixture()
def secret(store):
    return ApiKeys(store).create("tests")[1]


@pytest.fixture()
def app(service, store):
    return create_app(service, api_keys=ApiKeys(store))


@pytest.fixture()
def client(app, secret):
    return TestClient(app, headers={"Authorization": f"Bearer {secret}"}, raise_server_exceptions=False)


def post(client, path, body, **kwargs):
    return client.post(path, content=json.dumps(body), headers=JSON, **kwargs)


def nested(levels):
    """A payload whose nesting is exactly `levels` objects deep."""
    value = {}
    for _ in range(levels - 1):
        value = {"a": value}
    return value


def row_counts(store):
    with store.reader() as con:
        return tuple(
            con.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0]
            for table in ("chains", "envelopes", "evaluations", "attestations")
        )


# ---------- scan ----------

def test_scan_reports_the_kinds_found_mirroring_the_payload(client):
    response = post(client, "/pii/scan", {"payload": {
        "note": f"write to {EMAIL}", "nested": {"phone": "call 555-123-4567"}, "clean": "hello",
    }})
    assert response.status_code == 200
    assert response.json() == {
        "pii_detected": True,
        "findings": {"note": ["email"], "nested": {"phone": ["phone"]}},
        "fields_affected": ["note", "nested"],
    }


def test_scan_looks_inside_lists_and_keys_findings_by_position(client):
    body = post(client, "/pii/scan", {"payload": {"people": [{"mail": EMAIL}, "nothing here", "call 555-123-4567"]}}).json()
    assert body["findings"] == {"people": {"[0]": {"mail": ["email"]}, "[2]": ["phone"]}}
    assert body["fields_affected"] == ["people"]


def test_scan_never_repeats_the_personal_data_it_found(client):
    text = post(client, "/pii/scan", {"payload": {"note": f"write to {EMAIL}"}, "redact": False}).text
    assert EMAIL not in text and "alice" not in text


def test_a_clean_payload_reports_nothing(client):
    body = post(client, "/pii/scan", {"payload": {"note": "hello", "n": 3}}).json()
    assert body == {"pii_detected": False, "findings": {}, "fields_affected": []}


def test_an_empty_payload_is_fine(client):
    assert post(client, "/pii/scan", {"payload": {}}).json()["pii_detected"] is False


def test_scan_can_also_return_the_redacted_copy(client):
    body = post(client, "/pii/scan", {"payload": {"note": f"write to {EMAIL}"}, "redact": True}).json()
    assert body["redacted_payload"] == {"note": "write to [REDACTED_EMAIL]"}
    assert EMAIL not in json.dumps(body["redacted_payload"])


def test_redact_false_adds_nothing(client):
    body = post(client, "/pii/scan", {"payload": {"note": EMAIL}, "redact": False}).json()
    assert "redacted_payload" not in body


@pytest.mark.parametrize("value", ["yes", "true", 1, 0, None, [], {}])
def test_redact_must_be_a_real_boolean(client, value):
    response = post(client, "/pii/scan", {"payload": {}, "redact": value})
    assert response.status_code == 422
    assert response.json()["error"]["code"] == "invalid_field"


# ---------- redact ----------

def test_redact_returns_a_redacted_copy_and_the_field_names(client):
    body = post(client, "/pii/redact", {"payload": {"note": f"write to {EMAIL}", "other": "fine"}}).json()
    assert body == {"original_fields": ["note", "other"],
                    "redacted_payload": {"note": "write to [REDACTED_EMAIL]", "other": "fine"}}


def test_redact_keeps_other_json_values_and_handles_lists(client):
    payload = {"n": 1, "score": 0.5, "ok": True, "nothing": None, "rows": [{"mail": EMAIL}, "call 555-123-4567", 7]}
    redacted = post(client, "/pii/redact", {"payload": payload}).json()["redacted_payload"]
    assert redacted["n"] == 1 and redacted["score"] == 0.5 and redacted["ok"] is True and redacted["nothing"] is None
    assert redacted["rows"] == [{"mail": "[REDACTED_EMAIL]"}, "call [REDACTED_PHONE]", 7]


def test_redact_takes_no_redact_flag(client):
    response = post(client, "/pii/redact", {"payload": {"note": EMAIL}, "redact": True})
    assert response.status_code == 422 and "redact" in response.json()["error"]["message"]


def test_the_old_body_shape_is_refused(client):
    # The original /pii/redact took the payload itself as the body (API34).
    response = post(client, "/pii/redact", {"note": EMAIL})
    assert response.status_code == 422
    assert response.json()["error"]["code"] == "invalid_field"


# ---------- validation, shared by both routes ----------

@pytest.mark.parametrize("path", ["/pii/scan", "/pii/redact"])
class TestBadRequests:
    def test_unknown_fields(self, client, path):
        response = post(client, path, {"payload": {}, "extra": 1})
        assert response.status_code == 422 and "extra" in response.json()["error"]["message"]

    def test_a_missing_payload(self, client, path):
        assert post(client, path, {}).status_code == 422

    @pytest.mark.parametrize("payload", [[], "text", 5, None, True])
    def test_a_payload_that_is_not_an_object(self, client, path, payload):
        response = post(client, path, {"payload": payload})
        assert response.status_code == 422 and response.json()["error"]["code"] == "invalid_field"

    @pytest.mark.parametrize("body", [[], "text", 5, None])
    def test_a_body_that_is_not_an_object(self, client, path, body):
        response = post(client, path, body)
        assert response.status_code == 422 and response.json()["error"]["code"] == "invalid_body"

    def test_nesting_at_the_limit_is_accepted_and_beyond_it_refused(self, client, path):
        assert post(client, path, {"payload": nested(MAX_PAYLOAD_DEPTH)}).status_code == 200
        response = post(client, path, {"payload": nested(MAX_PAYLOAD_DEPTH + 1)})
        assert response.status_code == 422 and response.json()["error"]["code"] == "payload_too_deep"

    def test_the_content_type_must_be_json(self, client, path):
        response = client.post(path, content=b'{"payload": {}}', headers={"content-type": "text/plain"})
        assert response.status_code == 415

    def test_oversized_bodies_are_refused(self, client, path):
        response = client.post(path, content=b" " * (MAX_BODY_BYTES + 1), headers=JSON)
        assert response.status_code == 413

    @pytest.mark.parametrize("raw", [b"{", b'{"payload": {}, "payload": {}}', b'{"payload": {"x": NaN}}', b"\xff\xfe"])
    def test_invalid_json_is_refused_with_the_usual_shape(self, client, path, raw):
        response = client.post(path, content=raw, headers=JSON)
        assert response.status_code == 422
        assert response.json()["error"]["code"] == "invalid_json"

    def test_a_key_is_required(self, app, path):
        response = TestClient(app).post(path, content=b'{"payload": {}}', headers=JSON)
        assert response.status_code == 401


# ---------- nothing is kept ----------

def test_neither_route_stores_or_attests_anything(client, store):
    before = row_counts(store)
    post(client, "/pii/scan", {"payload": {"note": EMAIL}, "redact": True})
    post(client, "/pii/redact", {"payload": {"note": EMAIL}})
    post(client, "/pii/scan", {"payload": {"note": "bad"}, "redact": "no"})
    assert row_counts(store) == before == (0, 0, 0, 0)


def test_the_service_does_not_change_the_payload_it_is_given(service):
    payload = {"note": f"mail {EMAIL}", "rows": [{"m": EMAIL}]}
    snapshot = copy.deepcopy(payload)
    service.scan_pii({"payload": payload, "redact": True})
    service.redact_pii({"payload": payload})
    assert payload == snapshot


def test_the_service_refuses_what_the_routes_refuse(service):
    for call in (service.scan_pii, service.redact_pii):
        with pytest.raises(ServiceError) as info:
            call([])
        assert info.value.status == 422
