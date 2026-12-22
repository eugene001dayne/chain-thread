import json
import sqlite3
import threading

import pytest

from chainthread.attest import dsse
from chainthread.attest.canonical import sha256_hex
from chainthread.attest.keys import generate_private_key, key_id
from chainthread.attest.statement import attest, parse_statement
from chainthread.attest.store import _MIGRATIONS, SCHEMA_VERSION, Store, StoreError
from chainthread.evaluate import serialize_violations
from chainthread.server.service import MAX_BODY_BYTES, MAX_PAYLOAD_DEPTH, Service, ServiceError


@pytest.fixture()
def key():
    return generate_private_key()


@pytest.fixture()
def store(tmp_path):
    return Store(tmp_path / "ct.db")


@pytest.fixture()
def svc(store, key):
    return Service(store, key, version="0.11.0-test")


@pytest.fixture()
def chain(svc):
    return svc.create_chain({"name": "demo"})


def trusted(key):
    return {key_id(key.public_key()): key.public_key()}


def envelope_body(chain_id, **overrides):
    body = {
        "chain_id": chain_id,
        "sender_id": "agent-a", "sender_role": "planner",
        "receiver_id": "agent-b", "receiver_role": "executor",
        "summary": "hand off a task",
        "payload": {"amount": 50, "currency": "USD"},
    }
    body.update(overrides)
    return json.dumps(body).encode("utf-8")


def record_of(attestation):
    return parse_statement(dsse.parse_envelope(attestation["envelope"]).payload)


def rows(store, sql, params=()):
    con = sqlite3.connect(store.path)
    try:
        return con.execute(sql, params).fetchall()
    finally:
        con.close()


STRICT = {"required_fields": ["amount"], "assertions": [{"field": "amount", "type": "range", "value": {"max": 10}}]}


# ---------- chains ----------

def test_create_and_read_chains(svc):
    chain = svc.create_chain({"name": "Payments", "description": "d", "tags": {"team": "x"}})
    assert set(chain) == {"chain_id", "name", "description", "tags", "created_at"}
    assert svc.get_chain(chain["chain_id"])["tags"] == {"team": "x"}
    assert svc.get_chain(chain["chain_id"])["attestations"] == 0
    assert [c["chain_id"] for c in svc.list_chains()] == [chain["chain_id"]]


def test_chain_defaults(svc):
    chain = svc.create_chain({"name": "n"})
    assert chain["description"] == "" and chain["tags"] == {}


@pytest.mark.parametrize(
    "data",
    [
        None, [], "x", {}, {"name": ""}, {"name": 5}, {"name": "x" * 201},
        {"name": "n", "extra": 1}, {"name": "n", "description": 5},
        {"name": "n", "tags": []}, {"name": "n", "tags": {"a": 1}},
        {"name": "n", "tags": {str(i): "v" for i in range(21)}},
        {"name": "bad\nname"},
    ],
)
def test_invalid_chains_are_rejected(svc, data):
    with pytest.raises(ServiceError) as err:
        svc.create_chain(data)
    assert err.value.status == 422


def test_unknown_chain_is_404(svc):
    with pytest.raises(ServiceError) as err:
        svc.get_chain("nope")
    assert (err.value.status, err.value.code) == (404, "chain_not_found")


# ---------- creating envelopes: the happy path ----------

def test_envelope_is_evaluated_stored_and_attested(svc, store, key, chain):
    result = svc.create_envelope(envelope_body(chain["chain_id"]))
    assert result["status"] == "delivered" and result["contract_passed"] is True
    assert result["violations"] == [] and "reason" not in result
    att = result["attestation"]
    assert att["seq"] == 1 and att["chain_id"] == chain["chain_id"]
    assert store.verify(chain["chain_id"], trusted(key)).ok
    record = record_of(att)
    assert record.result == "pass" and record.violation_count == 0
    assert record.evaluator_version == "0.11.0-test" and record.envelope_id == result["envelope_id"]


def test_the_attestation_commits_to_the_stored_bytes(svc, chain):
    raw = (b'{"chain_id":"%s","sender_id":"a","sender_role":"r","receiver_id":"b","receiver_role":"s",'
           b'"summary":"x","payload":{ "b" : 1.0,"a":"caf\\u00e9" },'
           b'"contract":{"required_fields":["a"],"on_fail":"block"}}' % chain["chain_id"].encode())
    result = svc.create_envelope(raw)
    view = svc.get_envelope(result["envelope_id"])
    exact = b'{ "b" : 1.0,"a":"caf\\u00e9" }'
    record = record_of(result["attestation"])
    assert record.input_sha256 == sha256_hex(exact) == view["payload_sha256"]
    evaluation = view["evaluations"][0]
    assert record.contract_sha256 == evaluation["contract_sha256"]
    assert record.violations_sha256 == evaluation["violations_sha256"]
    assert view["payload"] == {"b": 1.0, "a": "caf\u00e9"}


def test_floats_and_large_numbers_in_payloads_are_accepted(svc, chain):
    body = envelope_body(chain["chain_id"], payload={"confidence": 0.92, "n": 12345678901234567890})
    assert svc.create_envelope(body)["status"] == "delivered"


@pytest.mark.parametrize(
    "on_fail, expected",
    [("block", "blocked"), ("escalate", "escalate"), ("log_and_proceed", "log_and_proceed")],
)
def test_every_outcome_is_stored_and_attested(svc, store, key, chain, on_fail, expected):
    contract = dict(STRICT, on_fail=on_fail)
    result = svc.create_envelope(envelope_body(chain["chain_id"], contract=contract))
    assert result["status"] == expected and result["on_fail"] == on_fail
    assert result["contract_passed"] is False and result["reason"] == "Contract validation failed"
    record = record_of(result["attestation"])
    assert record.result == "fail" and record.violation_count == len(result["violations"]) == 1
    # even a blocked handoff exists in the stored history (decision API1)
    assert svc.get_envelope(result["envelope_id"])["status"] == expected
    assert store.verify(chain["chain_id"], trusted(key)).ok


def test_envelope_without_a_contract_passes(svc, chain):
    assert svc.create_envelope(envelope_body(chain["chain_id"], contract=None))["status"] == "delivered"


def test_pii_is_detected_and_stored(svc, chain):
    payload = {"note": "mail a@b.co", "list": ["call 555-123-4567"]}
    result = svc.create_envelope(envelope_body(chain["chain_id"], payload=payload))
    assert result["pii_detected"] is True
    assert result["pii_findings"] == {"note": ["email"], "list": {"[0]": ["phone"]}}
    view = svc.get_envelope(result["envelope_id"])
    assert view["pii_detected"] is True and view["pii_findings"] == result["pii_findings"]


def test_sequence_numbers_follow_the_chain(svc, chain):
    seqs = [svc.create_envelope(envelope_body(chain["chain_id"]))["attestation"]["seq"] for _ in range(4)]
    assert seqs == [1, 2, 3, 4]
    assert svc.get_chain(chain["chain_id"])["attestations"] == 4


# ---------- rejecting bad requests (and writing nothing) ----------

def _mutate(change):
    def build(chain_id):
        body = json.loads(envelope_body(chain_id))
        change(body)
        return json.dumps(body).encode()
    return build


BAD_REQUESTS = [
    ("missing chain_id", _mutate(lambda b: b.pop("chain_id")), 422),
    ("missing payload", _mutate(lambda b: b.pop("payload")), 422),
    ("missing sender_id", _mutate(lambda b: b.pop("sender_id")), 422),
    ("missing summary", _mutate(lambda b: b.pop("summary")), 422),
    ("unknown field", _mutate(lambda b: b.update(extra=1)), 422),
    ("top-level on_fail", _mutate(lambda b: b.update(on_fail="block")), 422),
    ("sender_id not a string", _mutate(lambda b: b.update(sender_id=5)), 422),
    ("empty sender_role", _mutate(lambda b: b.update(sender_role="")), 422),
    ("payload not an object", _mutate(lambda b: b.update(payload=[1])), 422),
    ("payload is text", _mutate(lambda b: b.update(payload="x")), 422),
    ("policy_envelope not an object", _mutate(lambda b: b.update(policy_envelope=[1])), 422),
    ("provenance not a list", _mutate(lambda b: b.update(provenance={})), 422),
    ("provenance entry unknown key", _mutate(lambda b: b.update(provenance=[{"field": "a", "source": "x", "bad": 1}])), 422),
    ("provenance confidence text", _mutate(lambda b: b.update(provenance=[{"field": "a", "source": "x", "confidence": "high"}])), 422),
    ("contract typo", _mutate(lambda b: b.update(contract={"required_field": ["a"]})), 422),
    ("contract unknown assertion", _mutate(lambda b: b.update(contract={"assertions": [{"field": "a", "type": "regx", "value": "x"}]})), 422),
    ("contract bad on_fail", _mutate(lambda b: b.update(contract={"on_fail": "ignore"})), 422),
]


@pytest.mark.parametrize("label, build, status", BAD_REQUESTS, ids=[b[0] for b in BAD_REQUESTS])
def test_invalid_requests_are_rejected_and_leave_no_trace(svc, store, chain, label, build, status):
    with pytest.raises(ServiceError) as err:
        svc.create_envelope(build(chain["chain_id"]))
    assert err.value.status == status
    assert rows(store, "SELECT COUNT(*) FROM envelopes")[0][0] == 0
    assert rows(store, "SELECT COUNT(*) FROM attestations")[0][0] == 0


def test_top_level_on_fail_explains_where_it_went(svc, chain):
    with pytest.raises(ServiceError, match="contract"):
        svc.create_envelope(envelope_body(chain["chain_id"], on_fail="block"))


@pytest.mark.parametrize(
    "raw",
    [
        b"", b"not json", b"[]", b'"x"', b"{",
        b'{"payload":{"a":1,"a":2}}',
        b'{"payload":{"a":NaN}}',
    ],
)
def test_malformed_bodies_are_rejected(svc, raw):
    with pytest.raises(ServiceError) as err:
        svc.create_envelope(raw)
    assert err.value.status == 422


def test_duplicate_keys_cannot_hide_a_second_payload(svc, chain):
    raw = envelope_body(chain["chain_id"])[:-1] + b',"payload":{"amount":1}}'
    with pytest.raises(ServiceError) as err:
        svc.create_envelope(raw)
    assert err.value.code == "invalid_json"


def test_oversized_bodies_get_413(svc, chain):
    with pytest.raises(ServiceError) as err:
        svc.create_envelope(b" " * (MAX_BODY_BYTES + 1))
    assert err.value.status == 413


def test_over_nested_payloads_are_rejected(svc, chain):
    deep = value = {}
    for _ in range(MAX_PAYLOAD_DEPTH):
        value["k"] = {}
        value = value["k"]
    with pytest.raises(ServiceError) as err:
        svc.create_envelope(envelope_body(chain["chain_id"], payload=deep))
    assert err.value.code == "payload_too_deep"
    ok = value2 = {}
    for _ in range(MAX_PAYLOAD_DEPTH - 1):
        value2["k"] = {}
        value2 = value2["k"]
    assert svc.create_envelope(envelope_body(chain["chain_id"], payload=ok))["status"] == "delivered"


@pytest.mark.parametrize("chain_id", ["does-not-exist", "x'; DROP TABLE chains;--", "a" * 128])
def test_envelope_for_an_unknown_chain_is_404(svc, store, chain_id):
    with pytest.raises(ServiceError) as err:
        svc.create_envelope(envelope_body(chain_id))
    assert (err.value.status, err.value.code) == (404, "chain_not_found")
    assert rows(store, "SELECT COUNT(*) FROM chains")[0][0] == 0


# ---------- atomicity ----------

def test_a_signing_failure_writes_nothing(svc, store, chain, monkeypatch):
    import chainthread.server.service as service_module

    def boom(*args, **kwargs):
        raise RuntimeError("signing failed")

    monkeypatch.setattr(service_module, "attest", boom)
    with pytest.raises(RuntimeError):
        svc.create_envelope(envelope_body(chain["chain_id"]))
    assert rows(store, "SELECT COUNT(*) FROM envelopes")[0][0] == 0
    assert rows(store, "SELECT COUNT(*) FROM attestations")[0][0] == 0


def test_a_failure_after_the_attestation_rolls_everything_back(svc, store, chain):
    con = sqlite3.connect(store.path)
    con.execute("CREATE TRIGGER fail_eval BEFORE INSERT ON evaluations "
                "BEGIN SELECT RAISE(ABORT, 'boom'); END")
    con.commit()
    con.close()
    with pytest.raises(sqlite3.IntegrityError):
        svc.create_envelope(envelope_body(chain["chain_id"]))
    assert rows(store, "SELECT COUNT(*) FROM envelopes")[0][0] == 0
    assert rows(store, "SELECT COUNT(*) FROM attestations")[0][0] == 0


def test_concurrent_requests_keep_one_unforked_chain(svc, store, key, chain):
    errors = []

    def worker():
        try:
            for _ in range(6):
                svc.create_envelope(envelope_body(chain["chain_id"]))
        except Exception as exc:  # pragma: no cover
            errors.append(exc)

    threads = [threading.Thread(target=worker) for _ in range(6)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert not errors
    assert svc.get_chain(chain["chain_id"])["attestations"] == 36
    assert rows(store, "SELECT COUNT(*) FROM evaluations")[0][0] == 36
    assert store.verify(chain["chain_id"], trusted(key)).ok


# ---------- reading ----------

def test_get_envelope(svc, chain):
    result = svc.create_envelope(envelope_body(chain["chain_id"], summary="hello",
        provenance=[{"field": "amount", "source": "tool_call", "tool_name": "calc", "confidence": 0.9}],
        policy_envelope={"allow": ["read"]}))
    view = svc.get_envelope(result["envelope_id"])
    assert view["sender_id"] == "agent-a" and view["summary"] == "hello"
    assert view["provenance"][0]["tool_name"] == "calc"
    assert view["policy_envelope"] == {"allow": ["read"]}
    assert view["payload"] == {"amount": 50, "currency": "USD"}
    assert [e["seq"] for e in view["evaluations"]] == [1]
    with pytest.raises(ServiceError) as err:
        svc.get_envelope("missing")
    assert err.value.status == 404


def test_list_envelopes_in_order_with_paging(svc, chain):
    ids = [svc.create_envelope(envelope_body(chain["chain_id"]))["envelope_id"] for _ in range(5)]
    assert [e["envelope_id"] for e in svc.list_envelopes(chain["chain_id"])] == ids
    assert [e["envelope_id"] for e in svc.list_envelopes(chain["chain_id"], limit=2, offset=1)] == ids[1:3]
    with pytest.raises(ServiceError) as err:
        svc.list_envelopes("missing")
    assert err.value.status == 404
    for bad in ({"limit": 0}, {"limit": 501}, {"offset": -1}):
        with pytest.raises(ServiceError) as err:
            svc.list_envelopes(chain["chain_id"], **bad)
        assert err.value.status == 422


def test_revalidating_adds_an_attestation_and_changes_nothing_else(svc, store, key, chain):
    created = svc.create_envelope(envelope_body(chain["chain_id"], contract=dict(STRICT, on_fail="block")))
    again = svc.revalidate(created["envelope_id"])
    assert again["contract_passed"] is False and again["attestation"]["seq"] == 2
    assert record_of(again["attestation"]).result == "fail"
    view = svc.get_envelope(created["envelope_id"])
    assert view["status"] == "blocked"  # the envelope itself is unchanged
    assert [(e["seq"], e["trigger"]) for e in view["evaluations"]] == [(1, "create"), (2, "revalidate")]
    assert record_of(again["attestation"]).input_sha256 == record_of(created["attestation"]).input_sha256
    assert store.verify(chain["chain_id"], trusted(key)).ok
    with pytest.raises(ServiceError) as err:
        svc.revalidate("missing")
    assert err.value.status == 404


def test_violations_list_failed_evaluations_only(svc, chain):
    svc.create_envelope(envelope_body(chain["chain_id"]))
    blocked = svc.create_envelope(envelope_body(chain["chain_id"], contract=dict(STRICT, on_fail="block")))
    warned = svc.create_envelope(envelope_body(chain["chain_id"], contract=dict(STRICT, on_fail="log_and_proceed")))
    other = svc.create_chain({"name": "other"})
    svc.create_envelope(envelope_body(other["chain_id"], contract=dict(STRICT)))
    listed = svc.list_violations(chain["chain_id"])
    assert {v["envelope_id"] for v in listed} == {blocked["envelope_id"], warned["envelope_id"]}
    severities = {v["envelope_id"]: v["severity"] for v in listed}
    assert severities[blocked["envelope_id"]] == "critical" and severities[warned["envelope_id"]] == "warning"
    assert all(v["violations"] and v["violation_type"] == "contract_failure" for v in listed)
    assert len(svc.list_violations()) == 3
    assert len(svc.list_violations(limit=1)) == 1
    with pytest.raises(ServiceError):
        svc.list_violations(limit=0)


# ---------- database guards and migration ----------

@pytest.mark.parametrize("table", ["chains", "envelopes", "evaluations"])
@pytest.mark.parametrize("verb", ["UPDATE", "DELETE"])
def test_history_tables_are_append_only(svc, store, chain, table, verb):
    svc.create_envelope(envelope_body(chain["chain_id"]))
    con = sqlite3.connect(store.path)
    sql = {"UPDATE": f"UPDATE {table} SET created_at = 'x'", "DELETE": f"DELETE FROM {table}"}[verb]
    with pytest.raises(sqlite3.IntegrityError, match="append-only"):
        con.execute(sql)
    con.close()


def test_an_evaluation_needs_a_real_attestation(svc, store, chain):
    created = svc.create_envelope(envelope_body(chain["chain_id"]))
    con = sqlite3.connect(store.path)
    con.execute("PRAGMA foreign_keys = ON")
    with pytest.raises(sqlite3.IntegrityError):
        con.execute(
            "INSERT INTO evaluations VALUES (?, 99, ?, 'create', x'7b7d', x'5b5d', 'pass', 'block', 't')",
            (chain["chain_id"], created["envelope_id"]),
        )
    con.close()


def test_a_fresh_database_is_at_the_current_schema(store):
    assert rows(store, "PRAGMA user_version")[0][0] == SCHEMA_VERSION == 3


def test_a_version_1_database_is_upgraded_and_keeps_its_attestations(tmp_path, key):
    path = tmp_path / "old.db"
    con = sqlite3.connect(path)
    for statement in _MIGRATIONS[1]:
        con.execute(statement)
    con.execute("PRAGMA user_version = 1")
    envelope = attest(
        key, chain_id="legacy", envelope_id="e1", seq=1, prev=None, issued_at="2026-12-12T10:00:00.000Z",
        input_sha256=sha256_hex(b"i"), contract_sha256=sha256_hex(b"c"), result="pass",
        violation_count=0, violations_sha256=sha256_hex(serialize_violations([])), evaluator_version="0.10.0",
    )
    record = parse_statement(dsse.parse_envelope(envelope).payload)
    con.execute(
        "INSERT INTO attestations VALUES ('legacy', 1, ?, NULL, ?, ?, ?, 't')",
        (record.record_hash, record.kid, record.issued_at, json.dumps(envelope)),
    )
    con.commit()
    con.close()

    upgraded = Store(path)
    assert rows(upgraded, "PRAGMA user_version")[0][0] == SCHEMA_VERSION
    assert upgraded.head("legacy").seq == 1
    assert upgraded.verify("legacy", trusted(key)).ok
    names = {r[0] for r in rows(upgraded, "SELECT name FROM sqlite_master WHERE type = 'table'")}
    assert {"attestations", "chains", "envelopes", "evaluations", "api_keys"} <= names


def test_a_version_2_database_is_upgraded_with_its_data_and_gains_api_keys(tmp_path, key):
    path = tmp_path / "v2.db"
    con = sqlite3.connect(path)
    for target in (1, 2):
        for statement in _MIGRATIONS[target]:
            con.execute(statement)
    con.execute("PRAGMA user_version = 2")
    con.execute("INSERT INTO chains VALUES ('c1', 'old', '', '{}', '2026-12-15T00:00:00.000Z')")
    con.commit()
    con.close()

    upgraded = Store(path)
    assert rows(upgraded, "PRAGMA user_version")[0][0] == SCHEMA_VERSION
    assert rows(upgraded, "SELECT chain_id FROM chains")[0][0] == "c1"
    assert rows(upgraded, "SELECT COUNT(*) FROM api_keys")[0][0] == 0


def test_reopening_a_current_database_changes_nothing(store, key):
    Service(store, key).create_chain({"name": "n"})
    again = Store(store.path)
    assert rows(again, "PRAGMA user_version")[0][0] == SCHEMA_VERSION
    assert rows(again, "SELECT COUNT(*) FROM chains")[0][0] == 1


def test_a_database_from_the_future_is_refused(store):
    con = sqlite3.connect(store.path)
    con.execute(f"PRAGMA user_version = {SCHEMA_VERSION + 1}")
    con.close()
    with pytest.raises(StoreError, match="newer"):
        Store(store.path)
