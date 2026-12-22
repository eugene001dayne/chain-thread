import asyncio
import hashlib
import logging
import re
import sqlite3

import pytest
from fastapi.testclient import TestClient

from chainthread.attest.keys import generate_private_key
from chainthread.attest.store import Store
from chainthread.server import auth as auth_module
from chainthread.server.app import DOC_ROUTES, OPEN_ROUTES, check_origins, create_app
from chainthread.server.auth import ApiKeys, BearerAuthMiddleware, parse_bearer
from chainthread.server.service import Service

JSON = {"content-type": "application/json"}
FAKE = "ctk_" + "a" * 43  # well formed, never issued


@pytest.fixture()
def store(tmp_path):
    return Store(tmp_path / "ct.db")


@pytest.fixture()
def key():
    return generate_private_key()


@pytest.fixture()
def api_keys(store):
    return ApiKeys(store)


@pytest.fixture()
def secret(api_keys):
    return api_keys.create("tests")[1]


def build(store, key, api_keys, **options):
    return create_app(Service(store, key, version="0.11.0-test"), api_keys=api_keys, **options)


def bearer(secret):
    return {"Authorization": f"Bearer {secret}"}


@pytest.fixture()
def app(store, key, api_keys):
    return build(store, key, api_keys)


@pytest.fixture()
def anon(app):
    return TestClient(app, raise_server_exceptions=False)


@pytest.fixture()
def client(app, secret):
    return TestClient(app, headers=bearer(secret), raise_server_exceptions=False)


def raw(store):
    con = sqlite3.connect(store.path)
    con.row_factory = sqlite3.Row
    return con


def concrete(path):
    return re.sub(r"\{[^}]+\}", "x", path)


def api_routes(app, skip=frozenset()):
    return [
        (method, concrete(route.path))
        for route in app.routes
        if hasattr(route, "methods") and route.path not in skip
        for method in sorted(route.methods - {"HEAD", "OPTIONS"})
    ]


# ---------- the key store ----------

def test_a_new_key_has_the_documented_shape(api_keys):
    key_id, secret = api_keys.create("laptop")
    assert re.fullmatch(r"ctk_[A-Za-z0-9_-]{43}", secret)
    assert key_id == hashlib.sha256(secret.encode()).hexdigest()[:12]


def test_keys_are_random_and_distinct(api_keys):
    made = [api_keys.create(f"k{i}") for i in range(5)]
    assert len({secret for _, secret in made}) == 5
    assert len({key_id for key_id, _ in made}) == 5


def test_only_a_hash_is_stored_never_the_key(store, api_keys):
    key_id, secret = api_keys.create("laptop")
    con = raw(store)
    row = con.execute("SELECT * FROM api_keys").fetchone()
    con.close()
    assert row["key_hash"] == hashlib.sha256(secret.encode()).hexdigest()
    assert all(secret not in str(value) for value in tuple(row))
    for suffix in ("", "-wal", "-shm"):
        file = store.path.with_name(store.path.name + suffix)
        if file.exists():
            assert secret.encode() not in file.read_bytes()


def test_a_key_with_non_ascii_characters_is_just_refused(api_keys):
    api_keys.create("laptop")
    assert api_keys.verify("ctk_" + "\u00e9" * 43) is None


def test_a_valid_key_verifies_and_names_its_id(api_keys):
    key_id, secret = api_keys.create("laptop")
    assert api_keys.verify(secret) == key_id


@pytest.mark.parametrize("bad", ["", "ctk_", FAKE, "ctk_" + "a" * 42, "ctk_" + "a" * 44, "x" * 47, None, 5])
def test_anything_else_does_not_verify(api_keys, bad):
    api_keys.create("laptop")
    assert api_keys.verify(bad) is None


def test_the_right_key_is_found_among_several(api_keys):
    made = [api_keys.create(f"k{i}") for i in range(4)]
    for key_id, secret in made:
        assert api_keys.verify(secret) == key_id


def test_a_revoked_key_stops_working_at_once_and_others_keep_working(api_keys):
    first_id, first = api_keys.create("a")
    _, second = api_keys.create("b")
    assert api_keys.revoke(first_id) == "revoked"
    assert api_keys.verify(first) is None
    assert api_keys.verify(second) is not None


def test_revoking_twice_or_an_unknown_id_is_reported(api_keys):
    key_id, _ = api_keys.create("a")
    assert api_keys.revoke(key_id) == "revoked"
    assert api_keys.revoke(key_id) == "already_revoked"
    assert api_keys.revoke("nope") == "unknown"


def test_every_active_key_is_compared_with_compare_digest(api_keys, monkeypatch):
    made = [api_keys.create(f"k{i}") for i in range(3)]
    calls = []
    real = auth_module.hmac.compare_digest

    def counting(a, b):
        calls.append(1)
        return real(a, b)

    monkeypatch.setattr(auth_module.hmac, "compare_digest", counting)
    assert api_keys.verify(made[0][1]) == made[0][0]  # the first one matches...
    assert len(calls) == 3  # ...and all three are still compared
    calls.clear()
    assert api_keys.verify(FAKE) is None
    assert len(calls) == 3


def test_entries_list_keys_without_hashes_oldest_first(api_keys):
    first_id, _ = api_keys.create("one")
    second_id, _ = api_keys.create("two")
    api_keys.revoke(first_id)
    entries = api_keys.entries()
    assert [e["key_id"] for e in entries] == [first_id, second_id]
    assert all(set(e) == {"key_id", "label", "created_at", "revoked_at"} for e in entries)
    assert entries[0]["revoked_at"] is not None and entries[1]["revoked_at"] is None


def test_keys_made_in_the_same_millisecond_are_still_listed_in_creation_order(api_keys, monkeypatch):
    # Timestamps have millisecond resolution, so two keys can share one. A CI
    # run once listed such keys in random order (they were sorted by time, then
    # by their random id). Freeze the clock to force the tie, with enough keys
    # that a random order is all but certain to differ.
    monkeypatch.setattr(auth_module, "now_timestamp", lambda: "2026-12-22T00:00:00.000Z")
    made = [api_keys.create(f"k{i}")[0] for i in range(8)]
    assert [e["key_id"] for e in api_keys.entries()] == made
    assert [e["label"] for e in api_keys.entries()] == [f"k{i}" for i in range(8)]


def test_counts(api_keys):
    assert api_keys.counts() == (0, 0)
    first_id, _ = api_keys.create("a")
    api_keys.create("b")
    assert api_keys.counts() == (2, 2)
    api_keys.revoke(first_id)
    assert api_keys.counts() == (2, 1)


@pytest.mark.parametrize("label", ["", "x" * 65, "a\nb", "a\x00b", "\x7f", 5, None])
def test_bad_labels_are_refused(api_keys, label):
    with pytest.raises(ValueError):
        api_keys.create(label)
    assert api_keys.counts() == (0, 0)


def test_the_database_refuses_to_delete_or_rewrite_keys(store, api_keys):
    key_id, _ = api_keys.create("a")
    con = raw(store)
    with pytest.raises(sqlite3.IntegrityError):
        con.execute("DELETE FROM api_keys")
    with pytest.raises(sqlite3.IntegrityError):
        con.execute("UPDATE api_keys SET revoked_at = NULL")
    # Each field is protected on its own: changing it is refused even when the
    # same statement also does the one allowed thing, revoking.
    for column, value in (
        ("label", "'other'"), ("key_hash", "lower(hex(randomblob(32)))"),
        ("created_at", "'x'"), ("key_id", "'zzzzzzzzzzzz'"),
    ):
        with pytest.raises(sqlite3.IntegrityError):
            con.execute(f"UPDATE api_keys SET {column} = {value}, revoked_at = 't'")
    con.execute("UPDATE api_keys SET revoked_at = 't1'")  # revoking is the one allowed change...
    con.commit()
    for sql in ("UPDATE api_keys SET revoked_at = 't2'", "UPDATE api_keys SET revoked_at = NULL"):
        with pytest.raises(sqlite3.IntegrityError):  # ...and only once
            con.execute(sql)
    con.close()


def test_the_table_rejects_malformed_and_duplicate_rows(store, api_keys):
    api_keys.create("a")
    con = raw(store)
    existing = con.execute("SELECT key_hash FROM api_keys").fetchone()["key_hash"]
    good_hash = "b" * 64
    for key_id, key_hash in (
        ("short", good_hash),            # key id must be 12 characters
        ("c" * 12, "tooshort"),          # hash must be 64 characters
        ("d" * 12, existing),            # a hash can belong to one key only
    ):
        with pytest.raises(sqlite3.IntegrityError):
            con.execute(
                "INSERT INTO api_keys (key_id, key_hash, label, created_at) VALUES (?, ?, 'x', 't')",
                (key_id, key_hash),
            )
    con.close()


# ---------- reading the header ----------

@pytest.mark.parametrize("header", [
    None, "", "Bearer", "Bearer ", "Basic " + FAKE, FAKE, "Token " + FAKE,
    "Bearer  " + FAKE, "Bearer " + FAKE + " extra", "Bearer " + FAKE + "\n", " Bearer " + FAKE,
    "Bearer ckt_" + "a" * 43, "Bearer ctk_" + "a" * 42, "Bearer ctk_" + "a" * 43 + "=",
    "Bearer ctk_" + "é" * 43,
])
def test_malformed_headers_give_no_key(header):
    assert parse_bearer(header) is None


@pytest.mark.parametrize("scheme", ["Bearer", "bearer", "BEARER", "bEaReR"])
def test_the_scheme_is_case_insensitive(scheme):
    assert parse_bearer(f"{scheme} {FAKE}") == FAKE


# ---------- the pinned list of open routes ----------

def test_the_open_routes_are_exactly_these():
    assert OPEN_ROUTES == {("GET", "/"), ("GET", "/health"), ("GET", "/.well-known/chainthread-keys")}
    assert DOC_ROUTES == {("GET", "/docs"), ("GET", "/redoc"), ("GET", "/openapi.json")}


def test_the_open_routes_work_without_a_key(anon):
    assert anon.get("/").status_code == 200
    assert anon.get("/health").status_code == 200
    assert anon.get("/.well-known/chainthread-keys").status_code == 200


def test_every_other_route_refuses_requests_without_a_key(app, anon):
    checked = [(m, p) for m, p in api_routes(app) if (m, p) not in OPEN_ROUTES]
    assert len(checked) >= 14  # the whole data surface, so the loop cannot pass by being empty
    for method, path in checked:
        response = anon.request(method, path)
        assert response.status_code == 401, (method, path)
        assert response.json()["error"]["code"] == "unauthorized"


def test_every_route_is_reachable_with_a_key(app, client):
    for method, path in api_routes(app):
        assert client.request(method, path).status_code != 401, (method, path)


@pytest.mark.parametrize("path", ["/Health", "/health/", "/health%2F", "/healthx", "/.well-known/chainthread-keys/"])
def test_near_misses_of_open_routes_are_not_open(anon, path):
    assert anon.get(path).status_code == 401


def test_other_methods_on_open_paths_are_not_open(anon, client):
    assert anon.post("/health").status_code == 401
    assert anon.head("/health").status_code == 401
    assert anon.delete("/").status_code == 401
    assert client.post("/health").status_code == 405


def test_unknown_paths_do_not_reveal_themselves_without_a_key(anon, client):
    assert anon.get("/no/such/route").status_code == 401
    assert client.get("/no/such/route").status_code == 404


# ---------- what counts as a valid request ----------

def test_a_valid_key_is_accepted(client):
    assert client.get("/chains").status_code == 200


def test_the_scheme_may_be_lowercase(anon, secret):
    assert anon.get("/chains", headers={"Authorization": f"bearer {secret}"}).status_code == 200


@pytest.mark.parametrize("headers", [
    {},
    {"Authorization": "Basic " + FAKE},
    {"Authorization": FAKE},
    {"Authorization": "Bearer " + FAKE},
    {"Authorization": "Bearer not-a-key"},
])
def test_missing_malformed_and_unknown_keys_get_the_same_refusal(anon, headers):
    response = anon.get("/chains", headers=headers)
    assert response.status_code == 401
    assert response.headers["www-authenticate"] == "Bearer"
    assert response.json() == {"error": {"code": "unauthorized", "message": "a valid API key is required"}}


def test_a_revoked_key_gets_exactly_the_same_refusal(anon, api_keys):
    key_id, secret = api_keys.create("short lived")
    assert anon.get("/chains", headers=bearer(secret)).status_code == 200
    api_keys.revoke(key_id)
    response = anon.get("/chains", headers=bearer(secret))
    assert response.status_code == 401
    assert response.json() == {"error": {"code": "unauthorized", "message": "a valid API key is required"}}


def test_two_authorization_headers_are_refused_even_if_one_is_valid(anon, secret):
    response = anon.get("/chains", headers=[("Authorization", f"Bearer {secret}"), ("Authorization", f"Bearer {secret}")])
    assert response.status_code == 401


def test_a_key_in_the_query_string_or_a_cookie_is_ignored(anon, secret):
    assert anon.get("/chains", params={"api_key": secret, "access_token": secret}).status_code == 401
    anon.cookies.set("api_key", secret)
    anon.cookies.set("token", secret)
    assert anon.get("/chains").status_code == 401


def test_posting_without_a_key_is_refused_before_the_body_matters(anon):
    assert anon.post("/envelopes", content=b"not json", headers=JSON).status_code == 401
    assert anon.post("/envelopes", content=b" " * 2_000_000, headers=JSON).status_code == 401


def test_the_key_is_never_echoed_or_logged(anon, caplog):
    caplog.set_level(logging.DEBUG)
    wrong = "ctk_" + "Z" * 43
    response = anon.get("/chains", headers=bearer(wrong))
    assert wrong not in response.text and wrong not in str(response.headers)
    assert wrong not in caplog.text


def test_if_the_key_lookup_breaks_the_request_fails_closed(app, api_keys, secret, monkeypatch):
    def broken(_):
        raise sqlite3.OperationalError("disk I/O error")

    monkeypatch.setattr(api_keys, "verify", broken)
    response = TestClient(app, raise_server_exceptions=False).get("/chains", headers=bearer(secret))
    assert response.status_code == 500
    assert response.json()["error"]["code"] == "internal_error"


def test_the_middleware_decides_before_reading_the_body_or_asking_the_database():
    class Keys:
        calls = 0

        def verify(self, token):
            Keys.calls += 1
            return None

    reached, sent = [], []

    async def inner(scope, receive, send):
        reached.append(scope)

    async def receive():
        raise AssertionError("the body was read before authentication")

    async def send(message):
        sent.append(message)

    middleware = BearerAuthMiddleware(inner, api_keys=Keys(), open_routes=OPEN_ROUTES)
    for headers in ([], [(b"authorization", b"Bearer nope")]):
        scope = {"type": "http", "method": "POST", "path": "/envelopes", "headers": headers}
        asyncio.run(middleware(scope, receive, send))
    assert [m["status"] for m in sent if m["type"] == "http.response.start"] == [401, 401]
    assert reached == [] and Keys.calls == 0  # malformed keys never reach the database


def test_the_handler_is_told_which_key_was_used(api_keys):
    key_id, secret = api_keys.create("laptop")
    seen = []

    async def inner(scope, receive, send):
        seen.append(scope["state"]["api_key_id"])

    middleware = BearerAuthMiddleware(inner, api_keys=api_keys, open_routes=OPEN_ROUTES)
    scope = {"type": "http", "method": "GET", "path": "/chains",
             "headers": [(b"authorization", f"Bearer {secret}".encode())]}
    asyncio.run(middleware(scope, None, None))
    assert seen == [key_id]


def test_websockets_are_refused():
    sent = []

    async def send(message):
        sent.append(message)

    async def receive():
        return {}

    inner_calls = []

    async def inner(*args):
        inner_calls.append(args)

    middleware = BearerAuthMiddleware(inner, api_keys=None, open_routes=OPEN_ROUTES)
    asyncio.run(middleware({"type": "websocket", "path": "/health", "headers": []}, receive, send))
    assert sent == [{"type": "websocket.close", "code": 1008}] and inner_calls == []


# ---------- the documentation switch ----------

def test_documentation_is_off_by_default(anon, client):
    for path in ("/docs", "/redoc", "/openapi.json", "/docs/oauth2-redirect"):
        assert anon.get(path).status_code == 401
        assert client.get(path).status_code == 404
    assert client.get("/").json()["docs"] is None


def test_documentation_can_be_switched_on_and_is_then_open(store, key, api_keys):
    app = build(store, key, api_keys, enable_docs=True)
    anon = TestClient(app)
    assert anon.get("/docs").status_code == 200
    assert anon.get("/redoc").status_code == 200
    assert anon.get("/").json()["docs"] == "/docs"
    schema = anon.get("/openapi.json").json()
    assert schema["components"]["securitySchemes"]["bearerAuth"]["scheme"] == "bearer"
    assert schema["security"] == [{"bearerAuth": []}]


def test_switching_documentation_on_opens_nothing_else(store, key, api_keys):
    app = build(store, key, api_keys, enable_docs=True)
    anon = TestClient(app, raise_server_exceptions=False)
    others = [(m, p) for m, p in api_routes(app, skip={"/docs", "/redoc", "/openapi.json"}) if (m, p) not in OPEN_ROUTES]
    assert len(others) >= 14
    for method, path in others:
        assert anon.request(method, path).status_code == 401, (method, path)
    assert anon.get("/docs/oauth2-redirect").status_code == 401


def test_the_openapi_description_declares_the_key_even_when_docs_are_off(app):
    schema = app.openapi()
    assert schema["components"]["securitySchemes"]["bearerAuth"]["type"] == "http"
    assert schema["security"] == [{"bearerAuth": []}]


# ---------- cross-origin browser access ----------

PREFLIGHT = {"Origin": "http://localhost:3000", "Access-Control-Request-Method": "POST",
             "Access-Control-Request-Headers": "authorization,content-type"}


def test_cors_is_closed_by_default(anon, client):
    preflight = anon.options("/chains", headers=PREFLIGHT)
    assert preflight.status_code == 401
    assert "access-control-allow-origin" not in preflight.headers
    served = client.get("/health", headers={"Origin": "http://localhost:3000"})
    assert "access-control-allow-origin" not in served.headers


@pytest.fixture()
def cors_client(store, key, api_keys, secret):
    app = build(store, key, api_keys, cors_origins=["http://localhost:3000", "https://app.example.com"])
    return TestClient(app, headers=bearer(secret), raise_server_exceptions=False)


def test_a_listed_origin_passes_preflight_without_a_key(store, key, api_keys):
    app = build(store, key, api_keys, cors_origins=["http://localhost:3000"])
    response = TestClient(app).options("/chains", headers=PREFLIGHT)
    assert response.status_code == 200
    assert response.headers["access-control-allow-origin"] == "http://localhost:3000"
    allowed = response.headers["access-control-allow-headers"].lower()
    assert "authorization" in allowed and "content-type" in allowed
    methods = {m.strip() for m in response.headers["access-control-allow-methods"].split(",")}
    assert methods == {"GET", "POST"}
    assert "access-control-allow-credentials" not in response.headers


def test_a_preflight_asking_for_other_headers_is_refused(cors_client):
    response = cors_client.options("/chains", headers={**PREFLIGHT, "Access-Control-Request-Headers": "authorization,x-evil"})
    assert response.status_code == 400
    response = cors_client.options("/chains", headers={**PREFLIGHT, "Access-Control-Request-Method": "DELETE"})
    assert response.status_code == 400


def test_an_unlisted_origin_fails_preflight(cors_client):
    response = cors_client.options("/chains", headers={**PREFLIGHT, "Origin": "https://evil.example"})
    assert response.status_code == 400
    assert "access-control-allow-origin" not in response.headers


def test_answers_name_a_listed_origin_and_never_an_unlisted_one(cors_client):
    ok = cors_client.get("/chains", headers={"Origin": "https://app.example.com"})
    assert ok.headers["access-control-allow-origin"] == "https://app.example.com"
    other = cors_client.get("/chains", headers={"Origin": "https://evil.example"})
    assert "access-control-allow-origin" not in other.headers


def test_a_refusal_is_still_readable_by_a_listed_origin(store, key, api_keys):
    app = build(store, key, api_keys, cors_origins=["http://localhost:3000"])
    response = TestClient(app).get("/chains", headers={"Origin": "http://localhost:3000"})
    assert response.status_code == 401
    assert response.headers["access-control-allow-origin"] == "http://localhost:3000"


@pytest.mark.parametrize("bad", [
    "*", "http://*", "null", "localhost:3000", "http://localhost:3000/", "http://localhost:3000/path",
    "ftp://example.com", "", "http://", "http://localhost:99999", "http://localhost:0",
    "http://exa mple.com", "https://-bad.com", "http://a.com?x=1", None, 5,
])
def test_bad_origins_are_refused(bad):
    with pytest.raises(ValueError):
        check_origins([bad])


def test_origins_are_normalised_and_deduplicated():
    assert check_origins(["HTTP://LocalHost:3000", "http://localhost:3000", "https://a.example", "http://[::1]:8080"]) == (
        "http://localhost:3000", "https://a.example", "http://[::1]:8080")
    assert check_origins([]) == ()


def test_the_app_itself_refuses_a_wildcard(store, key, api_keys):
    with pytest.raises(ValueError):
        build(store, key, api_keys, cors_origins=["*"])


# ---------- headers on every answer ----------

def test_security_headers_are_on_success_refusal_and_not_found(anon, client):
    for response in (client.get("/chains"), anon.get("/chains"), client.get("/nope")):
        assert response.headers["cache-control"] == "no-store"
        assert response.headers["x-content-type-options"] == "nosniff"
        assert response.headers["x-frame-options"] == "DENY"
        assert response.headers["referrer-policy"] == "no-referrer"
        assert response.headers["content-security-policy"] == "default-src 'none'; frame-ancestors 'none'"


def test_the_strict_policy_is_not_applied_to_the_documentation_pages(store, key, api_keys):
    anon = TestClient(build(store, key, api_keys, enable_docs=True))
    assert "content-security-policy" not in anon.get("/docs").headers
    assert "content-security-policy" in anon.get("/health").headers
    assert anon.get("/docs").headers["x-frame-options"] == "DENY"
