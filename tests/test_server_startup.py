import os
import sqlite3
import stat

import pytest
from fastapi.testclient import TestClient

from chainthread.attest.keys import key_id
from chainthread.server.auth import ApiKeys
from chainthread.server.startup import (
    DEFAULT_HOST, DEFAULT_PORT, Settings, StartupError, is_loopback, load_settings, open_store,
    prepare, resolve_home,
)

posix_only = pytest.mark.skipif(os.name == "nt", reason="POSIX permission bits")


def settings_for(tmp_path, **overrides):
    return load_settings({}, home=str(tmp_path / "home"), **overrides)


# ---------- settings ----------

def test_defaults_are_safe(tmp_path):
    s = settings_for(tmp_path)
    assert (s.host, s.port) == (DEFAULT_HOST, DEFAULT_PORT) == ("127.0.0.1", 8765)
    assert s.cors_origins == () and s.docs is False and s.allow_remote is False


def test_the_home_folder_comes_from_the_argument_then_the_environment_then_the_user_folder(tmp_path):
    assert resolve_home({"CHAINTHREAD_HOME": "/env"}, "/arg").as_posix() == "/arg"
    assert resolve_home({"CHAINTHREAD_HOME": "/env"}).as_posix() == "/env"
    assert resolve_home({}).name == ".chainthread"
    assert resolve_home({"CHAINTHREAD_HOME": ""}).name == ".chainthread"


def test_settings_come_from_the_environment(tmp_path):
    s = load_settings({
        "CHAINTHREAD_HOME": str(tmp_path), "CHAINTHREAD_HOST": "localhost", "CHAINTHREAD_PORT": "9000",
        "CHAINTHREAD_CORS_ORIGINS": "http://localhost:3000, https://a.example ,", "CHAINTHREAD_DOCS": "yes",
    })
    assert (s.host, s.port, s.docs) == ("localhost", 9000, True)
    assert s.cors_origins == ("http://localhost:3000", "https://a.example")
    assert s.home == tmp_path


def test_explicit_values_beat_the_environment():
    s = load_settings(
        {"CHAINTHREAD_PORT": "9000", "CHAINTHREAD_DOCS": "1", "CHAINTHREAD_CORS_ORIGINS": "http://a.example"},
        port=9100, docs=False, cors_origins=["http://b.example"],
    )
    assert s.port == 9100 and s.docs is False and s.cors_origins == ("http://b.example",)


@pytest.mark.parametrize("port", ["0", "65536", "-1", "abc", "", "80.5", " "])
def test_bad_ports_are_refused(port):
    with pytest.raises(StartupError, match="port"):
        load_settings({"CHAINTHREAD_PORT": port})


@pytest.mark.parametrize("value", ["maybe", "2", "tru"])
def test_bad_flags_are_refused_not_guessed(value):
    with pytest.raises(StartupError, match="true or false"):
        load_settings({"CHAINTHREAD_DOCS": value})
    with pytest.raises(StartupError, match="true or false"):
        load_settings({"CHAINTHREAD_ALLOW_REMOTE": value})


@pytest.mark.parametrize("value,expected", [("1", True), ("TRUE", True), ("on", True), ("0", False), ("off", False), ("", False)])
def test_flags_accept_the_usual_spellings(value, expected):
    assert load_settings({"CHAINTHREAD_DOCS": value}).docs is expected


@pytest.mark.parametrize("host", ["", " ", "a b"])
def test_bad_hosts_are_refused(host):
    with pytest.raises(StartupError, match="host"):
        load_settings({}, host=host)


@pytest.mark.parametrize("host", ["127.0.0.1", "127.0.0.2", "::1", "[::1]", "localhost", "LOCALHOST"])
def test_loopback_addresses_need_no_opt_in(host):
    assert is_loopback(host)
    assert load_settings({}, host=host).host == host


@pytest.mark.parametrize("host", ["0.0.0.0", "::", "192.168.1.5", "10.0.0.1", "example.com", "myhost.local", "8.8.8.8"])
def test_every_other_address_needs_an_explicit_opt_in(host):
    assert not is_loopback(host)
    with pytest.raises(StartupError, match="refusing to listen"):
        load_settings({}, host=host)
    assert load_settings({}, host=host, allow_remote=True).allow_remote is True
    assert load_settings({"CHAINTHREAD_ALLOW_REMOTE": "1", "CHAINTHREAD_HOST": host}).host == host


def test_the_remote_refusal_says_what_to_do_and_why():
    with pytest.raises(StartupError) as info:
        load_settings({}, host="0.0.0.0")
    text = str(info.value)
    assert "--allow-remote" in text and "TLS" in text and "127.0.0.1" in text


@pytest.mark.parametrize("origin", ["*", "http://localhost:3000/", "null"])
def test_bad_origins_stop_the_server_from_starting(origin):
    with pytest.raises(StartupError, match="CORS origin"):
        load_settings({"CHAINTHREAD_CORS_ORIGINS": origin})
    with pytest.raises(StartupError, match="CORS origin"):
        load_settings({}, cors_origins=[origin])


def test_settings_checks_do_not_touch_the_disk(tmp_path):
    target = tmp_path / "never-created"
    load_settings({}, home=str(target))
    assert not target.exists()


# ---------- startup checks ----------

def test_a_first_start_creates_everything_and_returns_one_key(tmp_path):
    settings = settings_for(tmp_path)
    prepared = prepare(settings)
    assert (settings.home / "chainthread.db").exists() and (settings.home / "signing_key.pem").exists()
    assert prepared.first_key is not None and prepared.first_key.startswith("ctk_")
    assert prepared.settings is settings
    client = TestClient(prepared.app)
    assert client.get("/health").json()["signing_key_id"] == prepared.signing_key_id
    assert client.get("/chains").status_code == 401
    assert client.get("/chains", headers={"Authorization": f"Bearer {prepared.first_key}"}).status_code == 200


def test_a_second_start_makes_no_new_key_and_keeps_the_signing_key(tmp_path):
    settings = settings_for(tmp_path)
    first = prepare(settings)
    second = prepare(settings)
    assert second.first_key is None
    assert second.signing_key_id == first.signing_key_id
    assert ApiKeys(open_store(settings.home)).counts() == (1, 1)


def test_the_first_key_is_the_only_one_that_works_on_a_new_install(tmp_path):
    prepared = prepare(settings_for(tmp_path))
    entries = ApiKeys(open_store(prepared.settings.home)).entries()
    assert [e["label"] for e in entries] == ["first-run key"]


def test_if_every_key_was_revoked_the_server_refuses_to_start_and_says_how_to_fix_it(tmp_path):
    settings = settings_for(tmp_path)
    prepare(settings)
    keys = ApiKeys(open_store(settings.home))
    for entry in keys.entries():
        keys.revoke(entry["key_id"])
    with pytest.raises(StartupError, match="keys create"):
        prepare(settings)
    assert keys.counts() == (1, 0)  # and it did not quietly make a new key


def test_creating_a_key_after_revoking_all_lets_the_server_start_again(tmp_path):
    settings = settings_for(tmp_path)
    prepare(settings)
    keys = ApiKeys(open_store(settings.home))
    keys.revoke(keys.entries()[0]["key_id"])
    keys.create("replacement")
    assert prepare(settings).first_key is None


def test_a_data_folder_that_is_a_file_is_refused(tmp_path):
    blocker = tmp_path / "home"
    blocker.write_text("not a folder")
    with pytest.raises(StartupError, match="data folder"):
        prepare(Settings(home=blocker))


def test_a_data_folder_under_a_file_is_refused(tmp_path):
    blocker = tmp_path / "file"
    blocker.write_text("x")
    with pytest.raises(StartupError, match="data folder"):
        prepare(Settings(home=blocker / "inside"))


def test_a_folder_that_cannot_be_written_is_refused(tmp_path, monkeypatch):
    def refuse(self, data):
        raise PermissionError("read-only")

    monkeypatch.setattr(type(tmp_path), "write_bytes", refuse)
    with pytest.raises(StartupError, match="not usable"):
        open_store(tmp_path / "ro")


def test_the_write_probe_leaves_nothing_behind(tmp_path):
    open_store(tmp_path / "home")
    assert not [p for p in (tmp_path / "home").iterdir() if p.name.startswith(".write-test")]


def test_a_database_from_a_newer_version_is_refused(tmp_path):
    settings = settings_for(tmp_path)
    prepare(settings)
    con = sqlite3.connect(settings.home / "chainthread.db")
    con.execute("PRAGMA user_version = 99")
    con.close()
    with pytest.raises(StartupError, match="newer"):
        prepare(settings)


def test_a_file_that_is_not_a_database_is_refused_and_left_alone(tmp_path):
    settings = settings_for(tmp_path)
    settings.home.mkdir()
    junk = settings.home / "chainthread.db"
    junk.write_bytes(b"this is not a database" * 100)
    before = junk.read_bytes()
    with pytest.raises(StartupError, match="cannot be opened"):
        prepare(settings)
    assert junk.read_bytes() == before


def test_a_damaged_signing_key_is_refused_and_never_replaced(tmp_path):
    settings = settings_for(tmp_path)
    prepare(settings)
    key_file = settings.home / "signing_key.pem"
    key_file.write_bytes(b"-----BEGIN PRIVATE KEY-----\nnot a key\n-----END PRIVATE KEY-----\n")
    before = key_file.read_bytes()
    with pytest.raises(StartupError, match="signing key"):
        prepare(settings)
    assert key_file.read_bytes() == before


def test_a_refused_start_does_not_create_the_first_api_key(tmp_path):
    settings = settings_for(tmp_path)
    settings.home.mkdir()
    (settings.home / "signing_key.pem").write_bytes(b"garbage")
    with pytest.raises(StartupError):
        prepare(settings)
    assert ApiKeys(open_store(settings.home)).counts() == (0, 0)


@posix_only
def test_a_data_folder_we_create_is_private_to_the_owner(tmp_path):
    open_store(tmp_path / "home")
    assert stat.S_IMODE((tmp_path / "home").stat().st_mode) == 0o700


@posix_only
def test_an_existing_folder_keeps_its_permissions(tmp_path):
    existing = tmp_path / "shared"
    existing.mkdir(mode=0o755)
    os.chmod(existing, 0o755)
    open_store(existing)
    assert stat.S_IMODE(existing.stat().st_mode) == 0o755


def test_the_signing_key_id_matches_the_key_on_disk(tmp_path):
    from chainthread.attest.keys import load_or_create_private_key

    prepared = prepare(settings_for(tmp_path))
    on_disk = load_or_create_private_key(prepared.settings.home / "signing_key.pem")
    assert prepared.signing_key_id == key_id(on_disk.public_key())


def test_settings_for_docs_and_origins_reach_the_app(tmp_path):
    prepared = prepare(settings_for(tmp_path, docs=True, cors_origins=["http://localhost:3000"]))
    client = TestClient(prepared.app)
    assert client.get("/docs").status_code == 200
    preflight = client.options("/chains", headers={
        "Origin": "http://localhost:3000", "Access-Control-Request-Method": "GET"})
    assert preflight.headers["access-control-allow-origin"] == "http://localhost:3000"
