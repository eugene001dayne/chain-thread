import io
import subprocess
import sys
import types

import pytest
from fastapi.testclient import TestClient

from chainthread.server import cli
from chainthread.server.auth import ApiKeys
from chainthread.server.cli import main
from chainthread.server.startup import StartupError, open_store


class Run:
    """A stand-in for uvicorn that records how it was called."""

    def __init__(self):
        self.calls = []

    def __call__(self, app, host, port):
        self.calls.append((app, host, port))


def invoke(tmp_path, *argv, env=None, run=None):
    out, err = io.StringIO(), io.StringIO()
    environment = {"CHAINTHREAD_HOME": str(tmp_path / "home")}
    environment.update(env or {})
    code = main(list(argv), env=environment, out=out, err=err, run=run or Run())
    return code, out.getvalue(), err.getvalue()


def keys_of(tmp_path):
    return ApiKeys(open_store(tmp_path / "home"))


# ---------- keys ----------

def test_keys_create_prints_the_secret_once_and_it_works(tmp_path):
    code, out, err = invoke(tmp_path, "keys", "create", "--label", "ci robot")
    assert code == 0 and err == ""
    secret = next(word for word in out.split() if word.startswith("ctk_"))
    assert "shown ONCE" in out and "Authorization: Bearer" in out
    assert keys_of(tmp_path).verify(secret) is not None


def test_keys_list_never_shows_secrets_and_marks_revoked_keys(tmp_path):
    _, out, _ = invoke(tmp_path, "keys", "create", "--label", "alpha")
    secret = next(word for word in out.split() if word.startswith("ctk_"))
    _, out2, _ = invoke(tmp_path, "keys", "create", "--label", "beta")
    key_id = keys_of(tmp_path).entries()[0]["key_id"]
    assert invoke(tmp_path, "keys", "revoke", key_id)[0] == 0
    code, listing, _ = invoke(tmp_path, "keys", "list")
    assert code == 0
    assert "ctk_" not in listing and secret not in listing
    lines = {line.split()[0]: line for line in listing.splitlines()[1:]}
    assert "revoked" in lines[key_id] and "alpha" in lines[key_id]
    other = [line for kid, line in lines.items() if kid != key_id][0]
    assert "active" in other and "beta" in other


def test_keys_list_when_there_are_none(tmp_path):
    code, out, _ = invoke(tmp_path, "keys", "list")
    assert code == 0 and "No API keys yet" in out


def test_keys_create_default_label_and_bad_label(tmp_path):
    assert invoke(tmp_path, "keys", "create")[0] == 0
    assert keys_of(tmp_path).entries()[0]["label"] == "API key"
    code, out, err = invoke(tmp_path, "keys", "create", "--label", "")
    assert code == 1 and out == "" and "label" in err
    assert keys_of(tmp_path).counts() == (1, 1)


def test_revoking_reports_unknown_and_repeated_ids_with_exit_code_1(tmp_path):
    invoke(tmp_path, "keys", "create")
    key_id = keys_of(tmp_path).entries()[0]["key_id"]
    code, out, _ = invoke(tmp_path, "keys", "revoke", key_id)
    assert code == 0 and "stops working immediately" in out
    code, out, err = invoke(tmp_path, "keys", "revoke", key_id)
    assert code == 1 and "already revoked" in err and out == ""
    code, out, err = invoke(tmp_path, "keys", "revoke", "nosuchkey00")
    assert code == 1 and "No API key" in err


def test_keys_commands_honour_the_home_flag(tmp_path):
    elsewhere = tmp_path / "elsewhere"
    out, err = io.StringIO(), io.StringIO()
    assert main(["--home", str(elsewhere), "keys", "create"], env={}, out=out, err=err) == 0
    assert ApiKeys(open_store(elsewhere)).counts() == (1, 1)


def test_keys_create_on_a_new_install_means_the_server_makes_no_extra_first_key(tmp_path):
    invoke(tmp_path, "keys", "create")
    code, out, _ = invoke(tmp_path)
    assert code == 0 and "created your first API key" not in out
    assert keys_of(tmp_path).counts() == (1, 1)


def test_keys_commands_fail_cleanly_on_a_bad_data_folder(tmp_path):
    blocker = tmp_path / "home"
    blocker.write_text("x")
    code, _, err = invoke(tmp_path, "keys", "list")
    assert code == 2 and err.startswith("chainthread:") and "data folder" in err


# ---------- serve ----------

def test_serving_starts_the_app_on_the_loopback_address_by_default(tmp_path):
    run = Run()
    code, out, err = invoke(tmp_path, run=run)
    assert code == 0 and err == ""
    (app, host, port), = run.calls
    assert (host, port) == ("127.0.0.1", 8765)
    assert "http://127.0.0.1:8765" in out and "WARNING" not in out
    assert hasattr(app, "routes")


def test_the_first_key_is_printed_once_and_is_the_one_that_works(tmp_path):
    run = Run()
    _, out, _ = invoke(tmp_path, run=run)
    secret = next(word for word in out.split() if word.startswith("ctk_"))
    assert out.count(secret) == 1 and "shown ONCE" in out
    client = TestClient(run.calls[0][0])
    assert client.get("/chains", headers={"Authorization": f"Bearer {secret}"}).status_code == 200
    _, again, _ = invoke(tmp_path)
    assert "ctk_" not in again and "first API key" not in again


def test_flags_and_environment_reach_the_server(tmp_path):
    run = Run()
    code, out, _ = invoke(
        tmp_path, "--port", "9001", "--cors-origin", "http://localhost:3000", "--docs",
        env={"CHAINTHREAD_PORT": "1234"}, run=run,
    )
    assert code == 0 and run.calls[0][1:] == ("127.0.0.1", 9001)
    assert "Browser origins allowed: http://localhost:3000" in out
    assert TestClient(run.calls[0][0]).get("/docs").status_code == 200
    run2 = Run()
    invoke(tmp_path, env={"CHAINTHREAD_PORT": "1234"}, run=run2)
    assert run2.calls[0][2] == 1234


def test_the_data_folder_and_signing_key_id_are_shown(tmp_path):
    _, out, _ = invoke(tmp_path)
    assert str(tmp_path / "home") in out
    assert "Signing key id (public, NOT your API key):" in out  # the two were once confused
    assert "BEGIN" not in out  # never any key material


def test_listening_beyond_loopback_is_refused_without_the_opt_in(tmp_path):
    run = Run()
    code, out, err = invoke(tmp_path, "--host", "0.0.0.0", run=run)
    assert code == 2 and out == "" and run.calls == []
    assert err.startswith("chainthread: refusing to listen on 0.0.0.0")
    assert not (tmp_path / "home").exists()  # it refused before touching the disk


def test_the_opt_in_works_and_warns_about_plain_http(tmp_path):
    run = Run()
    code, out, _ = invoke(tmp_path, "--host", "0.0.0.0", "--allow-remote", run=run)
    assert code == 0 and run.calls[0][1] == "0.0.0.0"
    assert "WARNING" in out and "TLS" in out


def test_an_ipv6_address_is_shown_in_brackets(tmp_path):
    _, out, _ = invoke(tmp_path, "--host", "::1")
    assert "http://[::1]:8765" in out


@pytest.mark.parametrize("flag,value", [("--port", "0"), ("--port", "abc"), ("--cors-origin", "*"), ("--host", " ")])
def test_bad_settings_exit_with_code_2_and_start_nothing(tmp_path, flag, value):
    run = Run()
    code, out, err = invoke(tmp_path, flag, value, run=run)
    assert code == 2 and err.startswith("chainthread:") and run.calls == []


def test_a_startup_check_failure_exits_with_code_2(tmp_path):
    invoke(tmp_path)
    keys = keys_of(tmp_path)
    keys.revoke(keys.entries()[0]["key_id"])
    run = Run()
    code, _, err = invoke(tmp_path, run=run)
    assert code == 2 and "keys create" in err and run.calls == []


def test_security_flags_cannot_be_abbreviated():
    for argv in (["--allow"], ["--allow-rem"], ["--doc"]):
        with pytest.raises(SystemExit) as info:
            main(argv, env={}, out=io.StringIO(), err=io.StringIO(), run=Run())
        assert info.value.code == 2


def test_a_keys_command_must_name_an_action():
    with pytest.raises(SystemExit):
        main(["keys"], env={}, out=io.StringIO(), err=io.StringIO())


# ---------- the real server launcher ----------

def test_uvicorn_is_started_without_a_version_header(monkeypatch):
    seen = {}
    fake = types.SimpleNamespace(run=lambda app, **kw: seen.update(app=app, **kw))
    monkeypatch.setitem(sys.modules, "uvicorn", fake)
    cli._run_uvicorn("APP", "127.0.0.1", 8765)
    assert seen == {"app": "APP", "host": "127.0.0.1", "port": 8765, "server_header": False, "log_level": "info"}


def test_a_missing_uvicorn_is_a_clear_startup_error(monkeypatch):
    monkeypatch.setitem(sys.modules, "uvicorn", None)
    with pytest.raises(StartupError, match=r"pip install .chainthread\[server\]"):
        cli._run_uvicorn("APP", "127.0.0.1", 8765)


def test_the_module_can_be_run_with_python_dash_m(tmp_path):
    result = subprocess.run(
        [sys.executable, "-m", "chainthread.server", "keys", "list"],
        env={**__import__("os").environ, "CHAINTHREAD_HOME": str(tmp_path / "home")},
        capture_output=True, text=True, timeout=60,
    )
    assert result.returncode == 0, result.stderr
    assert "No API keys yet" in result.stdout
