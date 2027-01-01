import builtins
import io
import json
import subprocess
import sys
from pathlib import Path

import pytest

from chainthread import __version__
from chainthread.cli import INSTALL_HINT, main

ROOT = Path(__file__).resolve().parent.parent


@pytest.fixture()
def vectors(tmp_path):
    data = json.loads((ROOT / "tests" / "vectors" / "attestation-v1.json").read_text(encoding="utf-8"))
    chain = tmp_path / "chain.json"
    chain.write_text(json.dumps([r["envelope"] for r in data["records"]]), encoding="utf-8")
    key = tmp_path / "key.json"
    key.write_text(json.dumps(data["key"]["publicJwk"]), encoding="utf-8")
    return str(chain), str(key)


def test_help_version_and_no_command(capsys):
    assert main(["--help"]) == 0 and "verify" in capsys.readouterr().out
    assert main(["--version"]) == 0 and capsys.readouterr().out == f"chainthread {__version__}\n"
    assert main([]) == 2 and "usage: chainthread" in capsys.readouterr().err
    assert main(["frobnicate"]) == 2 and "unknown command 'frobnicate'" in capsys.readouterr().err


def test_verify_runs_the_offline_verifier(vectors, capsys):
    chain, key = vectors
    assert main(["verify", chain, "--key", key]) == 0
    assert json.loads(capsys.readouterr().out)["ok"] is True
    assert main(["verify", chain]) == 2


def test_each_command_names_itself_in_its_help(capsys):
    for argv, name in ((["verify", "--help"], "usage: chainthread verify"), (["serve", "--help"], "usage: chainthread serve"),
                       (["keys", "--help"], "usage: chainthread keys")):
        with pytest.raises(SystemExit) as info:
            main(argv)
        assert info.value.code == 0
        assert name in capsys.readouterr().out, argv


def test_keys_commands_accept_the_home_folder_before_or_after_the_action(tmp_path, capsys, monkeypatch):
    monkeypatch.delenv("CHAINTHREAD_HOME", raising=False)
    home = str(tmp_path / "h")
    assert main(["keys", "create", "--home", home, "--label", "after"]) == 0
    assert main(["keys", "list", "--home", home]) == 0
    assert "after" in capsys.readouterr().out
    other = str(tmp_path / "other")
    assert main(["serve", "--home", other, "keys", "create"]) == 0  # an earlier --home is kept
    assert (tmp_path / "other" / "chainthread.db").exists()


def test_serve_passes_its_options_to_the_server(tmp_path, monkeypatch):
    seen = {}
    from chainthread.server import cli as server_cli

    def fake_main(argv, prog):
        seen.update(argv=argv, prog=prog)
        return 0

    monkeypatch.setattr(server_cli, "main", fake_main)
    assert main(["serve", "--port", "9000"]) == 0
    assert seen == {"argv": ["--port", "9000"], "prog": "chainthread serve"}
    assert main(["keys", "list"]) == 0
    assert seen == {"argv": ["keys", "list"], "prog": "chainthread"}


def hide(monkeypatch, package):
    """Make importing `package` fail, and forget modules that already imported it."""
    real_import = builtins.__import__

    def fake(name, globals=None, locals=None, fromlist=(), level=0):
        if level == 0 and name.split(".")[0] == package:
            raise ModuleNotFoundError(f"No module named {name!r}", name=name)
        return real_import(name, globals, locals, fromlist, level)

    for module in [m for m in sys.modules if m.startswith("chainthread.server.")]:
        monkeypatch.delitem(sys.modules, module)
    monkeypatch.setattr(builtins, "__import__", fake)


@pytest.mark.parametrize("command", ["serve", "keys"])
def test_without_the_server_extra_the_command_says_how_to_install_it(monkeypatch, capsys, command):
    hide(monkeypatch, "fastapi")
    assert main([command]) == 2
    assert capsys.readouterr().err == INSTALL_HINT
    assert 'pip install "chainthread[server]"' in INSTALL_HINT


def test_a_different_missing_module_is_not_disguised_as_the_extra(monkeypatch):
    hide(monkeypatch, "sqlite3")
    with pytest.raises(ModuleNotFoundError):
        main(["serve"])


def test_python_dash_m_chainthread(vectors):
    chain, key = vectors
    result = subprocess.run([sys.executable, "-m", "chainthread", "verify", chain, "--key", key],
                            cwd=ROOT, capture_output=True, text=True, encoding="utf-8", timeout=120)
    assert result.returncode == 0, result.stderr
