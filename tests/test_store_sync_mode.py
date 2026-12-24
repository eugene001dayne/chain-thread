import subprocess
import sys

import pytest

from chainthread.attest import store as store_module
from chainthread.attest.store import DEFAULT_SYNCHRONOUS, Store, StoreError

# PRAGMA synchronous reports a number: 0 OFF, 1 NORMAL, 2 FULL, 3 EXTRA
OFF, NORMAL, FULL = 0, 1, 2


def sync_level(store):
    with store._connect() as con:
        return con.execute("PRAGMA synchronous").fetchone()[0]


def test_the_production_default_is_full():
    assert DEFAULT_SYNCHRONOUS == "FULL"


@pytest.mark.production_sync
def test_without_the_test_override_every_connection_syncs_fully(tmp_path):
    assert store_module.SYNCHRONOUS == "FULL"
    assert sync_level(Store(tmp_path / "ct.db")) == FULL


def test_the_tests_run_with_the_fast_setting(tmp_path):
    assert store_module.SYNCHRONOUS == "OFF"
    assert sync_level(Store(tmp_path / "ct.db")) == OFF


def test_a_connection_follows_the_module_setting(tmp_path, monkeypatch):
    store = Store(tmp_path / "ct.db")
    monkeypatch.setattr(store_module, "SYNCHRONOUS", "NORMAL")
    assert sync_level(store) == NORMAL
    monkeypatch.setattr(store_module, "SYNCHRONOUS", "FULL")
    assert sync_level(store) == FULL


@pytest.mark.parametrize("bad", ["", "full", "FULL; DROP TABLE attestations", "2", None])
def test_an_unknown_mode_is_refused_not_passed_to_sqlite(tmp_path, monkeypatch, bad):
    monkeypatch.setattr(store_module, "SYNCHRONOUS", bad)
    with pytest.raises(StoreError, match="synchronous"):
        Store(tmp_path / "ct.db")


def test_programs_started_by_the_tests_keep_the_production_setting():
    result = subprocess.run(
        [sys.executable, "-c", "import chainthread.attest.store as s; print(s.SYNCHRONOUS)"],
        capture_output=True, text=True, timeout=60,
    )
    assert result.returncode == 0, result.stderr
    assert result.stdout.strip() == "FULL"
