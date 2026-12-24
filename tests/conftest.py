"""Settings shared by every test.

In production each commit to the SQLite database syncs to disk
(`synchronous = FULL`, so a committed attestation survives a power cut). On the
owner's Windows machine that costs about 130 ms per write against about 20 ms
without it (measured 2026-12-22), and the suite writes constantly: a full run
took 2 to 4 minutes. The tests therefore run with the sync mode lowered.

Only the tests are changed, and only those running in this process:
  * `tests/test_store_sync_mode.py` pins the production default and checks a
    real connection uses it (marker `production_sync` skips the override);
  * programs the tests start themselves (the concurrency test, the
    `python -m chainthread.server` test) keep the production setting.
"""

import pytest

from chainthread.attest import store as store_module


def pytest_configure(config):
    config.addinivalue_line(
        "markers", "production_sync: run with the real SQLite sync mode instead of the fast test setting"
    )


@pytest.fixture(autouse=True)
def _fast_sqlite(request, monkeypatch):
    if request.node.get_closest_marker("production_sync") is None:
        monkeypatch.setattr(store_module, "SYNCHRONOUS", "OFF")
    yield
