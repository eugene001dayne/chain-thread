import json
import sqlite3
import subprocess
import sys
import textwrap
import threading
from pathlib import Path

import pytest

from chainthread.attest import dsse
from chainthread.attest.canonical import sha256_hex
from chainthread.attest.chain import ChainHead
from chainthread.attest.keys import generate_private_key, key_id
from chainthread.attest.statement import PAYLOAD_TYPE, attest, build_statement, record_hash
from chainthread.attest.store import SCHEMA_VERSION, ChainConflict, Store, StoreError

REPO_ROOT = Path(__file__).resolve().parents[1]


def trusted(*keys):
    return {key_id(k.public_key()): k.public_key() for k in keys}


def builder(key, chain_id="chain-1", result="pass"):
    """A build(seq, prev) callable for Store.append."""
    def build(seq, prev):
        return attest(
            key,
            chain_id=chain_id,
            envelope_id=f"env-{seq}",
            seq=seq,
            prev=prev,
            issued_at="2026-12-12T10:15:30.000Z",
            input_sha256=sha256_hex(f"in-{chain_id}-{seq}".encode()),
            contract_sha256=sha256_hex(b"contract"),
            result=result,
            violation_count=0 if result == "pass" else 1,
            violations_sha256=sha256_hex(b"[]"),
            evaluator_version="0.11.0",
        )
    return build


@pytest.fixture()
def key():
    return generate_private_key()


@pytest.fixture()
def store(tmp_path):
    return Store(tmp_path / "ct.db")


def raw(store):
    con = sqlite3.connect(store.path, isolation_level=None)
    con.row_factory = sqlite3.Row
    return con


def drop_guards(store):
    """Simulate someone with file access removing the safety triggers."""
    con = raw(store)
    for name in ("attestations_contiguous", "attestations_no_update", "attestations_no_delete"):
        con.execute(f"DROP TRIGGER {name}")
    return con


# ---------- setup ----------

def test_creates_file_and_sets_schema_version(tmp_path):
    path = tmp_path / "nested" / "dir" / "ct.db"
    store = Store(path)
    assert path.exists()
    con = raw(store)
    assert con.execute("PRAGMA user_version").fetchone()[0] == SCHEMA_VERSION
    assert con.execute("PRAGMA journal_mode").fetchone()[0].lower() == "wal"
    con.close()


def test_default_location_follows_environment(monkeypatch, tmp_path):
    monkeypatch.setenv("CHAINTHREAD_HOME", str(tmp_path))
    assert Store().path == tmp_path / "chainthread.db"


def test_reopening_keeps_data(store, key):
    store.append("chain-1", builder(key))
    store.append("chain-1", builder(key))
    again = Store(store.path)
    assert again.head("chain-1").seq == 2


def test_database_from_a_newer_version_is_refused(store):
    con = raw(store)
    con.execute("PRAGMA user_version = 99")
    con.close()
    with pytest.raises(StoreError, match="newer"):
        Store(store.path)


# ---------- appending ----------

def test_append_assigns_seq_and_prev(store, key):
    seen = []

    def build(seq, prev):
        seen.append((seq, prev))
        return builder(key)(seq, prev)

    first = store.append("chain-1", build)
    second = store.append("chain-1", build)
    assert seen[0] == (1, None)
    assert seen[1] == (2, first.record_hash)
    assert second.prev == first.record_hash


def test_stored_chain_verifies(store, key):
    for _ in range(5):
        store.append("chain-1", builder(key))
    result = store.verify("chain-1", trusted(key))
    assert result.ok and result.verified == 5
    assert store.head("chain-1") == result.head


def test_chains_are_independent(store, key):
    store.append("a", builder(key, "a"))
    store.append("a", builder(key, "a"))
    store.append("b", builder(key, "b"))
    assert store.head("a").seq == 2 and store.head("b").seq == 1
    assert store.chains() == [
        {"chain_id": "a", "length": 2, "last_seq": 2},
        {"chain_id": "b", "length": 1, "last_seq": 1},
    ]
    assert store.verify("a", trusted(key)).ok and store.verify("b", trusted(key)).ok


def test_reads(store, key):
    for _ in range(4):
        store.append("chain-1", builder(key))
    assert store.get("chain-1", 3)["payloadType"] == PAYLOAD_TYPE
    assert store.get("chain-1", 9) is None
    assert [dsse.parse_envelope(e).payload for e in store.envelopes("chain-1", after_seq=2)] == [
        dsse.parse_envelope(store.get("chain-1", n)).payload for n in (3, 4)
    ]
    assert len(store.envelopes("chain-1", limit=2)) == 2
    assert store.head("missing") is None and store.envelopes("missing") == []


def test_stored_envelope_is_returned_exactly(store, key):
    envelope = builder(key)(1, None)
    store.append("chain-1", lambda seq, prev: envelope)
    assert store.get("chain-1", 1) == envelope


def test_hostile_chain_id_is_just_a_string(store, key):
    store.append("chain-1", builder(key))
    evil = "x'; DROP TABLE attestations;--"
    assert store.head(evil) is None
    assert store.envelopes(evil) == []
    assert store.head("chain-1").seq == 1


# ---------- the builder must produce a record that fits ----------

@pytest.mark.parametrize(
    "tamper",
    [
        lambda seq, prev: dict(seq=seq + 1, prev=prev),                 # wrong seq
        lambda seq, prev: dict(seq=seq, prev="0" * 64 if seq > 1 else None),  # wrong prev (seq>1) or no-op
        lambda seq, prev: dict(chain_id="other"),                        # wrong chain
    ],
)
def test_record_that_does_not_fit_is_rejected_and_nothing_is_written(store, key, tamper):
    store.append("chain-1", builder(key))  # so seq 2 / prev exist

    def build(seq, prev):
        base = dict(chain_id="chain-1", seq=seq, prev=prev)
        base.update(tamper(seq, prev))
        if base["seq"] != 1 and base["prev"] is None:
            base["prev"] = "1" * 64
        return attest(
            key, envelope_id="e", issued_at="2026-12-12T10:15:30.000Z",
            input_sha256=sha256_hex(b"i"), contract_sha256=sha256_hex(b"c"),
            result="pass", violation_count=0, violations_sha256=sha256_hex(b"[]"),
            evaluator_version="0.11.0", **base,
        )

    with pytest.raises(ChainConflict):
        store.append("chain-1", build)
    assert store.head("chain-1").seq == 1
    assert len(store.envelopes("chain-1")) == 1


def test_unusable_builder_output_is_rejected(store):
    with pytest.raises(ChainConflict):
        store.append("chain-1", lambda seq, prev: {"nope": 1})
    assert store.chains() == []


# ---------- transactions ----------

def test_failed_builder_rolls_back_and_the_seq_is_reused(store, key):
    def boom(seq, prev):
        raise RuntimeError("signing failed")

    with pytest.raises(RuntimeError):
        store.append("chain-1", boom)
    assert store.head("chain-1") is None
    assert store.append("chain-1", builder(key)).seq == 1


def test_attestation_and_evaluation_result_commit_together(store, key):
    with store.transaction() as tx:
        tx.execute("CREATE TABLE scratch_results (id TEXT PRIMARY KEY, result TEXT)")
    with store.transaction() as tx:
        tx.execute("INSERT INTO scratch_results VALUES ('e1', 'pass')")
        tx.append("chain-1", builder(key))
    con = raw(store)
    assert con.execute("SELECT COUNT(*) FROM scratch_results").fetchone()[0] == 1
    assert store.head("chain-1").seq == 1
    con.close()


def test_error_after_the_attestation_rolls_back_the_evaluation_too(store, key):
    with store.transaction() as tx:
        tx.execute("CREATE TABLE scratch_results (id TEXT PRIMARY KEY, result TEXT)")
    with pytest.raises(RuntimeError):
        with store.transaction() as tx:
            tx.execute("INSERT INTO scratch_results VALUES ('e1', 'pass')")
            tx.append("chain-1", builder(key))
            raise RuntimeError("something later failed")
    con = raw(store)
    assert con.execute("SELECT COUNT(*) FROM scratch_results").fetchone()[0] == 0
    con.close()
    assert store.head("chain-1") is None


def test_error_before_the_attestation_rolls_back_the_evaluation_too(store, key):
    with store.transaction() as tx:
        tx.execute("CREATE TABLE scratch_results (id TEXT PRIMARY KEY, result TEXT)")
    with pytest.raises(RuntimeError):
        with store.transaction() as tx:
            tx.execute("INSERT INTO scratch_results VALUES ('e1', 'pass')")
            tx.append("chain-1", lambda seq, prev: (_ for _ in ()).throw(RuntimeError("sign")))
    con = raw(store)
    assert con.execute("SELECT COUNT(*) FROM scratch_results").fetchone()[0] == 0
    con.close()


# ---------- concurrency ----------

def test_concurrent_threads_never_fork_a_chain(store, key):
    errors = []

    def worker(chain_id):
        try:
            for _ in range(12):
                store.append(chain_id, builder(key, chain_id))
        except Exception as exc:  # pragma: no cover - reported below
            errors.append(exc)

    threads = [threading.Thread(target=worker, args=(c,)) for c in ("a", "a", "a", "a", "b", "b")]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert not errors
    assert store.head("a").seq == 48 and store.head("b").seq == 24
    assert store.verify("a", trusted(key)).ok
    assert store.verify("b", trusted(key)).ok


def test_concurrent_processes_never_fork_a_chain(store, key, tmp_path):
    key_file = tmp_path / "seed.hex"
    from cryptography.hazmat.primitives import serialization
    key_file.write_text(key.private_bytes(
        serialization.Encoding.Raw, serialization.PrivateFormat.Raw,
        serialization.NoEncryption()).hex())
    script = textwrap.dedent(
        """
        import sys
        from pathlib import Path
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
        from chainthread.attest.canonical import sha256_hex
        from chainthread.attest.statement import attest
        from chainthread.attest.store import Store

        key = Ed25519PrivateKey.from_private_bytes(bytes.fromhex(Path(sys.argv[2]).read_text()))
        store = Store(sys.argv[1])

        def build(seq, prev):
            return attest(key, chain_id="shared", envelope_id=f"e{seq}", seq=seq, prev=prev,
                          issued_at="2026-12-12T10:15:30.000Z",
                          input_sha256=sha256_hex(b"i"), contract_sha256=sha256_hex(b"c"),
                          result="pass", violation_count=0, violations_sha256=sha256_hex(b"[]"),
                          evaluator_version="0.11.0")

        for _ in range(10):
            store.append("shared", build)
        """
    )
    procs = [
        subprocess.Popen([sys.executable, "-c", script, str(store.path), str(key_file)],
                         cwd=REPO_ROOT, stderr=subprocess.PIPE)
        for _ in range(4)
    ]
    for proc in procs:
        _, err = proc.communicate(timeout=120)
        assert proc.returncode == 0, err.decode()
    assert store.head("shared").seq == 40
    assert store.verify("shared", trusted(key)).ok


# ---------- database-level guards ----------

def test_update_and_delete_are_blocked(store, key):
    store.append("chain-1", builder(key))
    con = raw(store)
    with pytest.raises(sqlite3.IntegrityError, match="append-only"):
        con.execute("UPDATE attestations SET kid = 'x'")
    with pytest.raises(sqlite3.IntegrityError, match="append-only"):
        con.execute("DELETE FROM attestations")
    con.close()


def test_gaps_and_duplicates_are_blocked_at_the_database(store, key):
    store.append("chain-1", builder(key))
    envelope = json.dumps(store.get("chain-1", 1))
    con = raw(store)
    row = "INSERT INTO attestations VALUES ('chain-1', ?, ?, ?, 'k', 't', ?, 's')"
    with pytest.raises(sqlite3.IntegrityError):
        con.execute(row, (3, "a" * 64, "b" * 64, envelope))   # gap
    with pytest.raises(sqlite3.IntegrityError):
        con.execute(row, (1, "a" * 64, None, envelope))        # duplicate seq
    con.close()


# ---------- if someone edits the file directly ----------

def test_edited_envelope_is_caught_by_verification(store, key):
    for _ in range(4):
        store.append("chain-1", builder(key))
    other = store.get("chain-1", 1)  # valid envelope, but for a different position
    con = drop_guards(store)
    con.execute("UPDATE attestations SET envelope = ? WHERE seq = 3", (json.dumps(other),))
    con.close()
    result = store.verify("chain-1", trusted(key))
    assert not result.ok and result.error.index == 2


def test_deleted_row_is_caught_by_verification(store, key):
    for _ in range(4):
        store.append("chain-1", builder(key))
    con = drop_guards(store)
    con.execute("DELETE FROM attestations WHERE seq = 2")
    con.close()
    result = store.verify("chain-1", trusted(key))
    assert not result.ok and result.error.code == "sequence" and result.error.index == 1


def test_truncation_is_caught_against_a_pinned_head(store, key):
    for _ in range(4):
        store.append("chain-1", builder(key))
    pinned = store.head("chain-1")
    con = drop_guards(store)
    con.execute("DELETE FROM attestations WHERE seq = 4")
    con.close()
    assert store.verify("chain-1", trusted(key)).ok  # looks fine on its own
    result = store.verify("chain-1", trusted(key), pinned_head=pinned)
    assert not result.ok and result.error.code == "truncated"


def test_verification_ignores_the_index_columns(store, key):
    for _ in range(3):
        store.append("chain-1", builder(key))
    con = drop_guards(store)
    con.execute("UPDATE attestations SET record_hash = ?, kid = 'lies'", ("f" * 64,))
    con.close()
    assert store.verify("chain-1", trusted(key)).ok  # envelopes are authoritative


def test_append_refuses_to_build_on_a_tampered_database(store, key):
    for _ in range(3):
        store.append("chain-1", builder(key))
    con = drop_guards(store)
    con.execute("UPDATE attestations SET record_hash = ? WHERE seq = 3", ("f" * 64,))
    con.close()
    with pytest.raises(StoreError, match="modified outside"):
        store.append("chain-1", builder(key))
    with pytest.raises(StoreError):
        store.head("chain-1")


def test_a_whole_chain_swapped_in_under_another_name_is_caught(store, key):
    for _ in range(3):
        store.append("chain-1", builder(key, "chain-1"))
        store.append("other", builder(key, "other"))
    con = drop_guards(store)
    for seq in (1, 2, 3):
        envelope = json.dumps(store.get("other", seq))
        con.execute("UPDATE attestations SET envelope = ? WHERE chain_id = 'chain-1' AND seq = ?",
                    (envelope, seq))
    con.close()
    result = store.verify("chain-1", trusted(key))
    assert not result.ok and result.error.code == "chain_id" and result.error.index == 0


def test_one_record_spliced_in_from_another_chain_is_caught(store, key):
    for _ in range(3):
        store.append("chain-1", builder(key, "chain-1"))
        store.append("other", builder(key, "other"))
    con = drop_guards(store)
    con.execute("UPDATE attestations SET envelope = ? WHERE chain_id = 'chain-1' AND seq = 3",
                (json.dumps(store.get("other", 3)),))
    con.close()
    result = store.verify("chain-1", trusted(key))
    assert not result.ok and result.error.index == 2 and result.error.code == "chain_id"
