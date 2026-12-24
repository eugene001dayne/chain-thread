"""Local SQLite storage for attestation chains.

One file, no server. Design rules (see docs/storage.md):

  * Writers are serialized with BEGIN IMMEDIATE, and the next `seq` and
    `prev` are read INSIDE that lock, so two writers can never fork a chain.
  * An attestation can be written in the SAME transaction as the evaluation
    result it attests (Store.transaction). Both commit, or neither does.
  * The DSSE envelope is the authoritative record. The other columns are
    index copies. Nothing trusts them: `prev` and `seq` for a new record are
    derived from the stored envelope, and verification uses envelopes only.
  * The table is append-only and contiguous at the database level (triggers),
    which stops accidents and bugs. It is NOT a defence against someone who
    can edit the file; the signatures and hash chain are (see chain.py).

Standard library only (plus the attest modules).
"""

from __future__ import annotations

import json
import sqlite3
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Iterator, Mapping

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from . import dsse
from .chain import ChainHead, ChainResult, verify_chain
from .keys import data_dir
from .statement import Record, parse_statement, record_hash

__all__ = ["ChainConflict", "SCHEMA_VERSION", "Store", "StoreError", "Tx"]

SCHEMA_VERSION = 3

# How hard SQLite syncs to disk on every commit. FULL is what production uses:
# a committed attestation survives a power cut. The tests lower it for speed
# through tests/conftest.py (decision S8); nothing else should change it.
DEFAULT_SYNCHRONOUS = "FULL"
SYNCHRONOUS = DEFAULT_SYNCHRONOUS
_SYNC_MODES = ("OFF", "NORMAL", "FULL", "EXTRA")


class StoreError(RuntimeError):
    """The database is unusable or was modified outside ChainThread."""


class ChainConflict(StoreError):
    """The record produced by a builder does not fit the chain."""


_V1_STATEMENTS = [
    """
    CREATE TABLE attestations (
        chain_id    TEXT    NOT NULL,
        seq         INTEGER NOT NULL CHECK (seq >= 1),
        record_hash TEXT    NOT NULL CHECK (length(record_hash) = 64),
        prev        TEXT,
        kid         TEXT    NOT NULL,
        issued_at   TEXT    NOT NULL,
        envelope    TEXT    NOT NULL,
        stored_at   TEXT    NOT NULL,
        PRIMARY KEY (chain_id, seq),
        CHECK ((seq = 1) = (prev IS NULL))
    ) WITHOUT ROWID
    """,
    """
    CREATE TRIGGER attestations_contiguous BEFORE INSERT ON attestations
    BEGIN
        SELECT RAISE(ABORT, 'attestation seq must be the next number in its chain')
        WHERE NEW.seq != (SELECT COALESCE(MAX(seq), 0) + 1
                          FROM attestations WHERE chain_id = NEW.chain_id);
    END
    """,
    """
    CREATE TRIGGER attestations_no_update BEFORE UPDATE ON attestations
    BEGIN
        SELECT RAISE(ABORT, 'attestations are append-only');
    END
    """,
    """
    CREATE TRIGGER attestations_no_delete BEFORE DELETE ON attestations
    BEGIN
        SELECT RAISE(ABORT, 'attestations are append-only');
    END
    """,
]


_V2_STATEMENTS = [
    """
    CREATE TABLE chains (
        chain_id    TEXT PRIMARY KEY,
        name        TEXT NOT NULL,
        description TEXT NOT NULL,
        tags        TEXT NOT NULL,
        created_at  TEXT NOT NULL
    ) WITHOUT ROWID
    """,
    """
    CREATE TABLE envelopes (
        envelope_id     TEXT PRIMARY KEY,
        chain_id        TEXT NOT NULL REFERENCES chains(chain_id),
        sender_id       TEXT NOT NULL,
        sender_role     TEXT NOT NULL,
        receiver_id     TEXT NOT NULL,
        receiver_role   TEXT NOT NULL,
        summary         TEXT NOT NULL,
        provenance      TEXT NOT NULL,
        policy_envelope TEXT,
        payload         BLOB NOT NULL,
        pii_detected    INTEGER NOT NULL CHECK (pii_detected IN (0, 1)),
        pii_findings    TEXT NOT NULL,
        status          TEXT NOT NULL
                        CHECK (status IN ('delivered', 'blocked', 'escalate', 'log_and_proceed')),
        created_at      TEXT NOT NULL
    ) WITHOUT ROWID
    """,
    "CREATE INDEX envelopes_by_chain ON envelopes (chain_id, created_at)",
    """
    CREATE TABLE evaluations (
        chain_id    TEXT NOT NULL,
        seq         INTEGER NOT NULL,
        envelope_id TEXT NOT NULL REFERENCES envelopes(envelope_id),
        trigger     TEXT NOT NULL CHECK (trigger IN ('create', 'revalidate')),
        contract    BLOB NOT NULL,
        violations  BLOB NOT NULL,
        result      TEXT NOT NULL CHECK (result IN ('pass', 'fail')),
        on_fail     TEXT NOT NULL CHECK (on_fail IN ('block', 'escalate', 'log_and_proceed')),
        created_at  TEXT NOT NULL,
        PRIMARY KEY (chain_id, seq),
        FOREIGN KEY (chain_id, seq) REFERENCES attestations (chain_id, seq)
    ) WITHOUT ROWID
    """,
    "CREATE INDEX evaluations_by_envelope ON evaluations (envelope_id, seq)",
] + [
    f"""
    CREATE TRIGGER {table}_no_{verb.lower()} BEFORE {verb} ON {table}
    BEGIN
        SELECT RAISE(ABORT, '{table} are append-only');
    END
    """
    for table in ("chains", "envelopes", "evaluations")
    for verb in ("UPDATE", "DELETE")
]

# Version 3 (API26): API keys for the HTTP server. Only a SHA-256 hash of each
# key is stored. This is an ordinary rowid table on purpose: rows are never
# deleted, so the rowid grows with each insert and gives the creation order
# (timestamps alone can tie). Keys are never deleted; the only allowed change is to revoke
# one, once.
_V3_STATEMENTS = [
    """
    CREATE TABLE api_keys (
        key_id     TEXT PRIMARY KEY CHECK (length(key_id) = 12),
        key_hash   TEXT NOT NULL UNIQUE CHECK (length(key_hash) = 64),
        label      TEXT NOT NULL,
        created_at TEXT NOT NULL,
        revoked_at TEXT
    )
    """,
    """
    CREATE TRIGGER api_keys_no_delete BEFORE DELETE ON api_keys
    BEGIN
        SELECT RAISE(ABORT, 'api keys cannot be deleted; revoke them instead');
    END
    """,
    """
    CREATE TRIGGER api_keys_revoke_only BEFORE UPDATE ON api_keys
    WHEN NEW.key_id IS NOT OLD.key_id
      OR NEW.key_hash IS NOT OLD.key_hash
      OR NEW.label IS NOT OLD.label
      OR NEW.created_at IS NOT OLD.created_at
      OR OLD.revoked_at IS NOT NULL
      OR NEW.revoked_at IS NULL
    BEGIN
        SELECT RAISE(ABORT, 'an api key can only be revoked, once');
    END
    """,
]

_MIGRATIONS = {1: _V1_STATEMENTS, 2: _V2_STATEMENTS, 3: _V3_STATEMENTS}


def _now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def _authoritative(envelope_text: str) -> tuple[int, str]:
    """(seq, record hash) computed from a stored envelope, not from columns."""
    payload = dsse.parse_envelope(envelope_text).payload
    record = parse_statement(payload)
    return record.seq, record_hash(payload)


class Tx:
    """One open write transaction. Obtain it from Store.transaction()."""

    def __init__(self, connection: sqlite3.Connection):
        self._con = connection

    def execute(self, sql: str, params: tuple | list = ()) -> sqlite3.Cursor:
        """Run any other write (for example the evaluation result) in this
        same transaction."""
        return self._con.execute(sql, params)

    def head(self, chain_id: str) -> ChainHead | None:
        row = self._con.execute(
            "SELECT seq, record_hash, envelope FROM attestations "
            "WHERE chain_id = ? ORDER BY seq DESC LIMIT 1",
            (chain_id,),
        ).fetchone()
        if row is None:
            return None
        try:
            seq, digest = _authoritative(row["envelope"])
        except Exception as exc:
            raise StoreError(f"stored record for {chain_id!r} cannot be read: {exc}") from None
        if seq != row["seq"] or digest != row["record_hash"]:
            raise StoreError(
                f"stored columns for {chain_id!r} disagree with the signed envelope; "
                "the database was modified outside ChainThread"
            )
        return ChainHead(chain_id, seq, digest)

    def append(
        self,
        chain_id: str,
        build: Callable[[int, str | None], Mapping[str, Any]],
    ) -> Record:
        """Append one attestation. `build(seq, prev)` is called inside the
        write lock with the values the new record MUST carry, and returns
        the signed DSSE envelope."""
        head = self.head(chain_id)
        seq = 1 if head is None else head.seq + 1
        prev = None if head is None else head.record_hash

        envelope = build(seq, prev)
        try:
            payload = dsse.parse_envelope(envelope).payload
            record = parse_statement(payload)
        except Exception as exc:
            raise ChainConflict(f"builder returned an unusable record: {exc}") from None
        if (record.chain_id, record.seq, record.prev) != (chain_id, seq, prev):
            raise ChainConflict(
                f"builder returned chain={record.chain_id!r} seq={record.seq} "
                f"prev={record.prev!r}; expected chain={chain_id!r} seq={seq} prev={prev!r}"
            )

        self._con.execute(
            "INSERT INTO attestations "
            "(chain_id, seq, record_hash, prev, kid, issued_at, envelope, stored_at) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
            (
                chain_id, seq, record.record_hash, prev, record.kid, record.issued_at,
                json.dumps(envelope, separators=(",", ":")), _now(),
            ),
        )
        return record


class Store:
    def __init__(self, path: Path | str | None = None):
        self.path = Path(path) if path is not None else data_dir() / "chainthread.db"
        self.path.parent.mkdir(parents=True, exist_ok=True)
        with self._connect() as con:
            self._migrate(con)

    # ----- connections -----

    @contextmanager
    def _connect(self) -> Iterator[sqlite3.Connection]:
        con = sqlite3.connect(self.path, timeout=30, isolation_level=None)
        con.row_factory = sqlite3.Row
        try:
            con.execute("PRAGMA busy_timeout = 30000")
            con.execute("PRAGMA journal_mode = WAL")
            if SYNCHRONOUS not in _SYNC_MODES:
                raise StoreError(f"unknown synchronous mode {SYNCHRONOUS!r}")
            con.execute(f"PRAGMA synchronous = {SYNCHRONOUS}")
            con.execute("PRAGMA foreign_keys = ON")
            yield con
        finally:
            con.close()

    def _migrate(self, con: sqlite3.Connection) -> None:
        """Bring the database up to SCHEMA_VERSION, one version at a time, in
        a single transaction (so a half-migrated database cannot exist)."""
        con.execute("BEGIN IMMEDIATE")
        try:
            version = con.execute("PRAGMA user_version").fetchone()[0]
            if version > SCHEMA_VERSION:
                raise StoreError(
                    f"database schema version {version} is newer than this "
                    f"ChainThread supports ({SCHEMA_VERSION}); upgrade ChainThread"
                )
            for target in range(version + 1, SCHEMA_VERSION + 1):
                for statement in _MIGRATIONS[target]:
                    con.execute(statement)
                con.execute(f"PRAGMA user_version = {target}")
            con.execute("COMMIT")
        except BaseException:
            con.execute("ROLLBACK")
            raise

    @contextmanager
    def reader(self) -> Iterator[sqlite3.Connection]:
        """A connection for reading (rows behave like dicts). Do not write with it."""
        with self._connect() as con:
            yield con

    # ----- writes -----

    @contextmanager
    def transaction(self) -> Iterator[Tx]:
        """Open a write transaction. Commits on success, rolls back on any error."""
        with self._connect() as con:
            con.execute("BEGIN IMMEDIATE")
            try:
                yield Tx(con)
            except BaseException:
                con.execute("ROLLBACK")
                raise
            else:
                con.execute("COMMIT")

    def append(self, chain_id: str, build: Callable[[int, str | None], Mapping[str, Any]]) -> Record:
        with self.transaction() as tx:
            return tx.append(chain_id, build)

    # ----- reads -----

    def head(self, chain_id: str) -> ChainHead | None:
        with self._connect() as con:
            return Tx(con).head(chain_id)

    def get(self, chain_id: str, seq: int) -> dict | None:
        with self._connect() as con:
            row = con.execute(
                "SELECT envelope FROM attestations WHERE chain_id = ? AND seq = ?",
                (chain_id, seq),
            ).fetchone()
        return None if row is None else json.loads(row["envelope"])

    def envelopes(self, chain_id: str, after_seq: int = 0, limit: int | None = None) -> list[dict]:
        sql = ("SELECT envelope FROM attestations WHERE chain_id = ? AND seq > ? "
               "ORDER BY seq ASC")
        params: list[Any] = [chain_id, after_seq]
        if limit is not None:
            sql += " LIMIT ?"
            params.append(int(limit))
        with self._connect() as con:
            rows = con.execute(sql, params).fetchall()
        return [json.loads(row["envelope"]) for row in rows]

    def chains(self) -> list[dict[str, Any]]:
        with self._connect() as con:
            rows = con.execute(
                "SELECT chain_id, COUNT(*) AS length, MAX(seq) AS last_seq "
                "FROM attestations GROUP BY chain_id ORDER BY chain_id"
            ).fetchall()
        return [dict(row) for row in rows]

    def verify(
        self,
        chain_id: str,
        trusted_keys: Mapping[str, Ed25519PublicKey],
        *,
        pinned_head: ChainHead | None = None,
    ) -> ChainResult:
        """Verify a stored chain using ONLY the signed envelopes."""
        return verify_chain(
            self.envelopes(chain_id),
            trusted_keys,
            expected_chain_id=chain_id,
            pinned_head=pinned_head,
        )
