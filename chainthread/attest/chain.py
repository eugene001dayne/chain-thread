"""Chain verification for ChainThread attestations.

A chain is a list of attestation envelopes, oldest first. Verification
checks every record on its own (signature, then strict parse, then kid; see
statement.verify_record) and then checks how the records fit together:

  * all records belong to the same chain
  * `seq` starts at 1 and increases by exactly 1 (no gaps, repeats or reordering)
  * each record's `prev` equals the hash of the exact payload bytes before it
  * optionally, the chain agrees with, and is not shorter than, a PINNED HEAD
    that was recorded somewhere an attacker could not rewrite

Verification never raises for bad data. It returns a ChainResult that names
the FIRST broken record and why, so it can be shown to a user or returned
from an API.

Keys may change along a chain (key rotation): each record only has to verify
under some key in the trusted set. Timestamps are not checked; order is
proved by `seq` and `prev`, never by the clock.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Iterable, Mapping

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from .dsse import DSSEError, VerificationError
from .statement import Record, StatementError, verify_record

__all__ = ["ChainError", "ChainHead", "ChainResult", "head_of", "verify_chain"]

# Error codes
MALFORMED = "malformed"
SIGNATURE = "signature"
CHAIN_ID = "chain_id"
SEQUENCE = "sequence"
LINK = "link"
ANCHOR = "anchor"
EMPTY = "empty"
TRUNCATED = "truncated"
HEAD_MISMATCH = "head_mismatch"
HEAD_TOO_OLD = "head_too_old"


@dataclass(frozen=True)
class ChainHead:
    """The identity of one point in a chain: which chain, which position,
    and the hash of that record's exact payload bytes."""

    chain_id: str
    seq: int
    record_hash: str


@dataclass(frozen=True)
class ChainError:
    index: int | None  # 0-based position in the supplied list; None if not tied to one record
    code: str
    message: str


@dataclass(frozen=True)
class ChainResult:
    ok: bool
    verified: int            # records verified, counting from the start of the supplied list
    head: ChainHead | None   # the last record that verified
    error: ChainError | None

    def to_dict(self) -> dict[str, Any]:
        return {
            "ok": self.ok,
            "verified": self.verified,
            "head": None if self.head is None else {
                "chainId": self.head.chain_id,
                "seq": self.head.seq,
                "recordHash": self.head.record_hash,
            },
            "error": None if self.error is None else {
                "index": self.error.index,
                "code": self.error.code,
                "message": self.error.message,
            },
        }


def head_of(record: Record) -> ChainHead:
    return ChainHead(record.chain_id, record.seq, record.record_hash)


def _fail(verified: int, head: ChainHead | None, index: int | None, code: str, message: str) -> ChainResult:
    return ChainResult(False, verified, head, ChainError(index, code, message))


def verify_chain(
    envelopes: Iterable[Any],
    trusted_keys: Mapping[str, Ed25519PublicKey],
    *,
    expected_chain_id: str | None = None,
    start_after: ChainHead | None = None,
    pinned_head: ChainHead | None = None,
) -> ChainResult:
    """Verify a chain of attestation envelopes.

    start_after:  verify only a continuation. The first record must be the
                  one right after this known-good head.
    pinned_head:  a head recorded outside the system being verified. The
                  chain must contain that exact record and must not be
                  shorter than it. This is what detects truncation.
    """
    items = list(envelopes)

    if start_after is not None and expected_chain_id not in (None, start_after.chain_id):
        return _fail(0, None, None, CHAIN_ID, "expected_chain_id differs from start_after")

    chain_id = expected_chain_id if expected_chain_id is not None else (
        start_after.chain_id if start_after is not None else None
    )
    previous: ChainHead | None = start_after
    hashes: dict[int, str] = {}
    if start_after is not None:
        hashes[start_after.seq] = start_after.record_hash

    verified = 0
    for index, envelope in enumerate(items):
        # 1. The record on its own: signature first, then strict parse.
        try:
            record = verify_record(envelope, trusted_keys)
        except VerificationError as exc:
            return _fail(verified, previous, index, SIGNATURE, str(exc))
        except (StatementError, DSSEError) as exc:
            return _fail(verified, previous, index, MALFORMED, str(exc))
        except Exception as exc:  # hostile input must never crash a verifier
            return _fail(verified, previous, index, MALFORMED, f"unreadable record: {exc}")

        # 2. Same chain.
        if chain_id is None:
            chain_id = record.chain_id
        elif record.chain_id != chain_id:
            return _fail(verified, previous, index, CHAIN_ID,
                         f"record belongs to chain {record.chain_id!r}, expected {chain_id!r}")

        # 3. Position and link.
        if previous is None:
            if record.seq != 1:
                return _fail(verified, previous, index, SEQUENCE,
                             f"chain must start at seq 1, found seq {record.seq}")
        else:
            if record.seq != previous.seq + 1:
                code = ANCHOR if index == 0 and start_after is not None else SEQUENCE
                return _fail(verified, previous, index, code,
                             f"expected seq {previous.seq + 1}, found seq {record.seq}")
            if record.prev != previous.record_hash:
                code = ANCHOR if index == 0 and start_after is not None else LINK
                return _fail(verified, previous, index, code,
                             "prev does not match the hash of the preceding record")

        previous = head_of(record)
        hashes[record.seq] = record.record_hash
        verified += 1

    # 4. Pinned head: same history, and not truncated.
    if pinned_head is not None:
        if chain_id is not None and pinned_head.chain_id != chain_id:
            return _fail(verified, previous, None, CHAIN_ID,
                         f"pinned head is for chain {pinned_head.chain_id!r}, not {chain_id!r}")
        last_seq = previous.seq if previous is not None else 0
        if pinned_head.seq > last_seq:
            return _fail(verified, previous, None, TRUNCATED,
                         f"chain ends at seq {last_seq} but a head was pinned at seq {pinned_head.seq}")
        if pinned_head.seq not in hashes:
            return _fail(verified, previous, None, HEAD_TOO_OLD,
                         "pinned head is older than the supplied segment; verify from an earlier anchor")
        if hashes[pinned_head.seq] != pinned_head.record_hash:
            return _fail(verified, previous, None, HEAD_MISMATCH,
                         f"the record at seq {pinned_head.seq} differs from the pinned head")

    if not items and start_after is None:
        return _fail(0, None, None, EMPTY, "the chain contains no records")

    return ChainResult(True, verified, previous, None)
