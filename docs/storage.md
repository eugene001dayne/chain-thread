# ChainThread local storage

Status: design settled 2026-12-13. Implemented in `chainthread/attest/store.py`.

ChainThread keeps its data in one SQLite file on the user's own machine
(default `~/.chainthread/chainthread.db`, or `$CHAINTHREAD_HOME`). There is no
server, no hosted database and no account.

## What the database is, and is not, trusted for

The signed DSSE envelope stored in each row is the **authoritative** record.
The other columns (`record_hash`, `prev`, `kid`, `issued_at`) are copies kept
for indexing. Nothing trusts them: verification reads only the envelopes, and
a new record's `seq` and `prev` are derived from the stored envelope.

The database-level triggers (append-only, contiguous) stop accidents and bugs.
They are **not** a defence against someone who can edit the file. That
protection is the signatures, the hash chain, and a pinned chain head
(see `attestation-v1.md`).

## Rules

1. **One writer at a time.** Every write transaction starts with
   `BEGIN IMMEDIATE`, and the next `seq` and `prev` are read inside that lock.
   Two evaluations can never both claim the same `seq`, so a chain cannot fork.
2. **Attestation and result commit together.** `Store.transaction()` lets the
   caller write the evaluation result and its attestation in one transaction.
   If anything fails, both are rolled back. There is never a result without
   an attestation, or an attestation without a result.
3. **The builder runs inside the lock.** `append(chain_id, build)` calls
   `build(seq, prev)` after the lock is held, so the signed record always
   carries the correct values. The store parses what the builder returns and
   refuses it (rolling back) if chain, `seq` or `prev` do not match.
4. **Append-only and contiguous.** Triggers reject UPDATE, DELETE, gaps and
   duplicate sequence numbers.
5. **WAL mode and full sync.** Readers do not block the writer, and a
   committed attestation survives a crash or power loss.
6. **Versioned schema.** `PRAGMA user_version` records the schema version.
   A database from a newer ChainThread is refused rather than misread.
7. **Corruption is loud.** If the stored columns disagree with the signed
   envelope when appending, the store raises instead of building on it.
8. **API keys are stored as hashes** (schema version 3). The `api_keys` table
   holds a SHA-256 hash, never the key. Rows cannot be deleted, and the only
   change allowed is revoking a key, once (triggers).

## Decision log

| # | Decision | Why |
|---|----------|-----|
| S1 | SQLite, one file, standard library only. | The product promise is one install, nothing hosted. SQLite is in Python's standard library and gives real transactions. |
| S2 | A new connection per operation, no shared connection. | Safe across threads and processes; SQLite's file locking does the coordination. Cheap at this scale. |
| S3 | `next seq` and `prev` come from the stored envelope, not the columns. | A modified column must not be able to steer where a new record attaches. |
| S4 | The builder callback runs inside the write lock. | Signing needs the final `seq` and `prev`; reading them outside the lock would allow forks. |
| S5 | Triggers enforce append-only and contiguity. | Cheap protection against bugs, in addition to the cryptographic guarantees. |
| S6 | The envelope is stored as compact JSON text. | The envelope is unsigned packaging; the signed payload bytes inside it are preserved exactly. |
| S7 | API keys live in the same database, as hashes only, revoke-only. | One file to back up; the same atomic transactions; keys cannot silently disappear (API26). |
| S8 | The sync mode is a module constant, FULL in production; the tests lower it. | Disk syncs cost about 100 ms per write on the owner's machine; durability is a production property, pinned by a test (decisions.md). |
