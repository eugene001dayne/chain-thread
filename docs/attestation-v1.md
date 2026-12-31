# ChainThread attestation format, version 1

Status: design settled 2026-12-12. Implemented in `chainthread/attest/`.

Every compliance evaluation ChainThread performs produces one **attestation
record**: a signed, hash-chained statement that a specific key evaluated
specific bytes against a specific contract and got a specific result.

## What an attestation proves, and what it does not

It proves that the holder of one signing key issued this record, at this
position in this chain, and that the record has not been altered since.

It does **not** prove:

- that the evaluation logic was correct, or that the result is true;
- that the chain was not truncated at the end (a verifier needs a pinned,
  previously published chain head to detect that);
- that the signing key was not stolen (anyone holding the private key can
  issue valid-looking records);
- when a record was really created. `issuedAt` comes from the issuing
  machine's clock and is informational. Order is proved by `seq` and `prev`.

## Structure

A record is a DSSE v1.0.2 envelope (payload type
`application/vnd.in-toto+json`) whose payload is an in-toto Statement v1
with a ChainThread predicate. Signatures are Ed25519.

```json
{
  "_type": "https://in-toto.io/Statement/v1",
  "subject": [
    {
      "name": "urn:chainthread:envelope:<envelope id>",
      "digest": { "sha256": "<hex of the exact input bytes evaluated>" }
    }
  ],
  "predicateType": "https://github.com/eugene001dayne/chain-thread/attestation/v1",
  "predicate": {
    "chainId": "<chain id>",
    "seq": 7,
    "prev": "<hex SHA-256 of the previous record's payload bytes, null when seq is 1>",
    "issuedAt": "2026-12-12T10:15:30.123Z",
    "kid": "<signing key thumbprint>",
    "evaluation": {
      "contract": { "sha256": "<hex>", "name": "<optional>", "version": "<optional>" },
      "result": "pass",
      "violationCount": 0,
      "violationsSha256": "<hex>"
    },
    "evaluator": { "name": "chainthread", "version": "<release version>" }
  }
}
```

## Rules

1. **Digests** are lowercase hexadecimal SHA-256. `input`, `contract` and
   `violations` digests are computed over the exact bytes ChainThread stored,
   not over a re-serialized form.
2. **`prev`** is the SHA-256 of the previous record's exact payload bytes.
   `seq` starts at 1, increases by exactly 1, and `prev` is `null` if and
   only if `seq` is 1.
3. **`kid`** is the RFC 7638 JWK thumbprint of the signing key (43 base64url
   characters). It is inside the signed payload and must equal the key that
   verified the signature. The envelope's own `keyid` is only an unsigned hint.
4. **`result`** is `pass` or `fail`. `pass` requires `violationCount` 0;
   `fail` requires at least 1.
5. **`issuedAt`** is UTC, millisecond precision, `YYYY-MM-DDTHH:MM:SS.mmmZ`
   written with the digits 0-9,
   and must be a real date and time.
6. **Identifiers** (`chainId`, the envelope id) are 1-128 characters of
   `A-Z a-z 0-9 . _ -`, starting with a letter or digit. Free-text fields
   (names, versions) are 1-256 characters with no control characters.
7. **Numbers** are integers within +/-(2^53 - 1). Floating-point numbers
   never appear in signed content.
8. **Producers** serialize the Statement as canonical JSON (RFC 8785 subset,
   see `canonical.py`). **Verifiers** require the stored bytes to already be
   canonical, then use those exact bytes. They never re-serialize.
9. **Strictness.** The signed payload is parsed with exact key sets, exact
   types and no unknown fields; duplicate keys, NaN/Infinity, fractions,
   oversized integers and a byte order mark are rejected. The unsigned
   envelope is parsed leniently, as the DSSE specification requires
   (unknown members are ignored).
10. **Versioning.** Any change that adds, removes or reinterprets a field
    gets a new predicate type (`.../attestation/v2`). Nothing is extended
    silently.

## Verification order

1. Parse the envelope (strict base64, strict JSON).
2. Check the payload type. Compute PAE over the payload type and payload
   bytes (lengths are byte counts).
3. Verify an Ed25519 signature against a **trusted** key. Reject if none.
4. Only now parse the payload as a Statement and validate every rule above.
5. Check that the signed `kid` equals the key that verified.

## Chain verification

A chain is a list of records, oldest first (`chainthread/attest/chain.py`).
Each record is verified as above, then the records are checked together:

1. All records have the same `chainId` (and the expected one, if given).
2. The first record has `seq` 1. Every later `seq` is the previous plus 1.
3. Each `prev` equals the SHA-256 of the preceding record's exact payload bytes.
4. If a **pinned head** is supplied (a chain id, `seq` and record hash that
   was recorded somewhere an attacker could not rewrite): the chain must not
   be shorter than that `seq`, and the record at that `seq` must have exactly
   that hash. This is what detects truncation and rewritten history.
5. A **continuation** can be verified from a known-good head (`start_after`)
   without re-checking older records.

Verification returns a result, never an exception, naming the **first** broken
record: its 0-based index and one of `malformed`, `signature`, `chain_id`,
`sequence`, `link`, `anchor`, `empty`, `truncated`, `head_mismatch`,
`head_too_old`. Keys may change along a chain; each record only has to verify
under some trusted key. Timestamps are never compared.

What chain verification still cannot catch: someone who holds the signing key
can issue a complete, internally consistent chain that never existed. Only a
pinned head recorded before the rewrite exposes it.

## Decision log

| # | Decision | Why |
|---|----------|-----|
| D1 | Use DSSE + in-toto Statement instead of a homemade envelope. | Composing standards is safer than inventing a protocol. DSSE gives domain separation (type is signed) and signs exact bytes. Several IETF individual drafts for agent receipts use the same shape. |
| D2 | Predicate type is a URL under the project's GitHub namespace, with `/v1`. | in-toto predicate types are not registered; URIs are identifiers. The project controls this one. Changing it later breaks verification of existing records, so it is fixed now. |
| D3 | No floating-point numbers in signed content. | Languages format floats differently; a record signed in one language could fail to verify in another. |
| D4 | Hash the exact stored bytes of the input, the contract and the violations list. A review suggested canonicalizing the contract and violations first; that was **not adopted**. | Contracts and violations routinely contain floats (thresholds, offending values), which canonical JSON here rejects. Hashing stored bytes works for all data. Cost: checking those three digests needs the original stored bytes. |
| D5 | Verifiers require canonical payload bytes by default. | One valid byte representation per record catches non-conforming producers early and keeps cross-language reproduction exact. |
| D6 | Order is proved by `seq` and `prev`, not by the clock. | Clocks can be wrong or altered. |
| D7 | `kid` is inside the signed payload and must match the verifying key. | The envelope key hint is unsigned and could otherwise be swapped. |
| D8 | Strict signed payload, lenient envelope. | The signature protects the payload, so strictness there is safe; the spec requires ignoring unknown unsigned envelope members. |
| D9 | Verify the signature before parsing the payload. | The DSSE protocol specifies this order. Nothing unauthenticated is trusted. |
| D10 | SHA-256 and Ed25519 only in v1. | Algorithm changes mean a new predicate version, not negotiation. |
| D11 | Chain verification returns a result naming the first broken record; it does not raise. | It is shown to users and returned from an API. Hostile input must never crash a verifier. |
| D12 | Keys may rotate along a chain. | Real deployments rotate keys. Every record must still verify under a trusted key. |
| D13 | Timestamps are not part of chain validity. | Same reason as D6. |
| D14 | Truncation and rewritten history are caught only against a pinned head. | A chain cannot prove its own completeness. The head must be recorded where the issuer cannot alter it. |

## Test vectors

`tests/vectors/attestation-v1.json` holds two chained records signed with the
RFC 8032 test-1 key. Any implementation must reproduce the payload bytes,
record hashes and envelopes exactly. They were also verified independently
with Node.js using only its standard library.
