# Proving a chain: endpoints, bundles and checkpoints

Status: implemented 2026-12-17 (`chainthread/server/proofs.py`,
`chainthread/attest/checkpoint.py`). Every route except `/`, `/health` and `/.well-known/chainthread-keys` needs an API
key (`Authorization: Bearer <key>`, see `docs/running.md`); the examples below
leave the header out for brevity.

## What you can ask the server

| Route | Returns |
|-------|---------|
| `GET /.well-known/chainthread-keys` | The public keys that verify this server's records, as a JWK set (`kid`, `x`, `alg: EdDSA`). |
| `GET /chains/{id}/attestations?after_seq=0&limit=100` | A chain's attestations in order. Each has `seq`, `record_hash`, `kid`, `issued_at` and the signed `envelope`. |
| `GET /attestations/{chain_id}/{seq}` | One attestation. |
| `GET /chains/{id}/head` | A freshly **signed checkpoint** of the chain's current head, plus the head (`chain_id`, `seq`, `record_hash`). |
| `GET /chains/{id}/bundle` | Everything needed to verify the chain offline (see below). |
| `GET /chains/{id}/verify` | The server verifies its own stored chain. Optional `pinned_seq` and `pinned_hash` (given together) also check the chain against a head you saved. |
| `POST /verify` | Verifies what you submit: an `envelope`, a `chain` or a `bundle`. |

`POST /verify` and `GET .../verify` always answer 200 with
`{"ok": true|false, ...}`; when `ok` is false, `error` names the first broken
record (`index`, `code`, `message`). Only a malformed request is a 4xx error.
The response lists `trusted_key_ids`, so you can see which keys were trusted.

## The rule that matters most: whose keys are trusted

A verifier trusts only keys it was configured with, or keys the caller names
in `trusted_keys`. **Keys inside a submitted bundle are never trusted
automatically**, because anyone can forge a chain and attach their own key.
The bundle lists the server's keys for convenience; get them to your
verifier from somewhere you trust (the server's `/.well-known/chainthread-keys`
over a channel you trust, a file you saved earlier, a key you generated).

## What a checkpoint is for (and not for)

`GET /chains/{id}/head` returns a statement signed by the server key: "at this
time chain C had reached sequence N and record N hashes to H".

A checkpoint helps only if you **save it somewhere the server cannot change**
(a git commit, an email to yourself, a witness service). Later, give it back
to `POST /verify` as `checkpoint` (or as `pinned_head`). The chain must then
contain exactly that record and must not be shorter, so a deleted tail or a
rewritten history is detected.

If you never saved a checkpoint, the chain can only be shown to be internally
consistent. Someone who holds the signing key can issue a complete, consistent
chain that never existed. A server verifying its own chain with its own key
(`GET .../verify`) proves integrity of storage, not honesty of the operator.

## The bundle

```json
{
  "bundle_version": 1,
  "chain_id": "...",
  "created_at": "2026-12-17T09:00:00.000Z",
  "attestations": [ /* DSSE envelopes, seq 1 .. N */ ],
  "checkpoint": { /* DSSE envelope: signed head at export time */ },
  "keys": [ /* the server's public JWKs; NOT trusted automatically */ ]
}
```

A bundle holds at most 5,000 attestations; page longer chains with
`/chains/{id}/attestations`. `POST /verify` accepts at most 10 MiB and 5,000
records per request. When a bundle is submitted, its own checkpoint is
verified like any other and used as a pin; a bundle whose tail was cut off
is reported as `truncated`.

## The checkpoint format

An in-toto Statement v1 in a DSSE envelope, same as an attestation:

```json
{
  "_type": "https://in-toto.io/Statement/v1",
  "subject": [{ "name": "urn:chainthread:chain:<chain id>",
                "digest": { "sha256": "<hash of the head record's payload bytes>" } }],
  "predicateType": "https://github.com/eugene001dayne/chain-thread/checkpoint/v1",
  "predicate": { "chainId": "...", "seq": 7, "issuedAt": "...Z", "kid": "<key thumbprint>" }
}
```

Same rules as attestations: canonical producer bytes, strict parse of the
signed payload, signature verified before parsing, the signed `kid` must match
the verifying key. A checkpoint cannot be passed off as an attestation (or the
reverse): their predicate types differ and the strict parsers reject each
other's statements.

## Verifying offline

You do not need the server to check a bundle. Save the server's public key from
a channel you trust (`GET /.well-known/chainthread-keys`), save a checkpoint
when you first receive a chain (`GET /chains/{id}/head`), and later:

```bash
python -m chainthread.verify bundle.json --key server-keys.json --checkpoint head.json
```

It trusts only the keys you pass with `--key` (the keys inside the bundle are
listed but never trusted), makes no network connection, prints the result as
JSON and exits 0 if it verified, 1 if it did not, 2 if the input could not be
used. `completeness.basis` in the output tells you how much was proved:
`external` means the chain was checked against a checkpoint you supplied, so a
chain cut short or rewritten would be caught; `bundle` means only the
checkpoint inside the bundle was used, which proves less (see above). Besides a
bundle it accepts a list of attestations or one attestation, `--pinned-head`
for an unsigned head you wrote down, and `--chain-id`. It gives the same answer
as the server's `POST /verify` because both run the same code
(`chainthread/attest/bundle.py`).

## Checking with an independent implementation

`sdk-js/verify.js` is a second verifier written in JavaScript, using only
Node.js's standard library:

```bash
node sdk-js/verify.js bundle.json --key server-keys.json --checkpoint head.json
```

It takes the same inputs and options as the Python command and gives the same
exit code and result; only the wording of error messages may differ.
`tests/test_js_verifier.py` runs both on the same files, including many
malformed records signed with the trusted key. Agreement on tested inputs is
strong evidence, not a proof that no input could tell them apart. If you write
a verifier in another language, start from `docs/attestation-v1.md` and the
golden vectors in `tests/vectors/`.
