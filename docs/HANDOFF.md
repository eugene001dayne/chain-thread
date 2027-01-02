# ChainThread: handoff and memory transfer

Written: 2026-12-18, at the end of Step 5e. Refreshed 2027-01-01 for Steps 5f to 7b. Read this first, then
`docs/STATUS.md` (what is done and next) and `docs/decisions.md` (every
decision with its reasons). This file is committed to a public repository and
deliberately contains no secrets and no personal data. Keep it that way.

Contents

1. [How to resume in a new chat](#1-how-to-resume-in-a-new-chat)
2. [The project in one page](#2-the-project-in-one-page)
3. [History and what was wrong with the original](#3-history-and-what-was-wrong-with-the-original)
4. [How we work (the protocol)](#4-how-we-work-the-protocol)
5. [Architecture](#5-architecture)
6. [The two signed formats](#6-the-two-signed-formats)
7. [The HTTP API](#7-the-http-api)
8. [Trust model: what is and is not proved](#8-trust-model-what-is-and-is-not-proved)
9. [Decision index](#9-decision-index)
10. [Verification discipline and how to reproduce it](#10-verification-discipline-and-how-to-reproduce-it)
11. [Current state, known issues and risks](#11-current-state-known-issues-and-risks)
12. [Roadmap with acceptance criteria](#12-roadmap-with-acceptance-criteria)
13. [Release and provenance plan](#13-release-and-provenance-plan)
14. [The ecosystem around the project (research, December 2026)](#14-the-ecosystem-around-the-project-research-december-2026)
15. [Things that were NOT verified](#15-things-that-were-not-verified)
16. [Glossary](#16-glossary)
17. [Appendices](#17-appendices)

---

## 1. How to resume in a new chat

A new assistant has no memory of this project. Everything it needs is in the
repository and in this file. The assistant's working sandbox does not persist,
so never rely on files that existed only in a previous chat.

**What to give the new chat**

1. This file (`docs/HANDOFF.md`).
2. `docs/decisions.md` and `docs/STATUS.md`.
3. A zip of the repository, made with:
   `git archive --format=zip -o ~/Desktop/chain-thread-snapshot.zip HEAD`
   (upload it; do not extract it inside the repository folder).

**Starter message to paste into the new chat**

> I'm continuing the ChainThread rebuild. Read the attached HANDOFF.md,
> decisions.md and STATUS.md fully before doing anything. Then: (1) confirm in
> your own words what the project is, what is done, and what step is next;
> (2) list anything in the documents that you think is wrong or unverified;
> (3) tell me the exact commands to check my local repo is in the state the
> documents describe (`git log --oneline -5`, `git status`, `python -m pytest -q`).
> Follow the working protocol in section 4: one step at a time, build and test
> in your sandbox first, deliver files with unique names and SHA-256
> checksums, give me Git Bash commands, and record every decision in
> decisions.md with its reason. You have authority to make design decisions
> that are best for the project, as long as you record them.

**First checks for the owner**

```bash
cd ~/Desktop/dayne1.me/chain-thread
source .venv/Scripts/activate
git switch main && git pull
git log --oneline -8
python -m pip install -e ".[dev]"
python -m pytest -q      # expect 1043 passed, 4 skipped on Windows (1047 elsewhere)
```

Steps 5e and 5f are merged by pull request; if the latest step's pull request
is not merged yet, merge it first. The tests in `main` should then total 1047
(1043 passed and 4 skipped on Windows). To try the server:
`python -m chainthread.server` (it prints an API key once; see
`docs/running.md`).

---

## 2. The project in one page

**ChainThread** is "open agent handoff protocol and verification
infrastructure": when one AI agent hands work to another, ChainThread
evaluates the handoff against a contract, records the result, and produces a
**signed, hash-chained attestation** of that evaluation that anyone can verify
later, offline, without trusting the server.

**The rebuild's goals (from the owner)**

- Fix the trust problems in the original (the "signing" was an unkeyed hash).
- Make it local-first: one install, no hosted database or service, users own
  their data (the owner cannot keep hosted services running).
- Provide a live, API-queryable verification endpoint (not a demo script):
  Ed25519 + SHA-256 hash-chained attestation of every compliance evaluation.
- Keep it current with the ecosystem (A2A, MCP, OpenTelemetry, Microsoft
  Agent Framework) and make integration easy so it gets users.
- Release on PyPI and npm with provenance, good keywords and READMEs.

**People and places**

- Owner: Eugene (GitHub account `eugene001dayne`). Repo:
  `https://github.com/eugene001dayne/chain-thread`. Default branch `main`.
- The package already exists on PyPI and npm as `chainthread` (the SDK sources
  in the repo are at version 0.10.0). The rebuilt release is planned as 0.11.0.
- Owner's environment: Windows, **Git Bash (MINGW64)** as the terminal (the
  owner asked for Git Bash, not PowerShell), VS Code, Python 3.14.6 in a
  venv at `.venv` inside the repo, GitHub Actions CI. (Node v24.22.1 and npm
  11.19.1 are installed, as of 2026-12-22.)
  Packages seen in the venv: fastapi 0.168, starlette 1.10, pydantic 2.14,
  httpx 0.29, cryptography 51.0.1, pytest 9.2.
- The assistant's sandbox (not the owner's machine) runs Python 3.12 and
  Node, used to build and test before delivering files.

---

## 3. History and what was wrong with the original

**Timeline**

- 2026-03-16: first commit. April 2: versions v0.6 to v0.8 (contract
  registry, PII, signing, framework adapters). April 13: v0.9 (policy
  envelope) and v0.10 (agent reputation). May: small fixes. Then months of
  silence; the hosted services it used (Supabase, Render) stopped working.
- 2026-12-10: the assistant read the original (`main.py`, 1393 lines, all
  state in Supabase over REST) and listed the problems below.
- 2026-12-11 to 2026-12-18: rebuild in small verified steps (section 12 and
  `docs/STATUS.md`).

**Problems found in the original**

1. "Signing" was a plain SHA-256 hash with no key; anyone could forge it.
2. No authentication on any route; CORS allowed every origin; clients
   defaulted to a public, free-tier hosted server.
3. `/health` reported `ok` while the database was failing.
4. The server started with no database config and failed on the first
   request (environment variables were read with `os.getenv`, no validation).
5. Blocked evaluations were thrown away instead of recorded.
6. The contract engine failed open: unknown assertion types and unknown type
   names silently passed; a mistyped key meant "no rules"; `true` passed an
   "int" check; regex patterns came from callers unbounded; an invalid
   pattern caused a server error.
7. The PII scanner skipped everything inside lists, detected API keys but
   never redacted them, had a quadratic-time email pattern, and flagged any
   16 digits as a card number.
8. The AutoGen adapter file was empty while `adapters/__init__.py` imported
   it, so importing the adapters package fails.
9. README: leftover prompt text ("What makes the above still obviously AI
   generated?" and "Now make it not obviously AI generated", around lines
   133 to 142) followed by a full duplicate of the README.
10. SDKs: Python client is synchronous with no timeouts or retries and no
    classifiers; JS client is CommonJS only, no types, no README.
11. Dependencies unpinned.

**Legacy layout (removed in Step 5g, the adapters in 7a; the code is at git tag `legacy-before-5g`)**

`main.py` (old FastAPI app), `chainthread/{__init__,confidence_decay,dlq,
envelope,lineage}.py` (legacy modules imported by the package `__init__`),
`adapters/` (langchain, crewai, empty autogen), `sdk-python/` (module
`chainthread.py`, `setup.py`), `sdk-js/` (`index.js`, `package.json`),
`demo.py`, `Procfile`, `render.yaml`, `.env.example` (Supabase variables),
`requirements.txt`, `LICENSE`.

---

## 4. How we work (the protocol)

This protocol exists because of real mistakes. Follow it.

**Each step**

1. **Design first** for anything that is a public contract (a format, an API
   shape): write it down, give the reasons, and record it in
   `docs/decisions.md`. Do not start from code.
2. **Build in the assistant's sandbox**, with tests, before the owner sees
   the files.
3. **Prove the tests can fail**: mutation testing (deliberately break the code
   in each way that matters; every break must make a test fail). A mutation
   that survives means either a missing test or an equivalent mutant; say
   which.
4. **Cross-check independently** where other languages must reproduce
   something (Node.js scripts using only its standard library), and compare
   ported behaviour against the original code on random inputs
   (differential testing).
5. **Deliver files with unique names** (for example `s5e_app.py`, never
   `app.py`) together with SHA-256 checksums. The owner's Downloads folder
   contains many unrelated files with generic names, and browsers rename
   duplicates (`file (1).md`).
6. **Give Git Bash commands, one block at a time**: make a branch first,
   `git branch --show-current` before committing, `cp` each file to its
   destination, `sha256sum` and compare, `python -m pytest -q`, `git add`
   explicit paths, `git status --short`, commit (one commit per step), push,
   open a PR, wait for the four CI checks, merge.
7. **Read the owner's pasted log carefully.** Check every checksum against
   what you gave, the test counts (Windows runs show `N passed, 2 skipped`),
   the branch name, and the `git status` list. Point out any deviation,
   including ones the owner did not mention. Past examples: an old copy of a
   doc was copied instead of the new one (checksum mismatch the owner did not
   notice); a commit went straight to `main`; a commit was made before the
   tests ran because of a typo.
8. **Update the docs every step**: `docs/decisions.md` (append), `docs/STATUS.md`
   (rewrite the living status), and refresh this handoff at each milestone.

**Rules of conduct**

- Never claim "no mistakes". Say what was verified and how, and what was not.
- Correct your own earlier errors openly (examples: an unfounded claim about
  redaction order was removed after mutation testing; a verification
  prediction was wrong).
- Another AI's review is input, not evidence. Check its claims against
  sources. (One review overstated an expired individual IETF draft as a
  standard, claimed a registered extension URI that could not be confirmed,
  and described the DSSE verification order backwards.)
- Search for anything that may have changed (versions, specs, platform
  behaviour) before relying on memory. Say plainly when something is unverified.
- Decisions: the owner delegated design decisions. Make the choice best for the
  project and record it with its reason in `docs/decisions.md`. Ask the owner
  only when the choice depends on something only they know.

**Owner preferences**

- Fast-moving, direct; wants thorough reading of context before action.
- Wants to learn "like an experienced developer": first principles, one step at
  a time, no bulk file creation. Deliverables in plain prose where prose
  fits; code and commands in code blocks.
- Wants only Git Bash commands.
- Typical slips to guard against: pasting terminal output back into the
  terminal, typos in command names, running commands in the wrong project
  folder, committing on `main`. Keep command blocks short and make the safety
  checks part of the commands.

**Git and identity**

- Commits must use the GitHub account's own verified email so they count on
  the contribution graph: `git config --local user.name` and
  `git config --local user.email` set inside this repo only. Never rewrite
  history or backdate commits.
- `git config --global core.pager cat` is set (avoids a stuck pager).
- A local pre-commit hook refuses commits on `main`. It lives in `.git/hooks`
  and is NOT in the repo; re-create it in a fresh clone:
  ```bash
  printf '%s\n' '#!/bin/sh' 'branch=$(git symbolic-ref --short HEAD 2>/dev/null)' 'if [ "$branch" = "main" ]; then echo "Refusing to commit directly to main. Run: git switch -c <name>" >&2; exit 1; fi' > .git/hooks/pre-commit
  ```
- A GitHub branch ruleset for `main` (require PR and passing checks) is
  recommended; not confirmed enabled.
- CRLF warnings on `git add` are harmless. `.gitattributes` marks
  `tests/vectors/**` as `-text` so signed vector files are never rewritten.

---

## 5. Architecture

**Layers (each depends only on the ones above it)**

```
canonical.py   strict_json.py   keys.py            (pure building blocks)
        dsse.py                                    (signed envelope)
   statement.py   checkpoint.py                    (the two signed formats)
        chain.py                                   (chain verification)
        bundle.py                                  (verify a bundle/chain/attestation, no server)
   verify.py                                       (offline command, uses only the layers above)
        store.py                                   (SQLite: append-only, atomic)
evaluate.py  pii.py                                (pure: contract + PII engines)
server/rawjson.py  server/service.py  server/proofs.py   (domain layer)
server/auth.py                                     (API keys, bearer middleware)
server/app.py                                      (HTTP over FastAPI)
server/startup.py  server/cli.py  server/__main__.py   (settings, checks, run command)
```

**Module map** (lines and tests as of 2027-01-01; 1047 tests in total, 1043 passed and 4 skipped on Windows)

| File | What it does | Tests |
|------|--------------|-------|
| `chainthread/attest/canonical.py` (135) | RFC 8785-subset canonical JSON (UTF-16 key order, integers only), SHA-256 helpers | `test_attest_canonical.py` 43 |
| `chainthread/attest/strict_json.py` (79) | Strict parser for signed content: no duplicate keys, NaN, floats, BOM | `test_attest_strict_json.py` 21 |
| `chainthread/attest/keys.py` (176) | Ed25519 keys, JWK, RFC 7638 key ids, key file (owner-only, never overwritten) | `test_attest_keys.py` 26 |
| `chainthread/attest/dsse.py` (230) | DSSE v1.0.2: PAE (byte lengths), strict base64, sign, verify (signature before parsing) | `test_attest_dsse.py` 54 |
| `chainthread/attest/statement.py` (345) | The attestation record: build, strict parse, `verify_record`, timestamps | `test_attest_statement.py` 83 |
| `chainthread/attest/chain.py` (182) | Chain verification: sequence, links, pinned head, first-break result, continuation | `test_attest_chain.py` 39 |
| `chainthread/attest/bundle.py` (192) | The logic behind `POST /verify`, with no server: `verify_request`, key and pin parsing | `test_attest_bundle.py` 21 |
| `chainthread/verify.py` (194) | `python -m chainthread.verify`: offline command, exit codes 0/1/2, completeness note | `test_verify_cli.py` 68 |
| `chainthread/cli.py`, `__main__.py`, `pyproject.toml` | the `chainthread` command; package metadata and extras | `test_unified_cli.py` 9 |
| `chainthread/client.py`, `net.py` | the Python client and the shared loopback check | `test_client.py` 41 |
| `sdk-js/verify.js` (732) | The offline verifier in JavaScript, Node built-ins only | `test_js_verifier.py` 15 (with `js_harness.js`) |
| `chainthread/attest/checkpoint.py` (147) | Signed chain head ("checkpoint"): build, issue, parse, verify | `test_attest_checkpoint.py` 40 |
| `chainthread/attest/store.py` (369) | SQLite store, schema v3 (adds `api_keys`), versioned migrations, atomic append | `test_attest_store.py` 29 |
| `chainthread/evaluate.py` (247) | Contract engine (pure), strict contract parsing, stored-bytes serialization | `test_evaluate.py` 64 |
| `chainthread/pii.py` (200) | PII detect/redact (pure) | `test_pii_engine.py` 40 |
| `chainthread/server/rawjson.py` (110) | Reads request bodies as raw bytes; exact bytes of the `payload` member | `test_server_rawjson.py` 25 |
| `chainthread/server/service.py` (435) | Chains, envelopes, evaluations, attestations in one transaction; re-validation; violations; health | `test_server_service.py` 75 |
| `chainthread/server/proofs.py` (262) | Keys (JWKS), attestation reads, heads, bundles, verification | `test_server_proofs.py` 43 |
| `chainthread/server/errors.py` (11) | `ServiceError` | (covered) |
| `chainthread/server/auth.py` (163) | API keys (hash only, revoke only) and the pure-ASGI bearer middleware | `test_server_auth.py` 105 |
| `chainthread/server/app.py` (317) | FastAPI app: routes, pinned `OPEN_ROUTES`, one error shape, body limits, CORS, security headers | `test_server_app.py` 30, `test_server_app_proofs.py` 12 |
| `chainthread/server/startup.py` (193) | Settings from flags and environment, startup checks, bind guard, builds the app | `test_server_startup.py` 58 |
| `chainthread/server/cli.py` (140), `__main__.py` (8) | `python -m chainthread.server` and `keys create/list/revoke` | `test_server_cli.py` 25 |
| `chainthread/version.py` | `__version__ = "0.11.0.dev0"` (recorded in every attestation) | |
| `tests/vectors/attestation-v1.json` | Golden vectors (RFC 8032 test key, two chained records) for other languages | used by statement and chain tests |
| `chainthread/__init__.py` | exports only `__version__`; importing the package loads nothing else | `test_package_layout.py` 3 |
| (PII routes in `server/service.py` and `server/app.py`) | `POST /pii/scan`, `POST /pii/redact`, stateless | `test_server_pii.py` 59 |
| `tests/conftest.py` | runs in-process tests with SQLite sync OFF (S8); marker `production_sync` opts out | `test_store_sync_mode.py` 10 |
| `pytest.ini` | `testpaths = tests`; filters one TestClient deprecation warning | |
| `.github/workflows/ci.yml` | Tests on ubuntu and windows, Python 3.12 and 3.14 | |

**Database (schema version 3, file `chainthread.db`, default under
`~/.chainthread/`, or `$CHAINTHREAD_HOME`)**

- `attestations(chain_id, seq, record_hash, prev, kid, issued_at, envelope,
  stored_at)`: primary key `(chain_id, seq)`. Triggers: contiguous inserts,
  no update, no delete. The signed `envelope` is authoritative; the other
  columns are index copies that nothing trusts.
- `chains(chain_id, name, description, tags, created_at)`.
- `envelopes(envelope_id, chain_id, sender/receiver ids and roles, summary,
  provenance, policy_envelope, payload BLOB, pii_detected, pii_findings,
  status, created_at)`. `payload` is the exact bytes the client sent.
- `evaluations(chain_id, seq, envelope_id, trigger, contract BLOB,
  violations BLOB, result, on_fail, created_at)`: `(chain_id, seq)` is a
  foreign key to `attestations`. `trigger` is `create` or `revalidate`.
- All of `chains`, `envelopes`, `evaluations` are append-only (triggers).
- `api_keys(key_id, key_hash, label, created_at, revoked_at)`: only a SHA-256
  hash of each key; rows cannot be deleted and the only change allowed is
  revoking a key, once (triggers).
- WAL mode, `synchronous=FULL`, `busy_timeout` 30 s, one connection per
  operation, writers use `BEGIN IMMEDIATE`. `PRAGMA user_version` = 3.
  Migrations are applied in one transaction; a newer database is refused.

**Data flow of `POST /envelopes`**

1. `app.py` checks `Content-Type: application/json`, enforces the 1 MiB limit
   (declared length first, then while streaming), passes the raw bytes on.
2. `service.create_envelope`: strict parse (`rawjson.loads_request`), strict
   field validation, depth limit, slice out the exact `payload` bytes
   (`member_bytes`), strict contract parse (`evaluate.contract_from_dict`),
   evaluate, PII scan, choose the status.
3. One transaction: check the chain exists; insert the envelope; inside the
   write lock read `seq` and `prev`, sign the attestation (`attest`), insert
   it; insert the evaluation row. Any failure rolls everything back.
4. The response carries the result and the `attestation` (with the signed
   envelope).

---

## 6. The two signed formats

Both are **in-toto Statement v1 inside a DSSE v1.0.2 envelope**, Ed25519,
SHA-256, payload type `application/vnd.in-toto+json`.

**Attestation** (predicate type
`https://github.com/eugene001dayne/chain-thread/attestation/v1`), one per
evaluation:

```
subject:   [{ name: "urn:chainthread:envelope:<id>",
              digest: { sha256: <hex of the exact payload bytes evaluated> } }]
predicate: { chainId, seq, prev (hash of previous record's payload bytes, null at seq 1),
             issuedAt (UTC, ms, "...Z"), kid (RFC 7638 key thumbprint),
             evaluation: { contract: { sha256, name?, version? }, result (pass|fail),
                           violationCount, violationsSha256 },
             evaluator: { name, version } }
```

**Checkpoint** (signed head; predicate type
`.../checkpoint/v1`):

```
subject:   [{ name: "urn:chainthread:chain:<id>", digest: { sha256: <head record hash> } }]
predicate: { chainId, seq, issuedAt, kid }
```

**Rules common to both** (full list in `docs/attestation-v1.md`)

- Producers serialize canonical JSON; verifiers require canonical bytes and
  use the stored bytes as they are (never re-serialize).
- Signed payload parsed strictly (exact key sets, exact types, no unknown
  fields, no floats); the unsigned DSSE envelope is parsed leniently.
- Signature verified before the payload is parsed. The signed `kid` must equal
  the key that verified. Order comes from `seq` and `prev`, never the clock.
- Digests are lowercase hex SHA-256 over exact stored bytes (input,
  contract, violations).
- Any change to fields means a new predicate type (`/v2`).

---

## 7. The HTTP API

Base: `python -m chainthread.server` (default `http://127.0.0.1:8765`), built
by `chainthread.server.app.create_app(service, api_keys=...)`. **Every route
needs `Authorization: Bearer <key>` except `GET /`, `GET /health` and
`GET /.well-known/chainthread-keys`** (the pinned `OPEN_ROUTES`); a missing or
bad key gives 401 `unauthorized`. CORS is closed unless origins are
configured, and `/docs` is off unless `--docs` is given. See `docs/running.md`.
Every response has `Cache-Control: no-store`, `X-Content-Type-Options:
nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer` and a strict
`Content-Security-Policy`. Every error is `{"error": {"code", "message"}}` (422 query errors
add `problems`). Create routes return 200.

| Method and path | Purpose |
|-----------------|---------|
| `GET /` | name, version, docs link |
| `GET /health` | 200 `{status, database, schema_version, signing_key_id}` or 503 |
| `POST /chains`, `GET /chains`, `GET /chains/{id}` | chains (`name`, `description`, `tags`) |
| `POST /envelopes` | evaluate + store + attest (body below) |
| `GET /envelopes/{id}` | envelope, parsed payload, `payload_sha256`, all evaluations |
| `GET /chains/{id}/envelopes?limit&offset` | envelopes in creation order |
| `POST /envelopes/{id}/validate` | re-evaluate against the original contract; new attestation |
| `GET /violations?chain_id&limit&offset` | one entry per failed evaluation |
| `GET /.well-known/chainthread-keys` | JWK set of the server's public keys (incl. retired) |
| `GET /chains/{id}/attestations?after_seq&limit` | attestations with `record_hash` computed from payload |
| `GET /attestations/{chain_id}/{seq}` | one attestation |
| `GET /chains/{id}/head` | freshly signed checkpoint + head |
| `GET /chains/{id}/bundle` | portable bundle (max 5,000 attestations) |
| `GET /chains/{id}/verify?pinned_seq&pinned_hash` | server checks its own chain (optionally against a pinned head) |
| `POST /pii/scan` | body `{payload, redact?}`: kinds of personal data found per field (never the text); stateless |
| `POST /pii/redact` | body `{payload}`: a redacted copy and the field names; stateless |
| `POST /verify` | verify `{envelope}` or `{chain}` or `{bundle}`; optional `trusted_keys`, `pinned_head` or `checkpoint`, `chain_id`; always 200 with `ok` |

**Envelope body** (all strict; unknown fields rejected; a top-level
`on_fail` is rejected with a hint): `chain_id`, `sender_id`, `sender_role`,
`receiver_id`, `receiver_role`, `summary`, `payload` (object), optional
`provenance` (list of `{field, source, tool_name?, confidence?}`), `contract`
(`{required_fields, assertions[{field,type,value}], on_fail}` with types
`exists`, `type_check`, `range`, `regex`), `policy_envelope`.

**Statuses**: `delivered` (passed), `blocked`, `escalate`, `log_and_proceed`
(failed, according to `contract.on_fail`). Escalation does not yet route to a
review queue (HITL is not ported).

**Legacy routes and their fate**

| Old route group | Fate |
|-----------------|------|
| `/`, `/health`, `/chains`, `/envelopes`, `/envelopes/{id}`, `/chains/{id}/envelopes`, `/envelopes/{id}/validate`, `/violations` | kept, with stricter behaviour (see decisions) |
| `POST /sign` | removed (signing is automatic) |
| `POST /verify` | replaced by real verification |
| `/pii/scan`, `/pii/redact` | ported in Step 5g; `/pii/redact` now takes `{"payload": ...}` instead of the payload itself |
| `/dlq*`, `/lineage*`, `/analytics*`, `/envelopes/{id}/respond` and `/responses`, `/webhooks*`, `/hitl*`, `/registry*`, `/reputation*`, `/dashboard/stats`, `/checkpoints*` (old rollback snapshots), `/bridge/*`, `/envelopes/{id}/policy-envelope` | not in the first release; listed in the changelog as coming back |

Terminology warning: the legacy `/checkpoints` routes were chain-state
snapshots for rollback. The new "checkpoint" is a signed head. When the legacy
feature is ported, call it "rollback snapshot" to avoid confusion.

---

## 8. Trust model: what is and is not proved

**Proved** by an attestation chain verified against a trusted key: this key
issued these records, in this order, unaltered since; each record commits to
the exact input bytes, contract and violations of one evaluation.

**Not proved**

- That the evaluation logic was correct, or the result true.
- That the chain was not truncated or rewritten, unless the verifier has a
  **checkpoint or head saved outside the server** before the change.
- That the key was not stolen: anyone with the private key can issue a
  complete, consistent chain that never existed.
- When something really happened (`issuedAt` is the issuing machine's clock).
- That no personal data is present (PII detection is heuristic).

**Rules that keep verification honest**

- Keys inside a submitted bundle are never trusted automatically (V1). A
  verifier trusts only configured keys or keys the caller names.
- `GET /chains/{id}/verify` (the server checking itself) proves storage
  integrity, not the operator's honesty (V3).
- The private key is stored unencrypted in a file with owner-only permissions
  (like an SSH host key); on Windows the permission bits are not enforced, so
  protection relies on the user profile folder.
- History is append-only; there is no deletion of an envelope's payload (open
  issue for privacy requests; see roadmap).

---

## 9. Decision index

One line each; reasons and details are in `docs/decisions.md`.

- **P1** fix trust first, release in stages. **P2** local-first, no hosted
  service. **P3** branch+PR workflow, CI, checksums, commit guard. **P4**
  honest commit identity. **P5** first release = core routes only. **P6**
  provenance on PyPI and npm, keywords and READMEs. **P7** verification
  discipline (vectors, mutation tests, cross-checks). **P8** handoff docs.
- **C1** RFC 8785 subset, UTF-16 key order. **C2** no floats in signed
  content. **K1** Ed25519 via `cryptography`, RFC 7638 key ids. **K2** key
  file never overwritten, unencrypted.
- **A1** DSSE + in-toto instead of a homemade envelope. **A2** predicate URI
  under the GitHub namespace. **A3-A10** exact bytes hashed, canonical bytes
  required, order by `seq`/`prev`, `kid` inside the signed payload, strict
  signed payload, signature before parse, SHA-256+Ed25519 only.
  **A11-A14** chain verification results, key rotation, no clock checks,
  pinned head for truncation. **A15** signed checkpoints.
- **S1-S6** SQLite, connection per operation, `BEGIN IMMEDIATE`, signing
  inside the lock, envelope authoritative, append-only triggers.
- **API1** attest every evaluation incl. blocked. **API2** hash exact bytes.
  **API3** chain must exist. **API4** `/sign` removed, `/verify` real.
  **API5** safe defaults (loopback, closed CORS, API key, startup checks;
  not yet built). **API6** `on_fail` only in the contract. **API7** raw-body
  reading. **API8** body 1 MiB, payload depth 32. **API9** escalate/log
  statuses without HITL. **API10** no violations table. **API11** snake_case
  HTTP, camelCase predicate. **API12** append-only history (privacy
  limitation). **API13** re-validation adds an attestation. **API14**
  versioned migrations. **API15** strict validation. **API16** create routes
  return 200. **API17** one error shape, no leaks. **API18** content type and
  size limits. **API19** truthful health. **API20** safe headers. **API21**
  documentation-only body models. **API22** threadpool for blocking calls.
  **API23** bundle format and limits. **API24** fresh checkpoint per call,
  JWKS with retired keys. **API25** record hash from payload, integrity errors.
  **API26** API keys, hash only, revoke only (schema v3). **API27** pinned
  open routes, auth before routing, uniform 401, docs off by default.
  **API28** CORS closed by default, no wildcard, no credentials. **API29** run
  command, settings, `keys` commands. **API30** startup refusals and the bind
  guard. **API31** more security headers. **API32** owner-only data folder.
  **API33** what is deliberately not done (TLS, rate limits, key scopes).
  **V4** one verification code for server and offline. **V5** the offline command and its input rules. **V6** the result states how complete the proof is. **API34** PII routes, stateless, body `{payload}`. **API35** removal of the
  old code, light package `__init__`, git tag `legacy-before-5g`.
- **V1** bundle keys never auto-trusted. **V2** failures are 200 with
  `ok:false`. **V3** self-verification limits.
- **E1-E8** contract engine changes (booleans, floats, fail-closed unknown
  types, range rules, regex limits, strict contracts, total function).
- **PII1-PII7** PII engine changes and known limitations.

---

## 10. Verification discipline and how to reproduce it

**Run the tests**: `python -m pytest -q` (Windows: 621 passed, 2 skipped; the
two skipped check Linux permission bits).

**Known-answer vectors used**: RFC 8032 test 1 (Ed25519), RFC 8037 A.3 (JWK
thumbprint), DSSE spec vector (`DSSEv1 29 http://example.com/HelloWorld 11
hello world`), RFC 8785 key ordering example, plus our own golden file
`tests/vectors/attestation-v1.json` (the key is the RFC 8032 test-1 key).

**Mutation testing pattern** (used on every module; keep using it). In bash,
for each deliberate break: copy the module aside, replace one exact snippet,
run the module's tests, expect at least one failure, restore from the copy,
and finally confirm the file is identical and the tests pass:

```bash
mut(){ python3 - "$2" "$3" "$4" <<'PY'
import sys
path, old, new = sys.argv[1], sys.argv[2], sys.argv[3]
s = open(path).read()
assert old in s, "pattern not found: " + old[:80]
open(path, 'w').write(s.replace(old, new, 1))
PY
echo "== $1 =="; run; restore; }
```

Examples of breaks that matter: skip the signature check, trust a key from the
submitted bundle, hash a re-serialized payload instead of the exact bytes,
remove an append-only trigger, skip the chain-exists check, drop the
body-size cap. Survivors must be explained: either add a missing test or show
the mutant is equivalent (an example is on record in `decisions.md`).

**Differential testing**: the original `validate_contract` and the original
PII scanner were extracted from the legacy `main.py` and compared with the new
engines on tens of thousands of random inputs; every difference had to be
explained by a recorded decision (E1-E8, PII1-PII6). Pinned outputs recorded
from the originals are in `tests/test_evaluate.py` and
`tests/test_pii_engine.py`.

**Independent cross-check (Node.js, standard library only)**: see Appendix B.
It verifies a real bundle (signatures, canonical form, sequence, hash links,
key thumbprint, checkpoint) without any ChainThread code.

---

## 11. Current state, known issues and risks

**State**: Steps 1 to 5f are built and tested. The cryptographic core,
local storage, contract and PII engines, domain service, HTTP app, proof
routes, API-key authentication, CORS, startup checks and the run command
(`python -m chainthread.server`) exist, and so do the PII routes. The old
Supabase code was removed in Step 5g (git tag `legacy-before-5g`).
`chainthread/__init__.py` exports only `__version__`. Not yet done: the offline
verifier, the client and adapters rewrite, README, packaging and release.

**Known issues and open items**

1. Slow full test runs on the owner's machine (120 to 218 s, against about 5 s
   in the assistant's sandbox and about 1 minute on GitHub's Windows runner).
   Diagnosed 2026-12-22 with `s5f_diag_sqlite_timing.py` (40 writes each, ms per
   write): 126.8 as ChainThread does it (a connection per write, WAL, sync
   FULL), 20.1 with sync off, 30.8 with one persistent connection, 130.6
   without WAL. So the disk sync dominates and opening a connection per write
   multiplies it. Fix (decision S8): the sync mode is a module constant in
   `store.py`, FULL in production, and `tests/conftest.py` lowers it to OFF for
   in-process tests (marker `production_sync` opts out; a test pins FULL).
   Record the new run time after merging. A persistent connection in production
   was not adopted (it would change S2).
2. Done in Step 5f: authentication, CORS policy and startup checks. Limits are in API33 (no TLS, no rate limiting, no Host check, all keys equal).
3. Resolved in 5g: the legacy code is gone, so importing a new module no
   longer loads it (tests check this in a fresh interpreter).
4. Resolved in 7a: one `chainthread` package with a `server` extra (R1); the
   client joins it in 7b.
5. Resolved in 7a: `pyproject.toml` states tested minimum versions (R4); the
   `requirements*.txt` files are gone.
6. README needs a full rewrite (stray prompt text, duplicate copy).
7. SDK gaps: the Python client is rewritten (7b; synchronous, no retries);
   the JavaScript one is rewritten in 7c.
8. Starlette's TestClient prints a deprecation warning that says to install
   `httpx2` instead; filtered in `pytest.ini`. Check what that package is on
   PyPI before adopting it.
9. Resolved in 7b: the CI warning was the Node 20 action versions.
10. Privacy deletion: history tables are append-only, so a payload cannot be
    erased. Needs a redaction/tombstone design that keeps digests verifiable.
11. Regex assertions: length limits only; Python `re` can still backtrack
    badly on adversarial patterns (consider an RE2-based engine).
12. Private key unencrypted at rest (passphrase/OS keychain is future work).
13. Key rotation exists in the verifier (retired keys list) but there is no
    command to rotate; retired keys are not yet loaded from disk.
14. `Store.chains()` (attestation chains) can be confused with the `chains`
    table used by the service; consider renaming.
15. Branch hygiene: delete merged branches; enable "automatically delete head
    branches" on GitHub.
16. Line endings: the repository stores LF; Windows checkouts have CRLF.
17. The server has been run by hand only on Linux (a real process driven with
    `curl`); Windows is covered by the test suite only.

---

## 12. Roadmap with acceptance criteria

**Step 5f: authentication, CORS, startup, run command** (done 2026-12-22)

Decisions API26 to API33; user guide `docs/running.md`. Summary: API keys
(`ctk_...`, hash only, revoke only, shown once), pinned open routes, uniform
401, CORS closed by default, startup refusals, bind guard, `keys` commands.

**Step 5g: PII routes and legacy removal**

Done 2026-12-24 (decisions API34, API35): the two PII routes over
`chainthread/pii.py`; `main.py`, `demo.py`, `Procfile`, `render.yaml`,
`.env.example` and the four legacy modules deleted; `chainthread/__init__.py`
exports only `__version__`; the empty AutoGen adapter removed. The langchain and
crewai adapters and both SDKs were left alone and still target the old API
(Step 7 and after). Keep a changelog of every breaking change (list in
section 12, Steps 7 and 8).

**Step 6: standalone offline verifier**

- **6a, done 2026-12-30** (decisions V4 to V6; `docs/proofs.md`, "Verifying
  offline"): `python -m chainthread.verify bundle.json --key keys.json
  [--checkpoint head.json]`, later `chainthread verify`. It reads a bundle, a
  chain or one attestation, trusts only the keys given, optionally a saved
  checkpoint or pinned head, prints JSON and sets the exit code (0, 1, 2). No
  network. Only the standard library plus `cryptography`. It shares its code
  with `POST /verify`.
- **6b, done 2026-12-30** (decisions V7, A16): `sdk-js/verify.js`, the same
  verifier using only Node's `crypto` and `fs`, checked against the Python one
  on the golden vectors and about 2,400 inputs. Listing it in the npm package is
  part of Step 7.

**Steps 7 and 8: packaging, README, release**

7a done 2026-12-31 (decisions R1 to R6): `pyproject.toml` with the `server` extra,
the `chainthread serve | keys | verify` command, Python 3.10 or newer, tested
minimum versions, CI checks of the built wheel, adapters removed. Verified
against the registries: 0.10.0 is the latest on PyPI and npm, each holding only
the old client; the owner can sign in to both with two-factor authentication.
7b done 2027-01-01 (decisions R7 to R9): the Python client `chainthread.client`,
`sdk-python/` removed, CI actions on Node 24.
Next: 7c npm package, 7d README and changelog, 8 release.

- Rewrite the README (honest claims, the "what it proves / does not prove"
  section, quick start for local use, verification walkthrough with a saved
  checkpoint).
- Keywords and classifiers for both packages; license; changelog; version
  0.11.0 (`chainthread/version.py`); pinned requirements; PyPI and npm
  metadata (see section 13).
- Breaking changes to list: `POST /sign` removed; `POST /verify` is real
  verification; top-level `on_fail` removed; strict contract and request
  validation; booleans no longer numbers; unknown assertion types rejected;
  envelopes require an existing chain; blocked envelopes are stored; API key
  required; unported routes absent; hosted default URL removed; `POST /pii/redact` takes
  `{"payload": ...}`; the AutoGen adapter removed.
- Release workflows with provenance (section 13).

**After the first release**

1. A2A extension: package the attestation/handoff contract as an A2A
   extension with its own URI, declared in the Agent Card; open a proposal
   issue on the A2A repository.
2. Microsoft Agent Framework adapter (replacing the empty AutoGen adapter);
   OpenAI Agents SDK handoff hook; LangGraph adapter.
3. MCP server (tools such as `create_handoff`, `verify_handoff`,
   `get_chain`) and registry listing.
4. OpenTelemetry `invoke_agent` spans with the chain id.
5. Port the unported features one by one (HITL, webhooks, registry,
   reputation, DLQ, lineage, analytics), each on the new storage.
6. Witness/anchoring of checkpoints (publish heads somewhere the operator
   cannot alter), key rotation and passphrase tooling, payload redaction
   design, RE2-based regex engine.

---

## 13. Release and provenance plan

The owner requires provenance on both registries.

- **PyPI**: use trusted publishing from GitHub Actions. From
  `pypa/gh-action-pypi-publish` v1.11.0 onward, projects using trusted
  publishing automatically produce and publish digital attestations.
  Configure the trusted publisher on PyPI (repository, workflow file,
  environment).
- **npm**: use trusted publishing with **staged publishing**. As researched in
  December 2026: staged publishing uploads the tarball to a queue and a
  maintainer must approve it (with 2FA) before it becomes installable; it
  needs npm CLI 11.15.0 or newer; a trusted publisher can be restricted to
  stage-only; OIDC cannot approve a stage; the workflow runs
  `npm stage publish --provenance`; provenance carries over on approval.
  Checked again 2026-12-22 against the npm documentation: staged publishing is
  generally available, needs npm 11.15.0 or newer and Node 22.14.0 or newer,
  and `npm stage publish` can also be run locally (the docs recommend CI). The
  claim that `--provenance` applies to the staged command, and that provenance
  needs CI, is still unverified.
- To verify when building the workflows (not yet checked): how npm matches
  `repository` in `package.json` for a repository with `sdk-js` in a
  subfolder (the field has a `directory` option), the exact approval flow
  (`npm stage approve` and the web UI), and the Python build layout after the
  packaging decision.
- Package metadata: strong keywords (agent handoff, multi-agent, attestation,
  verifiable, DSSE, in-toto, A2A, MCP, compliance, audit trail, local-first)
  and classifiers; the existing JS keywords are only
  `ai, agents, handoff, multi-agent, protocol`.
- Old hosted-URL defaults (`chain-thread.onrender.com`) must go: both SDKs,
  both adapters (`crewai`, `langchain`), the `sdk-js/package.json` homepage
  and the README.

---

## 14. The ecosystem around the project (research, December 2026)

Facts found by searching in December 2026. Dates are as reported by sources;
re-check before relying on them.

- **A2A (Agent2Agent)**: the spec froze around March 2026; the JavaScript SDK
  reached 1.0 GA on 22 July 2026; the Python SDK has a compatibility mode for
  the older 0.3 spec. Extensions are declared in the Agent Card and opted into
  per request; Agent Cards can be signed (JSON canonicalization). A September
  2026 IETF individual draft covers A2A trust and verifiable provenance.
- **Microsoft Agent Framework** reached 1.0 on 3 April 2026; AutoGen went into
  maintenance mode in October 2025. **LangGraph 1.0** reached GA in October
  2025. The OpenAI Agents SDK keeps handoffs and guardrails inside a single
  run, with guardrails covering only the first and last agent, which is the
  gap ChainThread fills (verification at every handoff, across frameworks).
- **OpenTelemetry GenAI semantic conventions** moved to their own repository
  on 12 June 2026 and are still marked Development; `invoke_agent` spans carry
  agent id, name and version; there are MCP conventions too.
- **MCP registry**: listing requires the package to be already published on
  npm or PyPI; add `mcpName` to `package.json` (or an `mcp-name` line in the
  PyPI README), write `server.json`, run `mcp-publisher login github` then
  publish; names start with `io.github.<user>/`; the description is limited to
  100 characters; the registry is in preview.
- **Related individual IETF drafts** (not standards; several expired): MAS
  (monotonic attestation service, informational, expired), Acta signed
  receipts (Ed25519 + RFC 8785, optional chaining), AIVS (hash-chained
  signed audit log), asqav compliance receipts (DSSE + in-toto, a product also
  exists on PyPI), decision receipts, agent audit records, mandate evidence,
  and a SCITT-based agent provenance draft (several of these are known only by
  title or abstract). There is also a proposal in the
  in-toto attestation repository to register an agent-execution-receipt
  predicate. The space is crowded: the receipt format will not differentiate
  ChainThread; local-first, automatic attestation of every evaluation,
  offline verification and cross-framework chains might.
- **DSSE v1.0.2** (May 2024) and **in-toto Statement v1**: in-toto
  recommends DSSE as the envelope; PAE uses byte lengths; verifiers should
  accept standard or URL-safe base64.

---

## 15. Things that were NOT verified

A new assistant must not treat these as facts.

- Interoperability with Cosign, Witness or other DSSE tools was not tested.
- No "handoff receipts" IETF draft was found; a review claimed one.
- A claimed registered A2A extension URI for "signed receipts" could not be
  confirmed (related drafts exist).
- The npm and PyPI provenance details in section 13 beyond the facts listed.
- The Starlette TestClient deprecation message suggests another package; its
  details were not checked.
- That adversarial regex patterns cannot stall the server: only length limits
  exist.
- The cause of the slow test runs on the owner's machine.
- Running `python -m chainthread.server` on Windows (only Linux was tried by
  hand), and what the `httpx2` package named in the Starlette warning is.
- That versions 0.10.0 are what is live on PyPI and npm (not looked up).
- That branch protection on `main` is enabled.
- Behaviour on Linux of the two permission tests on the owner's machine (they
  are skipped on Windows; they pass in the assistant's sandbox and in CI).

---

## 16. Glossary

- **Attestation**: the signed record of one evaluation (section 6).
- **Bundle**: a portable export of a chain, its checkpoint and the server's
  keys, for offline verification (V1: its keys are not trusted automatically).
- **Chain**: a handoff chain (`chain_id`) and, over the same id, its hash chain
  of attestations.
- **Checkpoint / head**: a signed statement of how far a chain has reached;
  only meaningful if saved where the server cannot alter it.
- **Contract**: required fields, assertions and `on_fail` that a payload must
  satisfy.
- **DSSE**: Dead Simple Signing Envelope; signs the payload type and exact
  payload bytes (PAE).
- **Envelope**: ambiguous word. A *handoff envelope* is one agent-to-agent
  handoff stored in the `envelopes` table. A *DSSE envelope* is the signed
  wrapper. The context says which.
- **in-toto Statement**: a standard "subject + predicate" claim format.
- **JCS / RFC 8785**: JSON Canonicalization Scheme.
- **kid**: key id, the RFC 7638 thumbprint of the public key.
- **PAE**: pre-authentication encoding, the bytes that DSSE actually signs.
- **Pinned head**: a known chain head (`chain_id`, `seq`, record hash) a
  verifier checks the chain against to detect truncation or rewriting.
- **Predicate type**: the URI naming a claim's schema and version.
- **record_hash**: SHA-256 of the exact signed payload bytes of a record; the
  next record's `prev`.

---

## 17. Appendices

### A. Command cheat sheet (Git Bash)

```bash
# resume
cd ~/Desktop/dayne1.me/chain-thread && source .venv/Scripts/activate
git switch main && git pull && git log --oneline -5

# start a step
git switch -c feat/<name> && git branch --show-current

# after copying delivered files into place
sha256sum <paths>            # compare with the assistant's list
python -m pytest -q
git add <explicit paths> && git status --short && git branch --show-current
git commit -m "<type>(scope): message" && git push -u origin feat/<name>

# afterwards: merge the PR on GitHub, then
git switch main && git pull && git branch -d feat/<name>
```

### B. Independent verifier (Node.js, standard library only)

Verifies a bundle file at `/tmp/bundle.json`; trusts only the key found in the
bundle's `keys` for this demonstration (in real use the key must come from a
source you trust, never from the bundle).

```js
const crypto = require('crypto'); const fs = require('fs');
const bundle = JSON.parse(fs.readFileSync('/tmp/bundle.json', 'utf8'));
const trustedX = bundle.keys[0].x, trustedKid = bundle.keys[0].kid;
const canon = (v) => (v === null || typeof v !== 'object') ? JSON.stringify(v)
  : Array.isArray(v) ? '[' + v.map(canon).join(',') + ']'
  : '{' + Object.keys(v).sort().map(k => JSON.stringify(k) + ':' + canon(v[k])).join(',') + '}';
const sha = (b) => crypto.createHash('sha256').update(b).digest('hex');
const pub = crypto.createPublicKey({
  key: Buffer.concat([Buffer.from('302a300506032b6570032100', 'hex'), Buffer.from(trustedX, 'base64url')]),
  format: 'der', type: 'spki' });
const thumb = crypto.createHash('sha256')
  .update(canon({ crv: 'Ed25519', kty: 'OKP', x: trustedX })).digest('base64url');
function verifyEnvelope(env) {
  const body = Buffer.from(env.payload, 'base64'), t = Buffer.from(env.payloadType, 'utf8');
  const pae = Buffer.concat([Buffer.from('DSSEv1 ' + t.length + ' '), t,
                             Buffer.from(' ' + body.length + ' '), body]);
  return { ok: env.signatures.some(s => crypto.verify(null, pae, pub, Buffer.from(s.sig, 'base64'))), body };
}
let prev = null, all = true;
bundle.attestations.forEach((env, i) => {
  const { ok, body } = verifyEnvelope(env); const st = JSON.parse(body.toString('utf8'));
  const checks = { signature: ok, canonical: canon(st) === body.toString('utf8'),
    seq: st.predicate.seq === i + 1, link: st.predicate.prev === prev,
    kid: st.predicate.kid === trustedKid && thumb === trustedKid,
    chain: st.predicate.chainId === bundle.chain_id };
  all = all && Object.values(checks).every(Boolean); prev = sha(body);
});
const { ok: cpOk, body: cpBody } = verifyEnvelope(bundle.checkpoint);
const cp = JSON.parse(cpBody.toString('utf8'));
all = all && cpOk && cp.predicate.seq === bundle.attestations.length && cp.subject[0].digest.sha256 === prev;
console.log('ALL CHECKS PASS:', all);
```

### C. Where the original code's behaviour is pinned

`tests/test_evaluate.py` (`RECORDED`, 15 outputs from the original
`validate_contract`) and `tests/test_pii_engine.py` (`RECORDED_DETECT`, 12
outputs from the original scanner). The original source is in the git history
before Step 5g removes `main.py`.

### D. Pointers

- Format rules: `docs/attestation-v1.md`. Storage: `docs/storage.md`.
  Proving a chain (endpoints, bundles, checkpoints): `docs/proofs.md`.
- Every decision and its reasons: `docs/decisions.md`.
- What is done and what is next: `docs/STATUS.md`.
