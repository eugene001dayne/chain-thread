# ChainThread decision log

This is the master record of every design decision, why it was made, and where
it is documented in more detail. It is append-only: a decision that changes is
not edited away; a new entry says what changed and why, and the old entry is
marked "Superseded by".

Decision authority: from 2026-12-14 the project owner delegated design
decisions to the engineering assistant, on the condition that each one is
recorded here with its reasons.

Format: **ID** (date) Decision. *Why.* Detail: where to read more.

## Project and process

- **P1** (2026-12-10) Fix the trust problems first and release in stages: a
  "trust release" (real signatures, auth, honest README), then the A2A
  extension and Microsoft Agent Framework adapter, then MCP registry and
  OpenTelemetry. *Why:* the old signing was an unkeyed hash, which undermines
  the whole pitch; everything else builds on a trustworthy core, and shipping
  in stages gets feedback sooner than one big release.
- **P2** (2026-12-11) Local-first: everything runs on the user's machine,
  one install, no hosted database or service. *Why:* the owner cannot keep
  hosted services running (the old ones died), and a verification tool that
  depends on someone else's server is hard to trust. Users own their data.
- **P3** (2026-12-11 to 2026-12-13) Working method: one small step per commit;
  every change on a branch and merged by pull request; CI runs the tests on
  Linux and Windows (Python 3.12 and 3.14) for every push and PR; delivered
  files are verified by SHA-256 checksum; a local git hook refuses commits on
  `main`. *Why:* real mistakes happened (a commit went straight to `main`, an
  old copy of a doc was committed by accident). Each guard exists because of
  one of them.
- **P4** (2026-12-11) Commits use the GitHub account's own identity so they
  count on the owner's contribution graph. History is never rewritten or
  backdated. *Why:* honest attribution; the graph reflects real work.
- **P5** (2026-12-14) The first local release ships core routes only: chains,
  envelopes, validation, violations, PII scan/redact, plus the new attestation,
  verification and key routes. DLQ, HITL, webhooks, registry, analytics,
  lineage, reputation, checkpoints, dashboard and the bridge are absent from
  that release and listed in the changelog as coming back. *Why:* they all
  sit on the Supabase data layer being replaced; a smaller surface can be
  fully tested and verified before release.
- **P6** (2026-12-14, requirement from the owner) Releases carry provenance on
  both PyPI and npm, with strong keywords and READMEs. PyPI: trusted
  publishing with digital attestations. npm: trusted publishing with
  `npm stage publish --provenance` from GitHub Actions, approved by a human
  with 2FA (needs npm CLI 11.15.0 or newer). *Status:* planned; exact
  workflow details to be verified when implemented.
- **P7** (2026-12-14) Verification discipline for every module: known-answer
  vectors from RFCs where they exist; mutation testing (deliberately break
  the code in each way that matters and confirm a test fails); independent
  cross-checks in a second language (Node.js) for anything other languages
  must reproduce; shared golden vectors in `tests/vectors/`. *Why:* passing
  tests alone do not prove the tests can fail.
- **P8** (2026-12-14) At the end of the build, write complete internal
  documentation and a memory transfer so a newcomer can take over. A living
  `docs/STATUS.md` is updated every step so nothing depends on recall.

- **P9** (2026-12-18) The memory transfer is `docs/HANDOFF.md`, written at the end
  of Step 5e because the working chat had become very long and context was at
  risk. It is public, contains no secrets or personal data, and is refreshed at
  each major milestone. *Why:* the owner needs to continue in a new chat
  without losing context; the repository, not any chat, is the memory.

## Canonical JSON and keys

- **C1** (2026-12-11) Canonical JSON follows RFC 8785 for a restricted subset
  (strings, integers within +/-(2^53-1), booleans, null, arrays, objects);
  keys sort by UTF-16 code units, not Python's code point order. *Why:*
  cross-language reproducibility; the emoji ordering test guards the trap.
- **C2** (2026-12-11) Floating-point numbers are rejected in signed content.
  *Why:* languages print floats differently, so a record signed in one could
  fail to verify in another. Detail: `canonical.py`.
- **K1** (2026-12-11) Ed25519 via the `cryptography` package (the only
  crypto dependency; stdlib has none). Key id is the RFC 7638 JWK thumbprint.
  *Why:* standard primitives and a standard identifier other tools compute.
- **K2** (2026-12-11) The private key is a PEM file created with owner-only
  permissions and never overwritten or regenerated; a corrupt key file is an
  error. It is stored unencrypted (like an SSH host key); on Windows the
  permission bits are not enforced, so protection relies on the user profile.
  *Why:* silently replacing a key would orphan every earlier attestation.
  Passphrase/keychain support is a possible later addition.

## Attestation format (details: `docs/attestation-v1.md`, decisions A1-A14)

- **A1** (2026-12-12) Use DSSE v1.0.2 envelopes carrying in-toto Statement v1
  with a ChainThread predicate, not a homemade envelope. *Why:* composing
  standards is safer than inventing a protocol; DSSE signs the payload type
  and exact bytes, which gives domain separation and removes re-serialization
  risk; several IETF individual drafts for agent receipts use the same shape.
- **A2** Predicate type is
  `https://github.com/eugene001dayne/chain-thread/attestation/v1`.
- **A3-A10** Exact stored bytes are hashed (a reviewer's suggestion to
  canonicalize the contract and violations first was **not** adopted, because
  they contain floats); canonical payload bytes are required; order comes from
  `seq` and `prev`, not the clock; `kid` is inside the signed payload; the
  signed payload is parsed strictly while the unsigned envelope is lenient;
  signatures are verified before parsing; SHA-256 and Ed25519 only.
- **A11-A14** Chain verification returns a result naming the first broken
  record instead of raising; keys may rotate along a chain; timestamps are not
  part of validity; truncation and rewritten history are caught only against
  a pinned head recorded outside the system.
- **A15** (2026-12-17) A signed head ("checkpoint") is an in-toto Statement in
  a DSSE envelope with its own predicate type
  (`.../chain-thread/checkpoint/v1`), built with the same rules as an
  attestation (canonical bytes, strict parse, signature first, `kid` match).
  *Why:* reuse the reviewed machinery instead of inventing a second signed
  format; distinct predicate types stop one being mistaken for the other.
  Details: `docs/proofs.md`.

## Storage (details: `docs/storage.md`, decisions S1-S6)

- **S1-S6** (2026-12-13) One SQLite file; a new connection per operation;
  writers serialized with `BEGIN IMMEDIATE` and the next `seq`/`prev` read
  inside the lock; the signing callback runs inside the lock; the signed
  envelope is authoritative and the other columns are never trusted;
  triggers make the table append-only and contiguous.

## API (decided 2026-12-14)

- **API1** Every evaluation is stored and attested, pass or fail, including
  blocked ones, in the same transaction as the stored result. *Why:* a
  verification product must be able to prove a refusal; the old code threw
  blocked evaluations away.
- **API2** The attested input is the raw request body, kept exactly as
  received; the contract and violations are stored as exact bytes (sorted
  compact ASCII JSON) and the hashes are computed over the stored bytes.
  *Why:* FastAPI parsing discards the original bytes; hashing the raw body is
  the only honest "exact bytes evaluated".
- **API3** A chain must exist before envelopes can be sent to it (404
  otherwise). The attestation hash chain uses the handoff `chain_id`.
  *Why:* typos must not silently create orphan chains.
- **API4** `POST /sign` is removed (signing is automatic); `POST /verify`
  performs real verification. This is a breaking change, documented in the
  changelog.
- **API5** Safe defaults: the server binds to 127.0.0.1; CORS is closed unless
  origins are configured; an API key is required except for `/`, `/health` and
  the public-key route; the key is generated on first start, shown once and
  stored only as a hash; the server refuses to start if its data folder or
  signing key cannot be set up. *Why:* any local process or web page can reach
  a loopback port, and the old server had no auth and wildcard CORS.

- **API6** (2026-12-14) The envelope-level `on_fail` field is removed; `on_fail`
  lives only in the contract. *Why:* in the original, `contract.on_fail` always
  had a value (default `block`), so the envelope-level field could never take
  effect; keeping a field that does nothing invites mistakes.
- **API7** (2026-12-14) Request bodies are read as raw bytes and parsed with
  the strict JSON rules (no duplicate keys, no NaN/Infinity, valid UTF-8);
  floats ARE allowed in request bodies. The attested input digest is the
  SHA-256 of the exact bytes of the `payload` value as the client sent it,
  found by scanning the raw body, not by re-serializing. The same payload
  bytes are stored. *Why:* what is hashed must be exactly what was evaluated;
  letting the framework parse first would hide duplicate keys and discard the
  original bytes.
- **API8** (2026-12-14) Limits: request body at most 1 MiB; payload nesting at
  most 32 levels (matches the PII scanner). Oversized requests get 413,
  over-nested ones 422. *Why:* cheap protection for a local service and keeps
  the scanners' recursion bounded.
- **API9** (2026-12-14) `escalate` and `log_and_proceed` keep their old meaning
  as stored statuses. The human-review queue (HITL) is not part of the first
  release, so an escalated envelope is recorded and attested but nothing
  routes it to a reviewer yet. *Why:* HITL sits on the unported data layer
  (P5); the attestation of an escalation is the part that matters first.
- **API10** (2026-12-15) There is no separate violations table. Violations are
  stored once, as the exact bytes inside each evaluation, and `GET /violations`
  lists failed evaluations (one entry per failed evaluation, not per message).
  *Why:* the stored violations are what the attestation hashes; a second copy
  would have to be kept consistent with it.
- **API11** (2026-12-15) HTTP JSON uses snake_case (the existing convention);
  the attested predicate uses in-toto's camelCase. *Why:* do not break SDKs;
  follow the standard inside the signed record.
- **API12** (2026-12-15) The chains, envelopes and evaluations tables are
  append-only in the database, and the first release has no delete or edit of
  history. *Limitation:* a request to erase an envelope's payload cannot be
  served by deleting it. A redaction design that keeps the hashes verifiable
  (for example replacing a payload with a tombstone while keeping its digest)
  is open work. *Why:* deleting history is incompatible with tamper-evidence
  unless designed deliberately.
- **API13** (2026-12-15) `POST /envelopes/{id}/validate` evaluates the stored
  payload against the contract stored at creation, adds a new attestation
  (trigger `revalidate`) and never changes the envelope. *Why:* new evidence is
  appended; the original record stays as it was.
- **API14** (2026-12-15) Database schema changes are versioned migrations run
  at startup inside one transaction, so a half-migrated database cannot exist.
  Version 2 adds chains, envelopes and evaluations; a version-1 database is
  upgraded in place and keeps its attestations. A database from a newer
  ChainThread is refused.
- **API15** (2026-12-15) Request validation is strict: unknown fields are
  rejected, provenance entries are checked, text fields have length limits and
  no control characters. *Why:* a typo must not silently drop data (same
  reasoning as E7).
- **API16** (2026-12-16) Create routes (`POST /chains`, `POST /envelopes`,
  `POST /envelopes/{id}/validate`) return 200, as the original API did.
  *Why:* existing SDKs and callers expect it.
- **API17** (2026-12-16) Every failure uses one body shape,
  `{"error": {"code": ..., "message": ...}}`, including unknown routes (404),
  wrong methods (405) and bad query parameters (422, with a short `problems`
  list). Unexpected errors return a generic 500 and never include the
  exception text or a traceback; the details go to the server log only.
  *Why:* clients need one shape to parse, and error text is a common leak of
  internal paths and secrets.
- **API18** (2026-12-16) POST bodies must be `application/json` (415
  otherwise). The 1 MiB limit is enforced twice: on the declared length before
  anything is read, and on streamed bodies while they are read, which stops
  reading at the limit. *Why:* a huge or chunked upload must not be able to
  exhaust memory.
- **API19** (2026-12-16) `GET /health` is truthful: 503 when the database
  cannot be reached (the original said "ok" while reporting a database error).
  It reports the schema version and the signing key id, both safe to publish.
- **API20** (2026-12-16) Every response carries `Cache-Control: no-store` and
  `X-Content-Type-Options: nosniff`. More security headers and CORS arrive with
  authentication.
- **API21** (2026-12-16) The OpenAPI documentation for request bodies comes
  from documentation-only models. Validation is done once, by the service, on
  the raw bytes. *Why:* two validators would drift apart, and only the service
  can enforce the exact-bytes rules.
- **API22** (2026-12-16) Routes that only read run as ordinary functions
  (FastAPI runs them in a thread pool); routes that read a body await the
  body and then run the service in a thread pool. *Why:* SQLite calls block
  (the database syncs to disk on every commit), so they must not run on the
  event loop.
- **V1** (2026-12-17) Keys inside a submitted bundle or chain are never
  trusted automatically. A verifier trusts its configured keys (the server's
  own, including retired keys) or keys the caller names in `trusted_keys`.
  *Why:* otherwise an attacker could submit a forged chain with their own key
  and have it verify. A test builds exactly that attack and confirms it fails.
- **V2** (2026-12-17) Verification failures are reported as HTTP 200 with
  `{"ok": false, "error": {index, code, message}}`; only a malformed request
  is a 4xx. *Why:* the request was valid and the answer is "this does not
  verify"; a client can always read `ok`.
- **V3** (2026-12-17) `GET /chains/{id}/verify` (the server checking itself)
  is documented as proving storage integrity, not the operator's honesty. The
  strong guarantee needs a checkpoint saved outside the server (`docs/proofs.md`).
- **API23** (2026-12-17) A bundle is `{bundle_version: 1, chain_id,
  created_at, attestations, checkpoint, keys}` and holds at most 5,000
  attestations; longer chains are paged. `POST /verify` accepts at most 10 MiB
  and 5,000 records. *Why:* bounded memory; the larger body limit is only for
  this route.
- **API24** (2026-12-17) Each `GET /chains/{id}/head` signs a fresh checkpoint;
  nothing is stored. The server publishes its keys at
  `/.well-known/chainthread-keys`, including retired keys, so records signed
  before a key rotation still verify. *Why:* a checkpoint is only useful when
  the owner saves it; the server need not remember it.
- **API25** (2026-12-17) Attestation views compute `record_hash` from the
  signed payload bytes, never from the database column. Damaged stored data
  is reported as a generic 500 `integrity_error`.

## Contract evaluation (details: `chainthread/evaluate.py`)

The original `validate_contract` is ported as pure functions. Behaviour is
pinned to the original by 15 recorded outputs and, in a one-off check, 60,000
random cases that were identical wherever the original was correct. The
deliberate differences:

- **E1** Booleans are not numbers: `true` no longer satisfies `type_check` int
  or float, or a range. *Why:* in Python a boolean is an integer, so a check
  for "int" passed `true`.
- **E2** A `float` check accepts JSON integers (5 and 5.0). *Why:* JSON has
  one number type and many clients serialize 5.0 as 5.
- **E3** An unknown type name in `type_check` is a violation (and rejected when
  a contract is defined). *Why:* the original silently passed.
- **E4** Unknown or unsupported assertion types are violations (and rejected
  when defined), including `minimum_sender_reputation`, which needs the
  reputation layer that is not in the first release. *Why:* a typo such as
  `regx` silently meant "no check", which fails open; a compliance tool must
  fail closed.
- **E5** Range bounds must be numbers, and a contract's range needs at least
  one bound. *Why:* the original compared strings lexicographically by
  accident and accepted an empty range that checked nothing.
- **E6** Regex hardening: patterns at most 256 characters, values at most
  10,000; an invalid pattern is a violation, not a server error; matching
  stays anchored at the start. *Residual risk:* Python's `re` can still
  backtrack badly on adversarial patterns. Acceptable for a local,
  authenticated service; consider an RE2-based engine later.
- **E7** Contract definitions are parsed strictly: unknown keys are rejected
  and `on_fail` must be `block`, `escalate` or `log_and_proceed`. *Why:* the
  original ignored a mistyped key, which meant "no rules", and treated an
  unknown `on_fail` as non-blocking.
- **E8** The engine never raises on odd input (only a non-object payload is a
  TypeError).

## PII scanning (details: `chainthread/pii.py`)

The original scanner is ported as pure functions. In a one-off check on 40,000
random strings the new detector gave the same answer as the original on
33,322; the other 6,678 differed only where the Luhn or octet validation below
applies, and on every case the answer matched an independently written
checker. Pinned to the original by 12 recorded outputs.

- **PII1** Credit-card candidates must pass the Luhn check, and candidates are
  found even when they overlap other digit groups. *Why:* any 16 digits used
  to count as a card. The overlap rule matters because a plain scan let an
  invalid candidate hide a real card that followed it ("4567 4111 1111 1111
  1111"); a first version had exactly that bug and the comparison caught it.
- **PII2** IPv4 octets must be at most 255 (also overlap-safe). *Why:* strings
  such as 999.1.1.1 are not addresses.
- **PII3** The email pattern is length-bounded (local part at most 64
  characters, domain labels at most 63). *Why:* the original took quadratic
  time on long runs of word characters (0.31 s at 20,000 characters, and about
  76 s at 200,000), which is a way to stall the server; the bounded pattern
  takes about 0.003 s.
- **PII4** Lists are scanned and redacted; findings inside lists are keyed by
  position (`"[0]"`, `"[1]"`). *Why:* the original skipped everything inside
  a list, so personal data in an array was silently missed (fail-open).
- **PII5** API-key-like tokens are redacted, not only detected. *Why:* the
  original reported them but left them in the redacted output.
- **PII6** Redaction keeps whitespace in front of a phone number
  ("call [REDACTED_PHONE]", not "call[REDACTED_PHONE]"). Cosmetic.
- **PII7** Known limitations, deliberately unchanged: detection is heuristic
  and is not a guarantee; numbers and object keys are not scanned; the
  `api_key` pattern flags any 32-45 character alphanumeric token (hashes and
  ids can be flagged); the phone pattern flags any 10-digit sequence and
  covers North American formats only; 15-digit card numbers (Amex) are not
  matched. Payloads nested deeper than 32 levels raise `PIIError`.

## Verification notes

- Redaction order (email, phone, card, ssn, ip, then api_key) is the
  original's. An earlier draft reordered it on the belief that the phone
  pattern nibbled card numbers; mutation testing showed no input could tell
  the orders apart, so the claim was unfounded and the change was reverted.
  Mutants that swap orders of patterns that cannot overlap are equivalent
  mutants and are expected to survive.
- A first mutation run of the HTTP app showed two checks that no test could
  tell apart from their absence, because the service re-checks the size and the
  outcome is the same: the up-front declared-length check and the streamed-body
  cap. Both matter for memory, not for the response. Tests now measure how much
  of the body is read (a body source that fails the test if it is read at all,
  or if it is read far past the limit), which closes the gap.
- The tests use Starlette's TestClient, which currently prints a deprecation
  warning about using `httpx` and suggests another package. `pytest.ini`
  filters that one message. Revisit when the recommended replacement is
  checked; do not assume its details.
- The proof routes were checked with an independent Node.js program (standard
  library only) against a bundle from the running service: all signatures,
  canonical forms, sequence numbers, hash links, the key id thumbprint and the
  checkpoint matched. 21 deliberate breakages of the checkpoint module, the
  proof service and the routes were all caught by tests; one (bundle chain id
  not enforced) was only caught after a test was added for it.


## Step 5f: authentication, CORS, startup and the run command (decided 2026-12-22)

API5 set the goals; these entries record how they were met. Details for users:
`docs/running.md`.

- **API26** API keys. A key is `ctk_` plus 43 URL-safe characters (32 random
  bytes). It is shown once, when created, and only its SHA-256 hash is stored
  in a new `api_keys` table (schema version 3: `key_id` is the first 12 hex
  characters of the hash and serves as the public handle, `key_hash` is unique,
  plus `label`, `created_at`, `revoked_at`). Keys cannot be deleted, and the
  only allowed change is to revoke one, once (triggers). A key is looked up on
  every request, so revocation is immediate; every active key is compared with
  `hmac.compare_digest` without stopping at the first match. *Why:* a random
  256-bit key does not need a slow hash; deleting keys would hide that they
  existed; a "last used" column was rejected because it turns every read into a
  disk-syncing write (slow on Windows). Versions 1 and 2 databases are upgraded
  in place. Keys are listed in creation order, taken from the table's rowid
  (rows are never deleted, so it only grows). A first version sorted by
  timestamp and then by the random id; timestamps have millisecond resolution,
  two keys made in the same millisecond came back in random order, and a CI run
  on Linux caught it. The test now freezes the clock to force the tie.
- **API27** Which routes need a key. All of them except a pinned list,
  `OPEN_ROUTES`: `GET /`, `GET /health`, `GET /.well-known/chainthread-keys`
  (public information only). This includes `POST /verify`: it costs CPU and
  accepts 10 MiB, and verification without the server is available offline.
  Authentication runs before routing and before any body is read, so unknown
  paths and wrong methods also get 401 without a key (no route enumeration). A
  missing, malformed, unknown or revoked key all give the same 401
  (`unauthorized`, `WWW-Authenticate: Bearer`). The key is read only from the
  `Authorization` header (not the query string or cookies); two such headers
  are refused. `create_app` requires the key store, so an unauthenticated app
  cannot be built by accident. The interactive documentation is off by default
  and, when switched on, `/docs`, `/redoc` and `/openapi.json` are open (they
  describe routes, not data); the OpenAPI description declares the bearer
  scheme. A test pins the open list and checks every registered route.
- **API28** CORS is closed by default: no CORS middleware, so browsers block
  cross-origin reads. Allowed origins come from configuration and must be
  exactly `scheme://host[:port]`; a wildcard, `null`, a path or a trailing
  slash is refused (also by `create_app` itself). Credentials are never
  allowed (the key travels in a header, not a cookie); methods are GET and
  POST; headers are Authorization and Content-Type. Middleware order, outer to
  inner: safe headers, CORS, authentication. A browser preflight carries no
  key, so CORS answers it before authentication, and a refusal is still
  readable by an allowed origin.
- **API29** Run command and settings. `python -m chainthread.server` starts the
  server; `keys create|list|revoke` manage keys (the key is shown once, so
  losing it must not mean losing the data). Settings come from flags or
  environment variables (`CHAINTHREAD_HOME`, `_HOST`, `_PORT`,
  `_CORS_ORIGINS`, `_DOCS`, `_ALLOW_REMOTE`); a flag wins. Default address
  `127.0.0.1:8765` (8765 chosen to avoid the commonly used 8000). Flags cannot
  be abbreviated, so `--allow` cannot silently mean `--allow-remote`. A boolean
  that is not recognised is an error, not "false". The first key is printed
  once with `print`, never through logging. uvicorn is started without its
  server header. Exit codes: 0 success, 1 a key command could not do what was
  asked, 2 refused to start.
- **API30** Startup refuses to run, with a one-line message, when: a setting is
  invalid; the address is not loopback and `--allow-remote` was not given (also
  warns that plain HTTP does not encrypt keys); the data folder cannot be
  created or written; the database cannot be opened or migrated (including
  one from a newer version); the signing key is damaged (never replaced); or
  every API key is revoked. Settings are checked before the disk is touched.
  The first key is created only when no key has ever existed, so revoking
  everything is a deliberate act that must be undone deliberately.
- **API31** More security headers on every response: `X-Frame-Options: DENY`,
  `Referrer-Policy: no-referrer` and `Content-Security-Policy: default-src
  'none'; frame-ancestors 'none'` (not on the documentation pages when they are
  switched on, because they load scripts).
- **API32** A data folder that ChainThread creates is made owner-only (mode
  0700) on systems that have permission bits. An existing folder is left as it
  is. On Windows the bits are not enforced, as with the key file (K2).
- **API33** Deliberately not done, with reasons. No TLS: put a reverse proxy in
  front if you listen beyond loopback. No rate limiting: keys carry 256 bits,
  so guessing is not feasible, and the default is local only. No Host-header
  allowlist: a web page that reaches the port through DNS rebinding still
  has no key. No key expiry, no per-key permissions and no scoping of keys to
  chains: every key has full access. The id of the key used is available to
  the request but is not recorded in attestations. Each of these is possible
  later work.

Verification notes for 5f:

- 92 deliberate breakages of the new and changed code (key checks, the open
  list, header parsing, middleware order, CORS settings, security headers,
  every startup refusal, the CLI's exit codes and output, the database
  triggers and constraints) were run against the tests. Six were first missed
  and showed missing tests, now added: which CORS request headers and methods
  are allowed, and five database protections (rewriting a label, hash,
  creation time or id while revoking, the key id and hash length checks, and
  duplicate hashes). One survivor is an equivalent mutant: serving `/docs`
  without `/openapi.json` changes nothing, because FastAPI registers its
  documentation pages only when both are set. Two of my own mutants were
  defective (one changed nothing, one broke the syntax) and were redone.
- Correction found by CI (2026-12-22): the key-listing order bug above. My
  repeated local runs never hit it because each key took longer than a
  millisecond to create. Reproduced first with a frozen clock (the new test
  failed on the old code), then fixed. Running the other new tests with the
  clock frozen found no further dependence on timestamps.
- A real server process was started and driven with `curl` on Linux: refusal
  without a key, success with the key, same refusal for a wrong key, no server
  header, a second start printing no new key, and the remote-address refusal.
  Windows has not been tried by hand.

## Test speed (decided 2026-12-24)

- **S8** The disk-sync mode is a module constant in `store.py`: `SYNCHRONOUS`,
  starting at `DEFAULT_SYNCHRONOUS = "FULL"`. Production never changes it.
  `tests/conftest.py` lowers it to `OFF` for every test that runs in the test
  process, except tests marked `production_sync`. Programs the tests start
  themselves (the concurrent-process test, the `python -m chainthread.server`
  test) keep `FULL`. Unknown modes are refused before anything reaches SQLite.
  *Why:* timing on the owner's Windows machine (`s5f_diag_sqlite_timing.py`, 40
  writes each) gave 126.8 ms per write the way ChainThread does it, 20.1 ms with
  sync off, 30.8 ms with one persistent connection and 130.6 ms without WAL. The
  suite took 120 to 218 s there, about 5 s on Linux and about 1 minute on
  GitHub's Windows runner, so the machine's disk is the cost, spread over every
  test that commits. Surviving a power cut is a production property the tests
  never exercised; a test pins the production default and checks that a real
  connection uses it. *Not done:* a persistent connection in production (31 ms
  instead of 127 ms per write) would change S2, which chose one connection per
  operation to keep concurrent processes simple, and local volumes do not need
  it. Revisit if write throughput ever matters.
- Verification of S8: 8 deliberate breakages (connections ignoring the setting,
  a production default of OFF, the setting starting at OFF, unknown modes
  reaching SQLite, a lowercase mode accepted, the override never applied, the
  marker ignored, the wrong override) were all caught. The speedup itself was
  not measured in my sandbox, where disk syncs are nearly free; it is measured
  on the owner's machine after merging.

## Step 5g: PII routes and removal of the old code (decided 2026-12-24)

- **API34** PII routes. `POST /pii/scan` takes `{"payload": {...}, "redact":
  false}` and answers `{pii_detected, findings, fields_affected}` (plus
  `redacted_payload` when `redact` is true); `POST /pii/redact` takes
  `{"payload": {...}}` and answers `{original_fields, redacted_payload}`. They
  are stateless: nothing is stored or attested. The answers have the same shape
  as the original's. Both need an API key, use the strict raw-body parsing and
  the 1 MiB limit of the other routes (API7, API8), refuse unknown fields, and
  accept payloads nested at most 32 levels (422 `payload_too_deep`). `redact`
  must be a real boolean. Findings mirror the payload (nested objects, and
  lists keyed by position such as `"[0]"`) and name the kinds found, never the
  matched text, so a scan response cannot leak what it found. Detection stays
  heuristic (PII7). *Breaking change:* the original `/pii/redact` took the
  payload itself as the body; it now takes `{"payload": ...}` like `/pii/scan`,
  because a body that is the payload cannot be told apart from a request with a
  field called `payload`, and strict unknown-field checking needs a fixed shape.
  *Why stateless:* the point is to check data before it is handed off, and
  keeping the data would defeat it.
- **API35** Removal of the old code (P5). Deleted: `main.py` (the only code that
  used Supabase), `demo.py`, `Procfile`, `render.yaml`, `.env.example`, the four
  legacy modules `chainthread/{dlq,lineage,confidence_decay,envelope}.py`, the
  empty `adapters/autogen_adapter.py`, and `python-dotenv` from
  `requirements.txt` (only `main.py` used it). `chainthread/__init__.py` now
  exports only `__version__`; importing the package loads nothing else, so the
  offline verifier will not pull in the server (tests check this in a fresh
  interpreter). Everything removed stays available at the git tag
  `legacy-before-5g`, created from `main` before the deletion is merged. Not
  brought back in the first release (P5): the dead letter queue, lineage,
  confidence decay, the old envelope helpers, analytics, responses, webhooks,
  human review, the registry, reputation, the dashboard, rollback snapshots, the
  bridge routes and the policy-envelope route. Left in place on purpose: the
  `adapters/` (langchain, crewai) and both SDKs still target the removed hosted
  API (no key, hosted default URL, a signing route that no longer exists); they
  still import, a note in `adapters/__init__.py` says so, and they are rewritten
  with the client in Step 7 and after.
- Verification of 5g: 18 deliberate breakages of the PII validation and routes
  and of the package layout; one was first missed (the redact route accepting a
  stray `redact` field) and a test now covers it. The old behaviour was already
  pinned by the PII engine's recorded outputs (PII1 to PII7), which this step did
  not touch.

## Step 6a: the offline verifier (decided 2026-12-30)

- **V4** Offline and online verification are the same code. The logic behind
  `POST /verify` moved out of the server into `chainthread/attest/bundle.py`
  (`verify_request`), which needs no server, database or network; the server's
  `ProofService.verify` now just calls it and turns its `InputError` into the
  usual 422. The request shape is the HTTP API's (`bundle`, `chain` or
  `envelope`; `trusted_keys`; `pinned_head` or `checkpoint`; `chain_id`). *Why:*
  two copies of verification logic would drift, and the point of an offline
  verifier is that it gives the server's answer without the server. A test runs
  eight kinds of tampering through both and requires identical answers; the 55
  existing proof tests passed unchanged after the move.
- **V5** The command is `python -m chainthread.verify FILE --key KEYFILE`.
  `--key` is required and repeatable (a JWK, a JWK set such as the server's
  `/.well-known/chainthread-keys`, or a list of JWKs); the keys inside the
  bundle are shown (`bundle_key_ids`) but never trusted (V1). The file may be a
  bundle, a list of attestations (a chain) or one attestation, detected from its
  shape; `-` reads standard input. `--checkpoint` takes a saved signed
  checkpoint (the bare envelope, or a saved `/head` response) and `--pinned-head`
  an unsigned head with chain_id, seq and record_hash (bare, or the `head` of a
  saved response); `--chain-id` states the expected chain. Standard output is
  the JSON result and nothing else; a one-line summary goes to standard error.
  Exit codes: 0 verified, 1 did not verify, 2 usage error or unreadable input.
  All input files use the strict JSON parser (no duplicate keys, floats, NaN or
  BOM; a BOM gets a hint to save as UTF-8 without BOM), files over 64 MiB and
  chains over 5,000 records are refused, text echoed to the terminal has control
  characters replaced (messages can quote data), and options cannot be
  abbreviated. It imports no server code, no `sqlite3` and no web framework
  (tests check this in a fresh interpreter) and a test shows it runs with the
  network disabled. Added after the first real run: an input file that holds the
  server's error reply (for example a `401` saved by `curl`) is reported as
  such, with the server's code and message, instead of "not a bundle"; and the
  server's banner now labels the signing key id "public, NOT your API key",
  because the two were pasted for one another.
- **V6** The result says how complete the proof is. `completeness.basis` is
  `external` (checked against a checkpoint or head you supplied), `bundle`
  (checked only against the checkpoint inside the bundle) or `none`; for the
  last two a NOTE on standard error says what is not proved. *Why:* V3 and
  `docs/proofs.md`: whoever produced a bundle can cut the chain and sign a new
  checkpoint, so only a checkpoint saved outside the server shows completeness,
  and an exit code of 0 must not be read as more than it proves.
- Not done in 6a, on purpose: the JavaScript verifier (Step 6b); a `chainthread
  verify` console command (it arrives with packaging, Step 7); trusting a key by
  its thumbprint alone (for someone who knows the key id from `/health` but has
  no key file) is a possible later option, safe because the id is a hash of the
  key.
- Verification of 6a: 32 deliberate breakages of the command and the shared
  module. Two were first missed and now have tests (the terminal-safety helpers,
  and the rule that a pinned head and a checkpoint cannot both be given when the
  shared module is called directly); one is an equivalent mutant (the command
  also checks that rule itself, so removing either copy changes nothing visible).
  The golden vectors verify through the command, with and without a pinned head.

## Step 6b: the JavaScript verifier (decided 2026-12-30)

- **V7** A second verifier in JavaScript, `sdk-js/verify.js`: a library
  (`verifyRequest`) and a command (`node verify.js FILE --key KEYS`) using only
  Node's `crypto` and `fs`. It takes the same inputs and options as the Python
  command and must give the same exit code and the same JSON result; only the
  wording of error messages may differ. It carries its own strict JSON parser
  (the built-in `JSON.parse` silently accepts duplicate keys and floats) and
  its own canonical JSON, DSSE and record parsing. *Why:* users of the npm
  package must be able to check a chain without Python, and a second
  implementation shows the format document is enough to build one. *Cost:* two
  implementations must change together; `tests/test_js_verifier.py` enforces
  it by running both on the same files (about 2,400 inputs, many of them
  malformed records signed with the trusted key so the signature check cannot
  hide a parsing difference). The test needs Node and is skipped without it,
  except in CI, where a missing Node is a failure. The file is not yet listed
  in the npm package (packaging is Step 7).
- **A16** Two places where the Python verifier was more lenient than the format,
  both found while porting it. Timestamps must use the digits 0 to 9 (the
  pattern used `\d`, which also matches digits of other scripts), and
  `bundle_version` must be the integer 1 (`true` passed, because Python treats
  `True` as equal to 1). Only the holder of a trusted key could have produced
  such a record, so this was a portability defect rather than a forgery risk.
  Records the server issued are unaffected: it writes ASCII digits.
- Verification of 6b: both verifiers agreed on every input in the suite, and on
  about 25,000 more random ones from four further seeds. 44 deliberate breakages
  of the JavaScript were run against the tests. The first round showed gaps in
  the inputs (leniency in the unsigned parts of a file, a checkpoint naming
  another key, a second spelling of the same key, saved error replies, terminal
  safety), which now have inputs. Two survivors are redundant checks: a second
  guard rejects floats anyway (removing both is caught), and the canonical
  base64 check already covers the length rule.
- Dates in this file for the test-speed step, 5g and 6a were corrected on
  2026-12-30 from the commit history.

## Step 7a: the package and the command (decided 2026-12-31)

- **R1** One PyPI package, `chainthread`. A plain install is the offline
  verifier (depends only on `cryptography`); the `server` extra adds FastAPI,
  uvicorn and pydantic; `dev` adds the server, pytest and httpx. The new Python
  client (7b) joins the plain install. *Why:* the old client's module and the
  server's package are both called `chainthread`, and a second distribution
  would mean two releases and two publishing setups for one project.
- **R2** One command: `chainthread serve | keys | verify`, also
  `python -m chainthread`. The `python -m chainthread.server` and
  `python -m chainthread.verify` forms keep working. Without the server extra,
  `serve` and `keys` say how to install it. `--home` is accepted before or
  after a `keys` action.
- **R3** The `adapters/` folder (LangChain, CrewAI) is removed. It targeted the
  removed hosted API and was never published: the 0.10.0 wheel holds only
  `chainthread.py` and the npm tarball only `index.js` and `package.json`
  (both downloaded and listed). The code is at the tag `legacy-before-5g`.
  Adapters return with the planned Microsoft Agent Framework work.
- **R4** Python 3.10 or newer (3.9 is past end of life). The declared minimum
  versions (`cryptography` 42, FastAPI 0.110, uvicorn 0.29, pydantic 2.6) were
  run against the whole suite before being written down, and a CI job installs
  exactly those (`tests/constraints-minimum.txt`). CI tests Python 3.10, 3.12
  and 3.14 on Linux and Windows. `requirements*.txt` are replaced by
  `pyproject.toml`, so dependencies are stated once.
- **R5** The built package is tested, not only the source tree: CI builds the
  wheel and source archive, installs the wheel into a clean environment without
  and then with the server extra, and runs `tests/check_installed_package.py`
  (Linux and Windows). Tests are left out of the source archive (`MANIFEST.in`).
- **R6** Package keywords name only what exists today. A2A and MCP are added
  when they are supported.
- Still to come before a release: the Python client (7b), the npm package (7c),
  README and changelog (7d), release workflows with provenance and actions
  pinned by commit (8). The package has no long description until 7d, because
  the current README is wrong.

## Step 7b: the Python client (decided 2027-01-01)

- **R7** `from chainthread import ChainThread` is a synchronous client for the
  local server: `ChainThread(api_key=None, base_url=None, timeout=30,
  allow_insecure_http=False)`, falling back to `CHAINTHREAD_API_KEY` and
  `CHAINTHREAD_URL`, default `http://127.0.0.1:8765`. It is imported only when
  asked for, so the package and the verifier load without an HTTP library.
  Methods of the 0.10 client that still have a route keep their names and
  argument order; the other 36 raise `AttributeError` saying they were removed.
  *Breaking:* the first argument is the API key (a URL there is refused with a
  pointer to `base_url=`), `on_fail` belongs in the contract, `redact_payload`
  sends `{"payload": ...}` (API34), and failures raise `ChainThreadError`
  instead of `httpx.HTTPStatusError`. `sdk-python/` is removed. Not included:
  an async client, and retries (a retried POST could create a second envelope).
- **R8** Keeping the key safe: plain HTTP to another machine is refused unless
  `allow_insecure_http=True`; calls to a loopback address ignore proxy settings;
  redirects are not followed; ids are percent-encoded and `.` and `..` refused,
  so an id cannot change which route is called; the key never appears in the
  object's text form or in errors; NaN and Infinity are refused before sending.
  Payload bytes are UTF-8 JSON without added spaces, and the attestation hashes
  exactly those bytes. `httpx` 0.27 or newer joins the plain install, and the
  minimum-versions CI job covers it.
- **R9** CI uses `actions/checkout@v6` and `actions/setup-python@v6`, which run
  on Node 24; the warning on every CI run was about the Node 20 versions. Newer
  major versions exist; actions are pinned by commit in Step 8.
