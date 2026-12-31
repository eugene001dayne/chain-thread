# ChainThread status (living document, update every step)

Last updated: 2026-12-30 (after Step 6b). Full memory transfer: `docs/HANDOFF.md`.

## Where the project is

ChainThread is being rebuilt as a local-first, verifiable handoff and
compliance-attestation service. The cryptographic core, local storage, the
engines, the domain service, the HTTP app with proof routes, API-key
authentication, the PII routes and a run command (`python -m chainthread.server`)
are built and tested. The old Supabase-based code is gone (kept at git tag
`legacy-before-5g`). The offline verifiers (`python -m chainthread.verify` and
`node sdk-js/verify.js`) are built; what remains before a first release: the
client and adapters rewrite, README, packaging and the release workflows.

## What exists

| File | Purpose |
|------|---------|
| `chainthread/attest/canonical.py` | RFC 8785 subset canonical JSON, SHA-256 helpers |
| `chainthread/attest/keys.py` | Ed25519 keys, JWK, RFC 7638 key ids, key file handling |
| `chainthread/attest/strict_json.py` | Strict JSON parser (no duplicates, NaN, floats) |
| `chainthread/attest/dsse.py` | DSSE envelope: PAE, strict base64, sign, verify |
| `chainthread/attest/statement.py` | In-toto Statement/predicate builder, strict parser, `verify_record` |
| `chainthread/attest/chain.py` | Chain verification, pinned head, first-break reporting |
| `chainthread/attest/checkpoint.py` | Signed chain head (checkpoint): build, issue, strict parse, verify |
| `chainthread/attest/bundle.py` | Verifies a bundle, chain or attestation with no server; shared by `POST /verify` and the offline command (6a) |
| `chainthread/verify.py` | `python -m chainthread.verify`: offline verification trusting only the keys you give (6a) |
| `sdk-js/verify.js` | The same verifier in JavaScript, no dependencies; `tests/test_js_verifier.py` holds the two together (6b) |
| `chainthread/attest/store.py` | SQLite store (schema v3): atomic append, tamper checks, versioned migrations, API key table |
| `chainthread/evaluate.py` | Contract evaluation engine (pure) |
| `chainthread/pii.py` | PII detection and redaction (pure) |
| `chainthread/version.py` | Version string recorded in every attestation |
| `chainthread/__init__.py` | Exports only `__version__`; importing the package loads nothing else |
| `chainthread/server/rawjson.py` | Reads request bodies as raw bytes; exact payload bytes |
| `chainthread/server/service.py` | Domain service: chains, envelopes, evaluations, attestations |
| `chainthread/server/proofs.py` | Attestation reading, bundles, heads and verification |
| `chainthread/server/errors.py` | `ServiceError` |
| `chainthread/server/auth.py` | API keys (hash only, revoke only) and the bearer-auth middleware (Step 5f) |
| `chainthread/server/app.py` | FastAPI app: routes (including `/pii/scan` and `/pii/redact`), pinned open-route list, CORS, headers |
| `chainthread/server/startup.py` | Settings and startup checks; refuses to start unsafely (5f) |
| `chainthread/server/cli.py`, `__main__.py` | `python -m chainthread.server` and the `keys` commands (5f) |
| `docs/running.md` | How to run it, manage keys, configure CORS, what it refuses |
| `docs/proofs.md` | How to prove a chain: endpoints, trust rule, checkpoints, bundles |
| `docs/attestation-v1.md`, `docs/storage.md` | The attestation format; storage rules and decisions |
| `docs/decisions.md` | Master decision log (API26 to API33 are Step 5f) |
| `docs/HANDOFF.md` | Complete handoff and memory transfer for a new chat or person |
| `pytest.ini` | Test discovery (`tests/`) and one warning filter |
| `tests/` | One test file per module; `tests/vectors/attestation-v1.json` golden vectors |
| `tests/conftest.py` | Runs the tests with the fast SQLite sync mode (S8); `test_store_sync_mode.py` pins the production default |
| `.github/workflows/ci.yml` | Tests on Linux and Windows, Python 3.12 and 3.14 |

Test count: 997 (993 passed and 4 skipped on Windows; the skipped ones check
POSIX file permission bits). Every module was also mutation-tested.

## Next steps (in order)

1. Step 7/8: README, keywords, packaging layout, changelog, version 0.11.0,
   release workflows with provenance (PyPI trusted publishing + attestations;
   npm staged publish with provenance, human approval with 2FA).
2. Later releases: A2A extension, Microsoft Agent Framework adapter, OpenAI
   Agents SDK and LangGraph adapters, MCP server and registry listing,
   OpenTelemetry spans, port the unported features (their code is at the tag
   `legacy-before-5g`).

## Known issues and open items

- **Slow tests on the owner's Windows machine (improved).** A full run went from
  about 210 to 218 s down to about 107 s after decision S8 (tests run with disk
  syncing off; production keeps `FULL`, pinned by a test). Nothing is left
  that a single change would fix: the remaining time is spread over every
  test (fixtures that build a database about 46 s, the tests about 51 s, in one
  measurement taken right after a restart, so cold caches may inflate it). GitHub's
  Windows runner takes about a minute. A persistent connection in production
  was not adopted (S2).
- Source and docs use CRLF line endings in the repository archive; only
  `tests/vectors/**` is LF (`.gitattributes`). There is no general end-of-line
  policy; decide one in Step 7.
- There are now two verifiers (Python and JavaScript). A change to the format
  or to verification rules must change both; the differential test fails if
  only one changes.
- `requirements.txt` is unpinned; pin tested versions before release.
- The README contains leftover prompt text (lines about 133 to 142 and a full
  duplicate from line 144) and must be rewritten before any package page shows
  it.
- Hosted-URL defaults (`chain-thread.onrender.com`) are in both SDKs, both
  adapters (`crewai`, `langchain`), the `sdk-js/package.json` homepage and the
  README.
- The `adapters/` (langchain, crewai) and both SDKs still target the removed hosted
  API and are not updated for API keys; they are rewritten with the client in
  Step 7 and after. The empty AutoGen adapter was removed in 5g; a Microsoft
  Agent Framework adapter is planned instead.
- The Python SDK is sync-only with no timeouts or retries and lacks
  classifiers; the JavaScript SDK is CommonJS only with no types or README.
- Starlette's TestClient prints a deprecation warning that says to install
  `httpx2` instead. Check what that package is on PyPI before adopting it; the
  warning is filtered in `pytest.ini`.
- The GitHub Actions run showed 1 warning annotation that has not been read.
- npm staged publishing needs Node 22.14.0 or newer and npm 11.15.0 or newer
  (the owner has Node 24.22.1 and npm 11.19.1). Provenance workflow details
  (repository field matching for a repo with an `sdk-js` folder, whether
  `--provenance` applies to `npm stage publish`) must be verified when built.
- GitHub branch ruleset for `main` (require PR and passing checks) is
  recommended but not confirmed as enabled.
- Privacy deletion: history tables are append-only, so an envelope payload
  cannot be erased (API12); a redaction design is open work.
- `Store.chains()` (attestation chains) is easy to confuse with the `chains`
  table the service uses; consider renaming.
- Server limits recorded in API33: no TLS, no rate limiting, no Host-header
  check, all API keys have full access, the key used is not recorded in
  attestations. The signing key is unencrypted at rest.
- The server has been run by hand only on Linux; the Windows run is untested.

## How to run and resume

```bash
cd ~/Desktop/dayne1.me/chain-thread
source .venv/Scripts/activate        # Git Bash on Windows
git switch main && git pull
python -m pytest -q                  # expect 993 passed, 4 skipped on Windows
python -m chainthread.server         # first start prints your API key once
```

Working agreements: new branch for every step (`git switch -c feat/<name>`,
then `git branch --show-current` before committing); verify delivered files
with `sha256sum`; commit once per step; open a PR and wait for the four CI
checks before merging; record every decision in `docs/decisions.md`.
