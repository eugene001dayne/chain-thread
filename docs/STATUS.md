# ChainThread status (living document, update every step)

Last updated: 2026-12-22 (after Step 5f). Full memory transfer: `docs/HANDOFF.md`.

## Where the project is

ChainThread is being rebuilt as a local-first, verifiable handoff and
compliance-attestation service. The cryptographic core, local storage, the
engines, the domain service, the HTTP app with proof routes, API-key
authentication and a run command (`python -m chainthread.server`) are built
and tested. The old Supabase-based `main.py` still exists next to them and is
removed in Step 5g.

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
| `chainthread/attest/store.py` | SQLite store (schema v3): atomic append, tamper checks, versioned migrations, API key table |
| `chainthread/evaluate.py` | Contract evaluation engine (pure) |
| `chainthread/pii.py` | PII detection and redaction (pure) |
| `chainthread/version.py` | Version string recorded in every attestation |
| `chainthread/server/rawjson.py` | Reads request bodies as raw bytes; exact payload bytes |
| `chainthread/server/service.py` | Domain service: chains, envelopes, evaluations, attestations |
| `chainthread/server/proofs.py` | Attestation reading, bundles, heads and verification |
| `chainthread/server/errors.py` | `ServiceError` |
| `chainthread/server/auth.py` | API keys (hash only, revoke only) and the bearer-auth middleware (Step 5f) |
| `chainthread/server/app.py` | FastAPI app: routes, pinned open-route list, CORS, headers (auth added in 5f) |
| `chainthread/server/startup.py` | Settings and startup checks; refuses to start unsafely (5f) |
| `chainthread/server/cli.py`, `__main__.py` | `python -m chainthread.server` and the `keys` commands (5f) |
| `docs/running.md` | How to run it, manage keys, configure CORS, what it refuses |
| `docs/proofs.md` | How to prove a chain: endpoints, trust rule, checkpoints, bundles |
| `docs/attestation-v1.md`, `docs/storage.md` | The attestation format; storage rules and decisions |
| `docs/decisions.md` | Master decision log (API26 to API33 are Step 5f) |
| `docs/HANDOFF.md` | Complete handoff and memory transfer for a new chat or person |
| `pytest.ini` | Test discovery (`tests/`) and one warning filter |
| `tests/` | One test file per module; `tests/vectors/attestation-v1.json` golden vectors |
| `.github/workflows/ci.yml` | Tests on Linux and Windows, Python 3.12 and 3.14 |

Test count: 812 (808 passed and 4 skipped on Windows; the skipped ones check
POSIX file permission bits). Every module was also mutation-tested.

## Next steps (in order)

1. 5g: PII routes (`POST /pii/scan`, `/pii/redact`); remove the old Supabase
   code, the legacy modules and the routes that are not part of the first
   release; make `chainthread/__init__.py` light.
2. Step 6: standalone offline verifier command (reads a bundle, trusts only
   keys you give it), plus a JavaScript verifier.
3. Step 7/8: README, keywords, packaging layout, changelog, version 0.11.0,
   release workflows with provenance (PyPI trusted publishing + attestations;
   npm staged publish with provenance, human approval with 2FA).
4. Later releases: A2A extension, Microsoft Agent Framework adapter, OpenAI
   Agents SDK and LangGraph adapters, MCP server and registry listing,
   OpenTelemetry spans, port the unported features.

## Known issues and open items

- **Slow tests on the owner's Windows machine.** Full runs take 120 to 160 s
  (about 5 s on Linux). `--durations` showed the slowest tests are the
  concurrency and store tests (3 to 5 s each) and fixtures that make a few
  chains (about 1.3 s each), but the ten slowest add up to only about 22 s of
  152 s, so the time is spread over everything that commits to SQLite. That
  points at the cost of each commit or each open and close of a WAL database
  (`synchronous=FULL` syncs to disk; every operation opens and closes its own
  connection) or antivirus scanning, not at any one test. Not proven. A timing
  script (`s5f_diag_sqlite_timing.py`, not part of the repo) separates the
  causes; if syncing is confirmed, give the tests a lighter sync mode through a
  test-only override and keep `FULL` in production.
- The old `main.py` is the only code that talks to Supabase. The four legacy
  modules in `chainthread/` (`dlq`, `lineage`, `confidence_decay`, `envelope`)
  use only the standard library, but `chainthread/__init__.py` imports them, so
  importing any new module loads them. Removed in 5g.
- Source and docs use CRLF line endings in the repository archive; only
  `tests/vectors/**` is LF (`.gitattributes`). There is no general end-of-line
  policy; decide one in Step 7.
- `requirements.txt` is unpinned; pin tested versions before release.
- The README contains leftover prompt text (lines about 133 to 142 and a full
  duplicate from line 144) and must be rewritten before any package page shows
  it.
- Hosted-URL defaults (`chain-thread.onrender.com`) are in both SDKs, both
  adapters (`crewai`, `langchain`), the `sdk-js/package.json` homepage and the
  README.
- The AutoGen adapter file is empty while the adapters package imports it
  (import fails); replace with a Microsoft Agent Framework adapter.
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
python -m pytest -q                  # expect 808 passed, 4 skipped on Windows
python -m chainthread.server         # first start prints your API key once
```

Working agreements: new branch for every step (`git switch -c feat/<name>`,
then `git branch --show-current` before committing); verify delivered files
with `sha256sum`; commit once per step; open a PR and wait for the four CI
checks before merging; record every decision in `docs/decisions.md`.
