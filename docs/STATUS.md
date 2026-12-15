# ChainThread status (living document, update every step)

Last updated: 2026-12-14 (after Step 5b).

## Where the project is

ChainThread is being rebuilt as a local-first, verifiable handoff and
compliance-attestation service. The cryptographic core and local storage are
built and tested. The API still runs the OLD Supabase-based `main.py`; it has
not yet been switched to the new core (that is Step 5).

## What exists

| File | Purpose |
|------|---------|
| `chainthread/attest/canonical.py` | RFC 8785 subset canonical JSON, SHA-256 helpers |
| `chainthread/attest/keys.py` | Ed25519 keys, JWK, RFC 7638 key ids, key file handling |
| `chainthread/attest/strict_json.py` | Strict JSON parser (no duplicates, NaN, floats) |
| `chainthread/attest/dsse.py` | DSSE envelope: PAE, strict base64, sign, verify |
| `chainthread/attest/statement.py` | In-toto Statement/predicate builder, strict parser, `verify_record` |
| `chainthread/attest/chain.py` | Chain verification, pinned head, first-break reporting |
| `chainthread/attest/store.py` | SQLite store: atomic append, tamper checks |
| `chainthread/evaluate.py` | Contract evaluation engine (pure) (Step 5a) |
| `chainthread/pii.py` | PII detection and redaction (pure) (Step 5b) |
| `tests/` | One test file per module; `tests/vectors/attestation-v1.json` golden vectors |
| `docs/attestation-v1.md` | The attestation format, rules, verification order |
| `docs/storage.md` | Storage rules and decisions |
| `docs/decisions.md` | Master decision log |
| `.github/workflows/ci.yml` | Tests on Linux and Windows, Python 3.12 and 3.14 |

Test count: 399 (397 passed and 2 skipped on Windows; the two skipped check
Linux file permission bits). Every module was also mutation-tested.

## Next steps (in order)

1. 5c: database schema v2 (chains, envelopes, evaluations with input/contract/
   violations stored as exact bytes, violations); raw-body JSON handling;
   chain and envelope routes where evaluating an envelope writes the result and
   its attestation in one transaction (decisions API1-API3, API6-API9).
2. 5d: attestation, head, bundle, verify and key routes.
3. 5e: API key auth, closed CORS, startup checks, bind to localhost.
4. 5f: violations list and PII routes; remove the old Supabase code and the
   routes that are not part of the first release.
5. Step 6: standalone offline verifier command.
6. Step 7/8: README, keywords, packaging, changelog, version 0.11.0, release
   workflows with provenance (PyPI trusted publishing + attestations; npm
   staged publish with provenance, human approval with 2FA).
7. Later releases: A2A extension, Microsoft Agent Framework adapter, OpenAI
   Agents SDK and LangGraph adapters, MCP server and registry listing,
   OpenTelemetry spans, port the unported features.

## Known issues and open items

- The old `main.py` and `chainthread/__init__.py` still import Supabase-based
  legacy modules; they are replaced in Steps 5b-5e.
- `requirements.txt` is unpinned; pin tested versions before release.
- The full test suite took about 2 minutes on the owner's Windows machine in
  one run (30 s and 6 s in earlier runs); cause unknown (possibly antivirus
  scanning). Watch it, and mark slow tests if it grows.
- The README contains leftover prompt text and must be rewritten before any
  package page shows it.
- The AutoGen adapter file is empty while the adapters package exports it
  (import fails); replace with a Microsoft Agent Framework adapter.
- The Python SDK is sync-only with no timeouts or retries and lacks
  classifiers; the JavaScript SDK is CommonJS only with no types or README.
- The GitHub Actions run showed 1 warning annotation that has not been read.
- Provenance workflow details (npm repository field matching for a repo with
  an `sdk-js` folder, staged-publish approval flow) must be verified when
  built.
- GitHub branch ruleset for `main` (require PR and passing checks) is
  recommended but not confirmed as enabled.

## How to resume

```bash
cd ~/Desktop/dayne1.me/chain-thread
source .venv/Scripts/activate        # Git Bash on Windows
git switch main && git pull
python -m pytest -q                  # expect all green (2 skipped on Windows)
```

Working agreements: new branch for every step (`git switch -c feat/<name>`,
then `git branch --show-current` before committing); verify delivered files
with `sha256sum`; commit once per step; open a PR and wait for the four CI
checks before merging; record every decision in `docs/decisions.md`.
