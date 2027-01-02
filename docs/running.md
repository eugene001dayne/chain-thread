# Running ChainThread locally

Status: implemented 2026-12-22 (Step 5f). Decisions: API26 to API33 in
`decisions.md`. Tested on Linux (including a real server process driven with
`curl`); not yet run on Windows by hand, only through the test suite.

ChainThread runs on your own machine. There is no hosted service.

## Install it

Version 0.11.0 is not published yet. From a checkout of the repository:

```bash
python -m pip install -e ".[server]"     # the server and the verifier
python -m pip install -e .               # the offline verifier only
```

Once published these become `pip install "chainthread[server]"` and
`pip install chainthread`. Python 3.10 or newer.

## Start it

```bash
chainthread serve
```

`python -m chainthread.server` does the same. The other commands are
`chainthread keys` and `chainthread verify` (see `docs/proofs.md`).

The first time, it creates the data folder, the database, the signing key and
**one API key**, and prints that key once:

```
ChainThread created your first API key. It is shown ONCE and cannot be recovered:

    ctk_...

Send it with every request as:  Authorization: Bearer <key>
```

Copy it now. Only a hash is stored, so it cannot be shown again. If you lose
it, make another (below); you do not lose any data.

By default it listens on `http://127.0.0.1:8765`, so only programs on your own
computer can reach it.

## Call it

Every route needs the key, except `GET /`, `GET /health` and
`GET /.well-known/chainthread-keys` (public information only).

```bash
KEY=ctk_...                                   # the key you were shown
curl -s http://127.0.0.1:8765/health          # open: no key needed
curl -s -X POST http://127.0.0.1:8765/chains \
  -H "Authorization: Bearer $KEY" -H "Content-Type: application/json" \
  -d '{"name": "my first chain"}'
```

A missing, malformed, unknown or revoked key all get the same answer:
`401` with `{"error": {"code": "unauthorized", ...}}` and
`WWW-Authenticate: Bearer`. Keys are read from the `Authorization` header only,
never from the address or a cookie.

## Manage keys

```bash
chainthread keys create --label "ci robot"   # shown once
chainthread keys list                        # never shows secrets
chainthread keys revoke <key id>             # works immediately
```

Keys are never deleted, only revoked, so the list is a permanent record. If you
revoke every key the server refuses to start until you run `keys create`; it
will not quietly make one for you. All keys have the same access.

## Settings

Each setting can be given as a flag or an environment variable. A flag wins.
Server flags go straight after `serve`; `--home` may also follow a `keys` action.

| Flag | Environment variable | Default |
|------|----------------------|---------|
| `--home FOLDER` | `CHAINTHREAD_HOME` | `~/.chainthread` |
| `--host ADDRESS` | `CHAINTHREAD_HOST` | `127.0.0.1` |
| `--port N` | `CHAINTHREAD_PORT` | `8765` |
| `--cors-origin ORIGIN` (repeat) | `CHAINTHREAD_CORS_ORIGINS` (comma separated) | none |
| `--docs` | `CHAINTHREAD_DOCS` (`1` or `true`) | off |
| `--allow-remote` | `CHAINTHREAD_ALLOW_REMOTE` (`1` or `true`) | off |

The data folder holds `chainthread.db` and `signing_key.pem`. **Back up both
and keep the key private**: the key file is not encrypted (on Windows its
permissions are not enforced, so it relies on your user profile).

### Browsers (CORS)

A web page on another origin cannot call the server unless you list that
origin: `--cors-origin http://localhost:3000`. An origin is `scheme://host[:port]`
with no path and no trailing slash. A wildcard (`*`) is refused. Credentials
and cookies are never allowed; pages send the key in the header.

### Interactive documentation

Off by default. `--docs` serves `/docs`, `/redoc` and `/openapi.json` without a
key (they describe the routes and contain no data); the Authorize button takes
your key.

### Listening on other machines

Anything other than `127.0.0.1`, `::1` or `localhost` is refused unless you
add `--allow-remote`. The server speaks plain HTTP, so **API keys travel
unencrypted**: put a TLS reverse proxy in front before you expose it. There is
no rate limiting and no Host-header check (see API33).

## Use it from Python

```python
from chainthread import ChainThread

with ChainThread(api_key="ctk_...") as ct:      # or set CHAINTHREAD_API_KEY
    chain = ct.create_chain("invoices")
    sent = ct.send_envelope(
        chain["chain_id"], "planner", "plan", "writer", "write",
        {"total": 42}, "draft the invoice",
        contract={"required_fields": ["total"], "on_fail": "block"},
    )
    print(sent["status"])                        # delivered, blocked, ...
    saved = ct.get_head(chain["chain_id"])       # keep this outside the server
    bundle = ct.get_bundle(chain["chain_id"])    # verify it offline later
```

The address defaults to `http://127.0.0.1:8765` (or `CHAINTHREAD_URL`). A
failed request raises `ChainThreadError` with `.status` and `.code`. The client
will not send your key over plain HTTP to another machine unless you pass
`allow_insecure_http=True`, never sends local calls through a proxy, and does
not follow redirects.

Upgrading from 0.10: the first argument is now the API key (the address is
`base_url=`), `on_fail` goes inside the contract, errors are
`ChainThreadError`, and methods for features that are not in this release say
so when called.

## Check data for personal information

Two routes help you look at data before handing it off. Nothing is stored or
attested, and they need a key like everything else.

```bash
curl -s -X POST http://127.0.0.1:8765/pii/scan \
  -H "Authorization: Bearer $KEY" -H "Content-Type: application/json" \
  -d '{"payload": {"note": "write to alice@example.com"}, "redact": true}'
```

`/pii/scan` takes `{"payload": {...}, "redact": false}` and lists the kinds of
personal data found, field by field (never the matched text); with `redact`
true it also returns a redacted copy. `/pii/redact` takes `{"payload": {...}}`
and returns the redacted copy. Detection is pattern matching, so it can miss
things and flag harmless ones; it is a safety net, not a guarantee.

## When it refuses to start

It prints one line and exits with code 2 if the settings are invalid, the data
folder is not writable, the database cannot be opened (including one from a
newer ChainThread), the signing key is damaged (it is never replaced), or every
API key is revoked.
