"""Command line for the local server (decision API29).

    python -m chainthread.server                    start the server
    python -m chainthread.server keys create        make another API key
    python -m chainthread.server keys list          list keys (never the secrets)
    python -m chainthread.server keys revoke <id>   stop a key working

Exit codes: 0 success, 1 a key command could not do what was asked, 2 the
server refused to start or the settings are wrong.
"""

from __future__ import annotations

import argparse
import os
import sys
from typing import Callable, Mapping, Sequence, TextIO

from ..version import __version__
from .auth import ApiKeys
from .startup import (
    StartupError, is_loopback, load_settings, open_store, prepare, resolve_home,
)

__all__ = ["main"]


def _run_uvicorn(app, host: str, port: int) -> None:
    try:
        import uvicorn
    except ImportError:
        raise StartupError('uvicorn is not installed; run: pip install "chainthread[server]"') from None
    uvicorn.run(app, host=host, port=port, server_header=False, log_level="info")


def _parser(prog: str) -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog=prog,
        description="ChainThread local server. With no command, starts the server.",
        allow_abbrev=False,  # a security flag such as --allow-remote must be typed in full
    )
    parser.add_argument("--home", help="data folder (default: $CHAINTHREAD_HOME or ~/.chainthread)")
    parser.add_argument("--host", help="address to listen on (default 127.0.0.1)")
    parser.add_argument("--port", help="port to listen on (default 8765)")
    parser.add_argument("--cors-origin", action="append", dest="cors_origins", metavar="ORIGIN",
                        help="allow this browser origin, e.g. http://localhost:3000 (repeatable)")
    parser.add_argument("--docs", action="store_true", default=None, help="serve /docs, /redoc and /openapi.json")
    parser.add_argument("--allow-remote", action="store_true", default=None,
                        help="allow listening on an address other than loopback")
    commands = parser.add_subparsers(dest="command")
    keys = commands.add_parser("keys", help="manage API keys")
    actions = keys.add_subparsers(dest="action", required=True)
    create = actions.add_parser("create", help="create an API key (shown once)")
    create.add_argument("--label", default="API key", help="a name to remember it by")
    actions.add_parser("list", help="list API keys")
    revoke = actions.add_parser("revoke", help="revoke an API key")
    revoke.add_argument("key_id", help="the key id shown by 'keys list'")
    for action in actions.choices.values():
        # --home may also follow the action; SUPPRESS keeps an earlier --home.
        action.add_argument("--home", default=argparse.SUPPRESS, help="data folder")
    return parser


def _show_secret(out: TextIO, intro: str, secret: str) -> None:
    out.write(
        f"{intro} It is shown ONCE and cannot be recovered:\n\n"
        f"    {secret}\n\n"
        "Send it with every request as:  Authorization: Bearer <key>\n\n"
    )


def _keys(args: argparse.Namespace, env: Mapping[str, str], out: TextIO, err: TextIO) -> int:
    api_keys = ApiKeys(open_store(resolve_home(env, args.home)))
    if args.action == "create":
        try:
            key_id, secret = api_keys.create(args.label)
        except ValueError as exc:
            err.write(f"chainthread: {exc}\n")
            return 1
        _show_secret(out, f"Created API key {key_id} ({args.label}).", secret)
        return 0
    if args.action == "list":
        entries = api_keys.entries()
        if not entries:
            out.write("No API keys yet. Start the server once, or run: python -m chainthread.server keys create\n")
            return 0
        out.write(f"{'KEY ID':<14}{'STATUS':<9}{'CREATED':<27}LABEL\n")
        for entry in entries:
            status = "revoked" if entry["revoked_at"] else "active"
            out.write(f"{entry['key_id']:<14}{status:<9}{entry['created_at']:<27}{entry['label']}\n")
        return 0
    outcome = api_keys.revoke(args.key_id)
    messages = {
        "revoked": (0, f"Revoked API key {args.key_id}. It stops working immediately."),
        "already_revoked": (1, f"API key {args.key_id} was already revoked."),
        "unknown": (1, f"No API key with id {args.key_id}. Run 'keys list' to see them."),
    }
    code, message = messages[outcome]
    (out if code == 0 else err).write(("" if code == 0 else "chainthread: ") + message + "\n")
    return code


def _serve(args: argparse.Namespace, env: Mapping[str, str], out: TextIO,
           run: Callable[[object, str, int], None]) -> int:
    settings = load_settings(
        env, home=args.home, host=args.host, port=args.port,
        cors_origins=args.cors_origins, docs=args.docs, allow_remote=args.allow_remote,
    )
    prepared = prepare(settings)
    if prepared.first_key is not None:
        _show_secret(out, "ChainThread created your first API key.", prepared.first_key)
    shown = f"[{settings.host}]" if ":" in settings.host and not settings.host.startswith("[") else settings.host
    out.write(f"ChainThread {__version__} listening on http://{shown}:{settings.port}\n")
    out.write(f"Data folder: {settings.home}\n"
              f"Signing key id (public, NOT your API key): {prepared.signing_key_id}\n")
    if settings.cors_origins:
        out.write(f"Browser origins allowed: {', '.join(settings.cors_origins)}\n")
    if not is_loopback(settings.host):
        out.write("WARNING: this address may be reachable from other machines, and plain HTTP "
                  "does not encrypt API keys. Put a TLS reverse proxy in front.\n")
    out.flush()
    run(prepared.app, settings.host, settings.port)
    return 0


def main(
    argv: Sequence[str] | None = None,
    *,
    env: Mapping[str, str] | None = None,
    out: TextIO | None = None,
    err: TextIO | None = None,
    run: Callable[[object, str, int], None] = _run_uvicorn,
    prog: str = "python -m chainthread.server",
) -> int:
    env = os.environ if env is None else env
    out = sys.stdout if out is None else out
    err = sys.stderr if err is None else err
    args = _parser(prog).parse_args(argv)
    try:
        if args.command == "keys":
            return _keys(args, env, out, err)
        return _serve(args, env, out, run)
    except StartupError as exc:
        err.write(f"chainthread: {exc}\n")
        return 2
