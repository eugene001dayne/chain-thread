"""The `chainthread` command (also `python -m chainthread`).

    chainthread serve     start the local server
    chainthread keys      create, list or revoke API keys
    chainthread verify    verify a bundle, chain or attestation offline

`serve` and `keys` need the server extra; `verify` does not.
"""

from __future__ import annotations

import sys
from typing import Sequence

from .version import __version__

__all__ = ["main"]

USAGE = """usage: chainthread <command> [options]

  serve    start the local server
  keys     create, list or revoke API keys
  verify   verify a bundle, chain or attestation offline

chainthread <command> --help   shows the options of a command
chainthread --version          shows the version
"""

INSTALL_HINT = 'chainthread: this command needs the server. Install it with: pip install "chainthread[server]"\n'

# Missing one of these means the server extra is not installed.
_SERVER_PACKAGES = {"fastapi", "starlette", "pydantic", "uvicorn"}


def main(argv: Sequence[str] | None = None) -> int:
    args = list(sys.argv[1:] if argv is None else argv)
    if not args:
        sys.stderr.write(USAGE)
        return 2
    command, rest = args[0], args[1:]
    if command in ("-h", "--help"):
        sys.stdout.write(USAGE)
        return 0
    if command in ("-V", "--version"):
        sys.stdout.write(f"chainthread {__version__}\n")
        return 0
    if command == "verify":
        from .verify import main as verify_main

        return verify_main(rest, prog="chainthread verify")
    if command in ("serve", "keys"):
        try:
            from .server.cli import main as server_main
        except ModuleNotFoundError as exc:
            if (exc.name or "").split(".")[0] not in _SERVER_PACKAGES:
                raise
            sys.stderr.write(INSTALL_HINT)
            return 2
        if command == "serve":
            return server_main(rest, prog="chainthread serve")
        return server_main(["keys", *rest], prog="chainthread")
    sys.stderr.write(f"chainthread: unknown command {command!r}\n\n{USAGE}")
    return 2
