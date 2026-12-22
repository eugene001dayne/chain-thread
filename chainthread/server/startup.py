"""Settings and startup checks for the local server (decision API29, API30).

`load_settings` reads and validates the configuration without touching the
disk. `prepare` then checks that everything the server needs is in place and
builds the app, or raises `StartupError` so the server refuses to start.

Safe defaults (API5): it listens on 127.0.0.1 only, CORS is closed, and every
route except a pinned few needs an API key. Listening on any other address
needs an explicit opt-in.
"""

from __future__ import annotations

import ipaddress
import os
import sqlite3
from dataclasses import dataclass
from pathlib import Path
from typing import Mapping, Sequence

from fastapi import FastAPI

from ..attest.keys import KeyFileError, key_id, load_or_create_private_key
from ..attest.store import Store, StoreError
from .app import check_origins, create_app
from .auth import ApiKeys
from .service import Service

__all__ = [
    "DEFAULT_HOST",
    "DEFAULT_PORT",
    "Prepared",
    "Settings",
    "StartupError",
    "is_loopback",
    "load_settings",
    "open_store",
    "prepare",
    "resolve_home",
]

DEFAULT_HOST = "127.0.0.1"
DEFAULT_PORT = 8765

_TRUE = {"1", "true", "yes", "on"}
_FALSE = {"0", "false", "no", "off", ""}


class StartupError(Exception):
    """The server must not start; the message says why and what to do."""


@dataclass(frozen=True)
class Settings:
    home: Path
    host: str = DEFAULT_HOST
    port: int = DEFAULT_PORT
    cors_origins: tuple[str, ...] = ()
    docs: bool = False
    allow_remote: bool = False


@dataclass(frozen=True)
class Prepared:
    app: FastAPI
    settings: Settings
    signing_key_id: str
    first_key: str | None  # the secret of the key created on first start; shown once


def is_loopback(host: str) -> bool:
    """True only for addresses that cannot be reached from another machine."""
    if host.lower() == "localhost":
        return True
    try:
        return ipaddress.ip_address(host.strip("[]")).is_loopback
    except ValueError:
        return False  # any other name, and every unspecified address, needs the opt-in


def _flag(name: str, value: str) -> bool:
    text = value.strip().lower()
    if text in _TRUE:
        return True
    if text in _FALSE:
        return False
    raise StartupError(f"{name} must be true or false, not {value!r}")


def _port(value: object) -> int:
    try:
        port = int(str(value).strip())
    except ValueError:
        raise StartupError(f"port must be a number from 1 to 65535, not {value!r}") from None
    if not 1 <= port <= 65535:
        raise StartupError(f"port must be a number from 1 to 65535, not {value!r}")
    return port


def resolve_home(env: Mapping[str, str], home: str | None = None) -> Path:
    """The data folder: the explicit value, else $CHAINTHREAD_HOME, else ~/.chainthread."""
    chosen = home or env.get("CHAINTHREAD_HOME")
    return Path(chosen) if chosen else Path.home() / ".chainthread"


def load_settings(
    env: Mapping[str, str],
    *,
    home: str | None = None,
    host: str | None = None,
    port: int | str | None = None,
    cors_origins: Sequence[str] | None = None,
    docs: bool | None = None,
    allow_remote: bool | None = None,
) -> Settings:
    """Combine environment variables with explicit values (which win) and validate.

    Environment: CHAINTHREAD_HOME, CHAINTHREAD_HOST, CHAINTHREAD_PORT,
    CHAINTHREAD_CORS_ORIGINS (comma separated), CHAINTHREAD_DOCS,
    CHAINTHREAD_ALLOW_REMOTE. Nothing here touches the disk.
    """
    chosen_host = host if host is not None else env.get("CHAINTHREAD_HOST", DEFAULT_HOST)
    chosen_host = chosen_host.strip()
    if not chosen_host or any(ch.isspace() for ch in chosen_host):
        raise StartupError(f"host is not valid: {chosen_host!r}")
    chosen_port = _port(port if port is not None else env.get("CHAINTHREAD_PORT", DEFAULT_PORT))
    chosen_docs = docs if docs is not None else _flag("CHAINTHREAD_DOCS", env.get("CHAINTHREAD_DOCS", ""))
    chosen_remote = (
        allow_remote if allow_remote is not None
        else _flag("CHAINTHREAD_ALLOW_REMOTE", env.get("CHAINTHREAD_ALLOW_REMOTE", ""))
    )
    if cors_origins is None:
        cors_origins = [part for part in env.get("CHAINTHREAD_CORS_ORIGINS", "").split(",") if part.strip()]
    try:
        origins = check_origins(cors_origins)
    except ValueError as exc:
        raise StartupError(str(exc)) from None

    if not is_loopback(chosen_host) and not chosen_remote:
        raise StartupError(
            f"refusing to listen on {chosen_host}: that address may be reachable from other machines. "
            "Use 127.0.0.1 (the default), or pass --allow-remote (CHAINTHREAD_ALLOW_REMOTE=1) "
            "and put the server behind TLS, because API keys are sent in clear text over plain HTTP."
        )
    return Settings(
        home=resolve_home(env, home), host=chosen_host, port=chosen_port,
        cors_origins=origins, docs=chosen_docs, allow_remote=chosen_remote,
    )


def open_store(home: Path) -> Store:
    """Check the data folder and open (and migrate) the database in it."""
    try:
        home.mkdir(parents=True, exist_ok=True, mode=0o700)  # owner-only when we create it (API32)
        probe = home / f".write-test-{os.getpid()}"
        probe.write_bytes(b"ok")
        probe.unlink()
    except OSError as exc:
        raise StartupError(f"the data folder {home} is not usable: {exc}") from None
    try:
        return Store(home / "chainthread.db")
    except (StoreError, sqlite3.Error, OSError) as exc:
        raise StartupError(f"the database in {home} cannot be opened: {exc}") from None


def prepare(settings: Settings) -> Prepared:
    """Run every startup check and build the app, or raise StartupError."""
    store = open_store(settings.home)
    try:
        signing_key = load_or_create_private_key(settings.home / "signing_key.pem")
    except (KeyFileError, OSError) as exc:
        raise StartupError(f"the signing key cannot be used: {exc}") from None
    try:
        api_keys = ApiKeys(store)
        total, active = api_keys.counts()
        first_key = None
        if total == 0:
            _, first_key = api_keys.create("first-run key")
            active = 1
    except sqlite3.Error as exc:
        raise StartupError(f"the API key table cannot be used: {exc}") from None
    if active == 0:
        raise StartupError(
            "every API key has been revoked, so nothing could call the server. "
            "Create one with: python -m chainthread.server keys create"
        )
    app = create_app(
        Service(store, signing_key), api_keys=api_keys,
        cors_origins=settings.cors_origins, enable_docs=settings.docs,
    )
    return Prepared(
        app=app, settings=settings, signing_key_id=key_id(signing_key.public_key()), first_key=first_key,
    )
