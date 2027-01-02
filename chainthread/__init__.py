"""ChainThread: verifiable agent handoffs.

`from chainthread import ChainThread` gives the client. Importing the package
by itself loads only its version, so the offline building blocks
(`chainthread.attest.*`) never pull in the web server or an HTTP library.
"""

from .version import __version__

__all__ = ["ChainThread", "ChainThreadError", "__version__"]


def __getattr__(name: str):
    # The client is imported only when asked for, so that importing the package
    # (or the offline verifier) does not load the HTTP library.
    if name in ("ChainThread", "ChainThreadError"):
        from . import client

        return getattr(client, name)
    raise AttributeError(f"module 'chainthread' has no attribute {name!r}")
