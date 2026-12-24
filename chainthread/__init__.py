"""ChainThread: verifiable agent handoffs.

Importing the package loads only its version, so the offline building blocks
(`chainthread.attest.*`) never pull in the web server or its dependencies.
"""

from .version import __version__

__all__ = ["__version__"]
