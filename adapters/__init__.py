"""Framework adapters.

NOTE: these were written for the pre-0.11 hosted API (no API key, a default
hosted URL, a signing route that no longer exists). They still import, but they
are not yet updated for the local server and its API keys; that happens with
the client rewrite (docs/STATUS.md, Step 7 and after). There is no AutoGen
adapter: AutoGen is in maintenance mode and a Microsoft Agent Framework adapter
is planned instead.
"""

from .langchain_adapter import ChainThreadCallback, chainthread_handoff
from .crewai_adapter import chainthread_task, CrewChainThread
