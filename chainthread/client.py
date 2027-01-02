"""Python client for a ChainThread server.

    from chainthread import ChainThread

    with ChainThread(api_key="ctk_...") as ct:          # or set CHAINTHREAD_API_KEY
        chain = ct.create_chain("invoices")
        sent = ct.send_envelope(chain["chain_id"], "planner", "plan", "writer", "write",
                                {"total": 42}, "draft the invoice",
                                contract={"required_fields": ["total"], "on_fail": "block"})

It talks to your own server (`chainthread serve`), by default at
http://127.0.0.1:8765. Safety rules (decision R8):
  * it refuses to send your API key over plain HTTP to another machine,
    unless you pass allow_insecure_http=True
  * calls to a local server never go through a proxy
  * redirects are not followed
"""

from __future__ import annotations

import json
import os
from typing import Any, Mapping, Sequence
from urllib.parse import quote, urlsplit

import httpx

from .net import is_loopback
from .version import __version__

__all__ = ["ChainThread", "ChainThreadError", "DEFAULT_URL"]

DEFAULT_URL = "http://127.0.0.1:8765"

# Methods of the 0.10 client for features that are not in this release.
_REMOVED = frozenset((
    "analytics_agents", "analytics_chains", "analytics_confidence", "analytics_violations", "bridge_status",
    "create_checkpoint", "create_registry_contract", "create_webhook", "decide_hitl", "delete_webhook",
    "deprecate_registry_contract", "diff_registry_contracts", "drop_dlq", "get_agent_reputation",
    "get_chain_lineage", "get_checkpoints", "get_dlq_record", "get_envelope_responses", "get_hitl_checkpoint",
    "get_lineage_trace", "get_policy_envelope", "get_registry_contract", "get_registry_contract_versions",
    "list_dlq", "list_hitl", "list_registry_contracts", "list_reputation", "list_webhooks", "patch_dlq",
    "reinject_dlq", "respond_to_envelope", "sign_envelope", "stats", "trigger_testthread",
    "validate_against_registry", "verify_envelope",
))


class ChainThreadError(Exception):
    """A request failed. `status` is the HTTP status (None if there was no
    answer) and `code` is the server's error code, or one of "connection_error",
    "timeout", "missing_api_key", "invalid_response"."""

    def __init__(self, message: str, *, status: int | None = None, code: str | None = None):
        super().__init__(message)
        self.status = status
        self.code = code


def _base_url(url: str, allow_insecure_http: bool) -> tuple[str, bool]:
    """Check a server address. Returns (address, is it on this machine)."""
    parts = urlsplit(url)
    if parts.scheme not in ("http", "https") or not parts.hostname:
        raise ValueError(f"base_url must be an http:// or https:// address, not {url!r}")
    if parts.username is not None or parts.password is not None:
        raise ValueError("base_url must not contain a user name or password")
    if parts.query or parts.fragment:
        raise ValueError("base_url must not contain a query or fragment")
    local = is_loopback(parts.hostname)
    if parts.scheme == "http" and not local and not allow_insecure_http:
        raise ValueError(
            f"refusing to send an API key over plain HTTP to {parts.hostname}: use https://, "
            "or pass allow_insecure_http=True if the network is trusted"
        )
    return url.rstrip("/"), local


def _segment(value: str, name: str) -> str:
    """One piece of a URL path. An id can never change which route is called."""
    if not isinstance(value, str) or value in ("", ".", ".."):
        raise ValueError(f"{name} must be a non-empty id")
    return quote(value, safe="")


def _encode(body: Mapping[str, Any]) -> bytes:
    # The server hashes the payload bytes it receives, so this encoding is what
    # the attestation records. NaN and Infinity are not JSON and are refused.
    return json.dumps(body, ensure_ascii=False, separators=(",", ":"), allow_nan=False).encode("utf-8")


def _given(**values: Any) -> dict:
    return {name: value for name, value in values.items() if value is not None}


class ChainThread:
    def __init__(
        self,
        api_key: str | None = None,
        base_url: str | None = None,
        *,
        timeout: float = 30.0,
        allow_insecure_http: bool = False,
    ):
        """`api_key` defaults to $CHAINTHREAD_API_KEY and `base_url` to
        $CHAINTHREAD_URL, else http://127.0.0.1:8765."""
        if api_key is not None and api_key.startswith(("http://", "https://")):
            raise ValueError(
                "the first argument is now the API key; pass the server address as base_url=..."
            )
        self.base_url, local = _base_url(
            base_url or os.environ.get("CHAINTHREAD_URL") or DEFAULT_URL, allow_insecure_http
        )
        self._key = api_key or os.environ.get("CHAINTHREAD_API_KEY") or None
        self._http = httpx.Client(
            base_url=self.base_url,
            timeout=timeout,
            follow_redirects=False,
            trust_env=not local,  # never send a local request (and the key) through a proxy
            headers={"User-Agent": f"chainthread-python/{__version__}", "Accept": "application/json"},
        )

    def __repr__(self) -> str:
        return f"ChainThread(base_url={self.base_url!r})"  # never the key

    def __enter__(self) -> "ChainThread":
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()

    def close(self) -> None:
        self._http.close()

    def __getattr__(self, name: str):
        if name in _REMOVED:
            raise AttributeError(
                f"ChainThread.{name} was removed in 0.11.0: the feature is not in this release "
                "(see the changelog; chainthread 0.10.0 still has the method)"
            )
        raise AttributeError(f"'ChainThread' object has no attribute {name!r}")

    # ------------------------------------------------------------- transport

    def _request(self, method: str, path: str, *, body: Mapping[str, Any] | None = None,
                 params: Mapping[str, Any] | None = None, key: bool = True) -> Any:
        headers = {}
        if key:
            if self._key is None:
                raise ChainThreadError(
                    "no API key: pass api_key=... or set CHAINTHREAD_API_KEY (`chainthread keys create` makes one)",
                    code="missing_api_key",
                )
            headers["Authorization"] = f"Bearer {self._key}"
        content = None
        if body is not None:
            content = _encode(body)
            headers["Content-Type"] = "application/json"
        try:
            response = self._http.request(method, path, content=content, headers=headers, params=params or None)
        except httpx.TimeoutException:
            raise ChainThreadError(f"no answer from {self.base_url} in time", code="timeout") from None
        except httpx.TransportError as exc:
            raise ChainThreadError(
                f"cannot reach {self.base_url} ({type(exc).__name__}). Is the server running? "
                "Start it with: chainthread serve",
                code="connection_error",
            ) from None
        try:
            data = response.json()
        except ValueError:
            data = None
        if response.status_code == 200 and data is not None:
            return data
        error = data.get("error") if isinstance(data, dict) else None
        if isinstance(error, dict) and "message" in error:
            raise ChainThreadError(str(error["message"]), status=response.status_code, code=error.get("code"))
        raise ChainThreadError(
            f"unexpected answer from {self.base_url} (HTTP {response.status_code}); is this a ChainThread server?",
            status=response.status_code, code="invalid_response",
        )

    # --------------------------------------------------------------- server

    def health(self) -> dict:
        return self._request("GET", "/health", key=False)

    def public_keys(self) -> dict:
        """The server's public keys (a JWK set), for verifying offline. Fetch
        them over a channel you trust and keep a copy."""
        return self._request("GET", "/.well-known/chainthread-keys", key=False)

    # --------------------------------------------------------------- chains

    def create_chain(self, name: str, description: str | None = None, tags: Mapping[str, str] | None = None) -> dict:
        return self._request("POST", "/chains", body={"name": name, **_given(description=description, tags=tags)})

    def list_chains(self) -> Any:
        return self._request("GET", "/chains")

    def get_chain(self, chain_id: str) -> dict:
        return self._request("GET", f"/chains/{_segment(chain_id, 'chain_id')}")

    # ------------------------------------------------------------ envelopes

    def send_envelope(
        self,
        chain_id: str,
        sender_id: str,
        sender_role: str,
        receiver_id: str,
        receiver_role: str,
        payload: Mapping[str, Any],
        summary: str,
        provenance: Sequence[Mapping[str, Any]] | None = None,
        contract: Mapping[str, Any] | None = None,
        on_fail: None = None,
        *,
        policy_envelope: Mapping[str, Any] | None = None,
    ) -> dict:
        """Hand off `payload`: the server evaluates it against `contract`,
        stores it and signs an attestation of the result."""
        if on_fail is not None:
            raise ValueError('on_fail now belongs inside the contract, for example contract={"on_fail": "block"}')
        return self._request("POST", "/envelopes", body={
            "chain_id": chain_id, "sender_id": sender_id, "sender_role": sender_role,
            "receiver_id": receiver_id, "receiver_role": receiver_role, "summary": summary, "payload": payload,
            **_given(provenance=provenance, contract=contract, policy_envelope=policy_envelope),
        })

    def get_envelope(self, envelope_id: str) -> dict:
        return self._request("GET", f"/envelopes/{_segment(envelope_id, 'envelope_id')}")

    def get_chain_envelopes(self, chain_id: str, *, limit: int | None = None, offset: int | None = None) -> Any:
        return self._request("GET", f"/chains/{_segment(chain_id, 'chain_id')}/envelopes",
                             params=_given(limit=limit, offset=offset))

    def validate_envelope(self, envelope_id: str) -> dict:
        """Evaluate a stored envelope again; adds a new attestation."""
        return self._request("POST", f"/envelopes/{_segment(envelope_id, 'envelope_id')}/validate", body={})

    def get_violations(self, chain_id: str | None = None, *, limit: int | None = None,
                       offset: int | None = None) -> Any:
        return self._request("GET", "/violations", params=_given(chain_id=chain_id, limit=limit, offset=offset))

    # --------------------------------------------------------------- proofs

    def get_attestations(self, chain_id: str, *, after_seq: int | None = None, limit: int | None = None) -> Any:
        return self._request("GET", f"/chains/{_segment(chain_id, 'chain_id')}/attestations",
                             params=_given(after_seq=after_seq, limit=limit))

    def get_attestation(self, chain_id: str, seq: int) -> dict:
        return self._request("GET", f"/attestations/{_segment(chain_id, 'chain_id')}/{int(seq)}")

    def get_head(self, chain_id: str) -> dict:
        """A signed checkpoint of the chain's head. Save it outside the server:
        it is what later shows nothing was cut off or rewritten."""
        return self._request("GET", f"/chains/{_segment(chain_id, 'chain_id')}/head")

    def get_bundle(self, chain_id: str) -> dict:
        """Everything needed to verify the chain offline."""
        return self._request("GET", f"/chains/{_segment(chain_id, 'chain_id')}/bundle")

    def verify_chain(self, chain_id: str, pinned_head: Mapping[str, Any] | None = None) -> dict:
        """Ask the server to check its own stored chain, optionally against a
        head you saved (the "head" part of a get_head() answer)."""
        params = {}
        if pinned_head is not None:
            params = {"pinned_seq": pinned_head["seq"], "pinned_hash": pinned_head["record_hash"]}
        return self._request("GET", f"/chains/{_segment(chain_id, 'chain_id')}/verify", params=params)

    def verify(self, *, envelope: Any = None, chain: Any = None, bundle: Any = None, trusted_keys: Any = None,
               pinned_head: Any = None, checkpoint: Any = None, chain_id: str | None = None) -> dict:
        """POST /verify. To verify without any server, use
        `chainthread verify` or `chainthread.attest.bundle.verify_request`."""
        return self._request("POST", "/verify", body=_given(
            envelope=envelope, chain=chain, bundle=bundle, trusted_keys=trusted_keys,
            pinned_head=pinned_head, checkpoint=checkpoint, chain_id=chain_id,
        ))

    # ------------------------------------------------------------------ PII

    def scan_pii(self, payload: Mapping[str, Any], redact: bool = False) -> dict:
        return self._request("POST", "/pii/scan", body={"payload": payload, "redact": redact})

    def redact_payload(self, payload: Mapping[str, Any]) -> dict:
        return self._request("POST", "/pii/redact", body={"payload": payload})
