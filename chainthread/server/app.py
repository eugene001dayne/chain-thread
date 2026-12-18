"""The ChainThread HTTP app (FastAPI), a thin layer over `Service`.

NOT SAFE TO EXPOSE YET: authentication, CORS policy and startup checks arrive
in the next steps (decision API5). Until then the app is only built by tests.

Behaviour decided in docs/decisions.md:
  * request bodies are read as raw bytes (API7) with a size limit (API8)
  * every error has one shape: {"error": {"code": ..., "message": ...}}
  * unexpected errors never leak a traceback to the client
  * create routes return 200, as the original API did (API16)
"""

from __future__ import annotations

import logging
from typing import Any, Literal

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field
from starlette.concurrency import run_in_threadpool
from starlette.exceptions import HTTPException as StarletteHTTPException

from ..version import __version__
from .rawjson import RequestJSONError, loads_request
from .errors import ServiceError
from .service import MAX_BODY_BYTES, Service

__all__ = ["VERIFY_MAX_BODY_BYTES", "create_app"]

VERIFY_MAX_BODY_BYTES = 10 * 1024 * 1024

log = logging.getLogger("chainthread")


# ---- documentation-only models (validation is done by Service, on the raw bytes) ----

class _ChainBody(BaseModel):
    name: str
    description: str | None = None
    tags: dict[str, str] | None = None


class _EnvelopeBody(BaseModel):
    chain_id: str
    sender_id: str
    sender_role: str
    receiver_id: str
    receiver_role: str
    summary: str
    payload: dict[str, Any]
    provenance: list[dict[str, Any]] | None = None
    contract: dict[str, Any] | None = Field(
        default=None,
        description="required_fields, assertions and on_fail (block, escalate or log_and_proceed)",
    )
    policy_envelope: dict[str, Any] | None = None


def _body_docs(model: type[BaseModel]) -> dict:
    return {
        "requestBody": {
            "required": True,
            "content": {"application/json": {"schema": model.model_json_schema()}},
        }
    }


# ---- helpers ----

def _error(status: int, code: str, message: str, **extra: Any) -> JSONResponse:
    return JSONResponse({"error": {"code": code, "message": message, **extra}}, status_code=status)


async def _read_body(request: Request, limit: int = MAX_BODY_BYTES) -> bytes:
    """Read the request body as bytes, refusing anything over the size limit
    without buffering it (so a huge upload cannot exhaust memory)."""
    content_type = request.headers.get("content-type", "").split(";")[0].strip().lower()
    if content_type != "application/json":
        raise ServiceError(415, "unsupported_media_type", "Content-Type must be application/json")
    declared = request.headers.get("content-length")
    if declared is not None:
        try:
            too_big = int(declared) > limit
        except ValueError:
            raise ServiceError(400, "bad_content_length", "Content-Length is not a number") from None
        if too_big:
            raise ServiceError(413, "body_too_large", f"body exceeds {limit} bytes")
    chunks, total = [], 0
    async for chunk in request.stream():
        total += len(chunk)
        if total > limit:
            raise ServiceError(413, "body_too_large", f"body exceeds {limit} bytes")
        chunks.append(chunk)
    return b"".join(chunks)


def create_app(service: Service) -> FastAPI:
    app = FastAPI(
        title="ChainThread",
        version=__version__,
        description="Verifiable agent handoffs: every evaluation is signed and hash-chained.",
    )
    app.state.service = service
    proofs = service.proofs

    # ---------------------------------------------------------------- errors

    @app.exception_handler(ServiceError)
    async def service_error(request: Request, exc: ServiceError):
        return _error(exc.status, exc.code, exc.message)

    @app.exception_handler(RequestJSONError)
    async def json_error(request: Request, exc: RequestJSONError):
        return _error(422, "invalid_json", str(exc))

    @app.exception_handler(RequestValidationError)
    async def validation_error(request: Request, exc: RequestValidationError):
        problems = [
            {"where": ".".join(str(part) for part in err.get("loc", ())), "message": err.get("msg", "")}
            for err in exc.errors()[:10]
        ]
        return _error(422, "invalid_request", "request parameters are invalid", problems=problems)

    @app.exception_handler(StarletteHTTPException)
    async def http_error(request: Request, exc: StarletteHTTPException):
        codes = {404: "not_found", 405: "method_not_allowed"}
        return _error(exc.status_code, codes.get(exc.status_code, "http_error"), str(exc.detail))

    @app.exception_handler(Exception)
    async def unexpected_error(request: Request, exc: Exception):
        log.exception("unhandled error on %s %s", request.method, request.url.path)
        return _error(500, "internal_error", "Internal server error")

    @app.middleware("http")
    async def safe_headers(request: Request, call_next):
        response = await call_next(request)
        response.headers["Cache-Control"] = "no-store"
        response.headers["X-Content-Type-Options"] = "nosniff"
        return response

    # ---------------------------------------------------------------- routes

    @app.get("/")
    def root():
        return {"name": "ChainThread", "version": __version__, "docs": "/docs"}

    @app.get("/health")
    def health():
        try:
            details = service.health()
        except Exception:
            log.exception("health check failed")
            return _error(503, "unavailable", "database is not reachable")
        return {"status": "ok", **details}

    @app.post("/chains", openapi_extra=_body_docs(_ChainBody))
    async def create_chain(request: Request):
        raw = await _read_body(request)
        return await run_in_threadpool(service.create_chain, loads_request(raw))

    @app.get("/chains")
    def list_chains():
        return service.list_chains()

    @app.get("/chains/{chain_id}")
    def get_chain(chain_id: str):
        return service.get_chain(chain_id)

    @app.post("/envelopes", openapi_extra=_body_docs(_EnvelopeBody))
    async def create_envelope(request: Request):
        raw = await _read_body(request)
        return await run_in_threadpool(service.create_envelope, raw)

    @app.get("/envelopes/{envelope_id}")
    def get_envelope(envelope_id: str):
        return service.get_envelope(envelope_id)

    @app.get("/chains/{chain_id}/envelopes")
    def list_envelopes(chain_id: str, limit: int = 100, offset: int = 0):
        return service.list_envelopes(chain_id, limit=limit, offset=offset)

    @app.post("/envelopes/{envelope_id}/validate")
    def validate_envelope(envelope_id: str):
        return service.revalidate(envelope_id)

    @app.get("/violations")
    def list_violations(chain_id: str | None = None, limit: int = 100, offset: int = 0):
        return service.list_violations(chain_id, limit=limit, offset=offset)

    # ------------------------------------------------- attestations and proofs

    @app.get("/.well-known/chainthread-keys")
    def public_keys():
        """The public keys that verify this server's attestations (a JWK set)."""
        return proofs.public_jwks()

    @app.get("/chains/{chain_id}/attestations")
    def list_attestations(chain_id: str, after_seq: int = 0, limit: int = 100):
        return proofs.list_attestations(chain_id, after_seq=after_seq, limit=limit)

    @app.get("/attestations/{chain_id}/{seq}")
    def get_attestation(chain_id: str, seq: int):
        return proofs.get_attestation(chain_id, seq)

    @app.get("/chains/{chain_id}/head")
    def chain_head(chain_id: str):
        """A freshly signed checkpoint. Save it somewhere the server cannot
        alter, and later pass it as the pinned head to prove nothing was removed."""
        return proofs.head(chain_id)

    @app.get("/chains/{chain_id}/bundle")
    def chain_bundle(chain_id: str):
        """Everything needed to verify the chain offline."""
        return proofs.bundle(chain_id)

    @app.get("/chains/{chain_id}/verify")
    def verify_stored_chain(chain_id: str, pinned_seq: int | None = None, pinned_hash: str | None = None):
        return proofs.verify_stored(chain_id, pinned_seq=pinned_seq, pinned_hash=pinned_hash)

    @app.post("/verify")
    async def verify(request: Request):
        """Verify an envelope, a chain or a bundle you submit. Failures are
        reported as {"ok": false, ...} with status 200."""
        raw = await _read_body(request, VERIFY_MAX_BODY_BYTES)
        return await run_in_threadpool(proofs.verify, loads_request(raw))

    return app
