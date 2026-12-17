"""Async HTTP engine (BRAIN.md D4).

One shared `httpx.AsyncClient` for the whole scan (invariant 8), gated by a
concurrency semaphore, an async rate limiter, and an explicit transport-boundary
`ScopeGuard` (invariant 7). `send()` retries transport/timeout errors only (an
HTTP status is a real answer, never a retryable failure) and returns an
`HttpExchange` that bundles the raw response with an `Evidence` record
(redacted by default via `Redactor`, invariant 6 + Phase 1 privacy).

Cassette record/replay (`Cassette`) lets `--record` capture a scan and `--replay`
re-run it offline with the target stopped. Redirects are not followed by default
(`follow_redirects=False`), and any enabled redirects are validated conservatively.
"""

from __future__ import annotations

import asyncio
import hashlib
import json
import shlex
import time
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Self

import httpx

from doppel.core.models import Endpoint, Evidence, Parameter
from doppel.core.privacy import Redactor, write_private_text
from doppel.core.scope import ScopeError, ScopeGuard


# --------------------------------------------------------------------------- #
# Rate limiting
# --------------------------------------------------------------------------- #
class _RateLimiter:
    """Spaces request *starts* to at most `per_second`. <= 0 disables it."""

    def __init__(self, per_second: float) -> None:
        self._min_interval = 1.0 / per_second if per_second > 0 else 0.0
        self._lock = asyncio.Lock()
        self._next = 0.0

    async def wait(self) -> None:
        if self._min_interval <= 0:
            return
        async with self._lock:
            now = time.monotonic()
            if self._next > now:
                await asyncio.sleep(self._next - now)
            self._next = max(time.monotonic(), self._next) + self._min_interval


# --------------------------------------------------------------------------- #
# Request building (pure) and evidence
# --------------------------------------------------------------------------- #
def _placeholder(param: Parameter) -> str:
    if param.example is not None:
        return str(param.example)
    return {"integer": "1", "number": "1", "boolean": "true"}.get(
        (param.type_ or "string").lower(), "test"
    )


def _example_from_schema(schema: Any) -> Any:
    """Best-effort example value for a JSON schema (for baseline probing)."""
    if not isinstance(schema, dict):
        return "test"
    if "example" in schema:
        return schema["example"]
    type_ = schema.get("type")
    if type_ == "object" or "properties" in schema:
        return {k: _example_from_schema(v) for k, v in (schema.get("properties") or {}).items()}
    if type_ == "array":
        return [_example_from_schema(schema.get("items") or {})]
    if type_ in ("integer", "number"):
        return 1
    if type_ == "boolean":
        return True
    return "test"


def build_request(
    endpoint: Endpoint,
    base_url: str,
    values: dict[str, Any] | None = None,
    headers: dict[str, str] | None = None,
) -> tuple[str, str, dict[str, str], dict[str, str], str | None]:
    """Turn an Endpoint into (method, url, headers, query, body_text)."""
    values = dict(values or {})
    headers = dict(headers or {})
    path = endpoint.path
    query: dict[str, str] = {}

    for param in endpoint.parameters:
        supplied = param.name in values
        if param.location == "path":
            value = values.get(param.name, _placeholder(param))
            path = path.replace("{" + param.name + "}", str(value))
        elif param.location == "query" and (param.required or supplied):
            query[param.name] = str(values.get(param.name, _placeholder(param)))
        elif param.location == "header" and (param.required or supplied):
            headers.setdefault(param.name, str(values.get(param.name, _placeholder(param))))

    url = base_url.rstrip("/") + path
    body_text: str | None = None
    if endpoint.request_body_schema is not None:
        body_text = json.dumps(_example_from_schema(endpoint.request_body_schema))
        headers.setdefault("Content-Type", "application/json")

    return endpoint.method.upper(), url, headers, query, body_text


def build_curl(
    method: str,
    url: str,
    headers: dict[str, str],
    body: str | None = None,
    *,
    redactor: Redactor | None = None,
) -> str:
    """A copy-pasteable curl command reproducing the request (invariant 6)."""
    if redactor is not None and redactor.enabled:
        url = redactor.redact_url(url)
        headers = redactor.redact_headers(headers)
        if body is not None:
            body = redactor.redact_text(body)
    parts = ["curl", "-X", method.upper(), shlex.quote(url)]
    for key, value in headers.items():
        parts.extend(["-H", shlex.quote(f"{key}: {value}")])
    if body:
        parts.extend(["--data", shlex.quote(body)])
    return " ".join(parts)


def _build_evidence(
    method: str,
    url: str,
    req_headers: dict[str, str],
    body: str | None,
    resp: httpx.Response,
    *,
    redactor: Redactor | None = None,
) -> Evidence:
    active_redactor = redactor if redactor is not None else Redactor()
    clean_url = active_redactor.redact_url(url, include_pii=True)
    clean_req_headers = active_redactor.redact_headers(dict(req_headers))
    clean_req_body = (
        active_redactor.redact_text(body, include_pii=True, include_secret_key=True)
        if body is not None
        else None
    )
    clean_resp_headers = active_redactor.redact_headers(dict(resp.headers))
    # Keep non-credential object fields/PII intact in memory for BOLA/BFLA evaluation,
    # while redacting transport secrets/tokens/passwords/cookies immediately.
    # Full PII and `"secret"` redaction runs on finalization/export/report/logs.
    clean_resp_body = active_redactor.redact_text(
        resp.text, include_pii=False, include_secret_key=False
    )
    return Evidence(
        request_method=method.upper(),
        request_url=clean_url,
        request_headers=clean_req_headers,
        request_body=clean_req_body,
        response_status=resp.status_code,
        response_headers=clean_resp_headers,
        response_body=clean_resp_body,
        curl_repro=build_curl(method, clean_url, clean_req_headers, clean_req_body),
    )


@dataclass
class HttpExchange:
    """A completed request/response pair plus its evidence."""

    response: httpx.Response
    evidence: Evidence

    @property
    def status(self) -> int:
        return self.response.status_code


# --------------------------------------------------------------------------- #
# Cassettes: record/replay HTTP for offline demos + fast tests (upgrade 4)
# --------------------------------------------------------------------------- #
class CassetteMiss(RuntimeError):
    """Raised in replay mode when a request has no recorded interaction."""


# Headers that change the response and so must be part of the cassette key
# (the JWT scanner varies only Authorization; the CORS check varies only Origin).
_SIGNIFICANT_HEADERS = ("authorization", "origin", "content-type")


def _cassette_key(request: httpx.Request, body: str | None) -> str:
    sig = ";".join(f"{h}={request.headers.get(h, '')}" for h in _SIGNIFICANT_HEADERS)
    return f"{request.method} {request.url} {body or ''} {sig}"


def _cassette_key_digest(raw_key: str) -> str:
    return "sha256:" + hashlib.sha256(raw_key.encode("utf-8")).hexdigest()


# Stripped on replay: we store the DECODED body (resp.text), so a stale
# Content-Encoding/Length would make httpx re-decode and crash or mislead.
_ENCODING_HEADERS = frozenset({"content-encoding", "content-length", "transfer-encoding"})


def _response_from_stored(request: httpx.Request, stored: dict) -> httpx.Response:
    headers = {
        k: v for k, v in (stored.get("headers") or {}).items() if k.lower() not in _ENCODING_HEADERS
    }
    return httpx.Response(
        status_code=stored["status"],
        headers=headers,
        content=(stored.get("body") or "").encode("utf-8"),
        request=request,
    )


@dataclass
class Cassette:
    """A recorded set of HTTP interactions, keyed by method+url+body+significant headers.

    mode="record": every send() is appended, then persisted with save(). By default,
    recorded payloads are redacted and keys are SHA-256 digested so tokens/credentials
    are not stored in plaintext; opt-in `raw_evidence=True` writes unredacted data
    with restrictive `0600` permissions.
    mode="replay": send() returns the stored response and never hits the network
    (a miss raises CassetteMiss, so replay cannot silently fall back to live).

    Each key maps to an ORDERED list of responses, so repeated identical requests
    (e.g. the rate-limit burst) replay faithfully; once a key's list is exhausted
    the last response repeats.
    """

    mode: str | None = None  # "record" | "replay" | None
    meta: dict = field(default_factory=dict)
    raw_evidence: bool = False
    redactor: Redactor = field(default_factory=Redactor)
    _store: dict[str, list[dict]] = field(default_factory=dict)
    _cursor: dict[str, int] = field(default_factory=dict)
    _interactions: list[dict] = field(default_factory=list)

    def lookup(self, key: str) -> dict:
        resolved_key = key
        responses = self._store.get(resolved_key)
        if not responses:
            digest = _cassette_key_digest(key)
            responses = self._store.get(digest)
            if responses:
                resolved_key = digest
        if not responses:
            raise CassetteMiss(f"No recorded interaction for: {_cassette_key_digest(key)}")
        index = self._cursor.get(resolved_key, 0)
        self._cursor[resolved_key] = index + 1
        return responses[min(index, len(responses) - 1)]

    def record(self, key: str, request: dict, response: dict) -> None:
        if not self.raw_evidence and self.redactor.enabled:
            stored_key = _cassette_key_digest(key)
            stored_req = {
                "method": request.get("method", "GET"),
                "url": self.redactor.redact_url(str(request.get("url", ""))),
                "body": (
                    self.redactor.redact_text(request["body"])
                    if request.get("body") is not None
                    else None
                ),
            }
            stored_resp = {
                "status": response.get("status", 0),
                "headers": self.redactor.redact_headers(dict(response.get("headers") or {})),
                "body": self.redactor.redact_text(str(response.get("body") or "")),
            }
        else:
            stored_key = key
            stored_req = request
            stored_resp = response

        self._store.setdefault(stored_key, []).append(stored_resp)
        self._interactions.append(
            {"key": stored_key, "request": stored_req, "response": stored_resp}
        )

    def save(self, directory: str, meta: dict | None = None) -> None:
        path = Path(directory)
        raw_meta = dict(meta or self.meta)
        if not self.raw_evidence and self.redactor.enabled:
            for k in ("spec_source", "base_url"):
                if isinstance(raw_meta.get(k), str):
                    raw_meta[k] = self.redactor.redact_url(raw_meta[k])
        payload = {"meta": raw_meta, "interactions": self._interactions}
        write_private_text(
            path / "cassette.json",
            json.dumps(payload, indent=2, ensure_ascii=False),
            restrict_permissions=self.raw_evidence,
        )

    @classmethod
    def load(cls, directory: str) -> Cassette:
        data = json.loads((Path(directory) / "cassette.json").read_text(encoding="utf-8"))
        cassette = cls(mode="replay", meta=data.get("meta", {}))
        for interaction in data.get("interactions", []):
            cassette._store.setdefault(interaction["key"], []).append(interaction["response"])
        return cassette

    @staticmethod
    def read_meta(directory: str) -> dict:
        data = json.loads((Path(directory) / "cassette.json").read_text(encoding="utf-8"))
        return data.get("meta", {})


# --------------------------------------------------------------------------- #
# The engine
# --------------------------------------------------------------------------- #
class HttpEngine:
    """Shared async HTTP client with scope enforcement, rate limit, concurrency cap, retries."""

    def __init__(
        self,
        *,
        max_concurrency: int = 10,
        rate_limit_per_s: float = 20.0,
        timeout_s: float = 15.0,
        retries: int = 2,
        default_headers: dict[str, str] | None = None,
        follow_redirects: bool = False,
        cassette: Cassette | None = None,
        scope_guard: ScopeGuard | None = None,
        confirm_authorized: bool = False,
        redactor: Redactor | None = None,
        raw_evidence: bool = False,
    ) -> None:
        self._scope_guard = scope_guard or ScopeGuard()
        self._confirm_authorized = confirm_authorized
        self._redactor = Redactor.noop() if raw_evidence else (redactor or Redactor())
        self._follow_redirects = follow_redirects

        async def _guard_redirect_hook(response: httpx.Response) -> None:
            if self._follow_redirects and response.is_redirect:
                location = response.headers.get("location", "")
                self._scope_guard.check_redirect(
                    str(response.request.url),
                    location,
                    confirm_authorized=self._confirm_authorized,
                )

        self._client = httpx.AsyncClient(
            timeout=timeout_s,
            follow_redirects=follow_redirects,
            event_hooks={"response": [_guard_redirect_hook]} if follow_redirects else None,
        )
        self._sem = asyncio.Semaphore(max_concurrency)
        self._rl = _RateLimiter(rate_limit_per_s)
        self._retries = retries
        self._default_headers = dict(default_headers or {})
        self._cassette = cassette
        self.requests_sent = 0

    async def __aenter__(self) -> Self:
        return self

    async def __aexit__(self, *_exc: object) -> None:
        await self.aclose()

    async def aclose(self) -> None:
        await self._client.aclose()

    async def send(
        self,
        method: str,
        url: str,
        *,
        headers: dict[str, str] | None = None,
        params: dict[str, str] | None = None,
        body: str | None = None,
        json_body: Any | None = None,
    ) -> HttpExchange:
        """Send one request with transport scope enforcement, rate limit, concurrency cap, retries."""
        self._scope_guard.check(url, confirm_authorized=self._confirm_authorized)

        req_headers = {**self._default_headers, **(headers or {})}
        if json_body is not None:
            if body is not None:
                raise ValueError("Pass either body or json_body, not both.")
            body = json.dumps(json_body)
            req_headers.setdefault("Content-Type", "application/json")
        content = body.encode() if body is not None else None

        def _build() -> httpx.Request:
            try:
                built = self._client.build_request(
                    method.upper(),
                    url,
                    headers=req_headers,
                    params=params or None,
                    content=content,
                )
            except (httpx.InvalidURL, ValueError) as exc:
                raise ScopeError(f"Malformed request URL {url!r}: {exc}") from exc
            self._scope_guard.check(str(built.url), confirm_authorized=self._confirm_authorized)
            return built

        initial_request = _build()

        # Replay: return the recorded response, no network (a miss raises).
        if self._cassette is not None and self._cassette.mode == "replay":
            stored = self._cassette.lookup(_cassette_key(initial_request, body))
            resp = _response_from_stored(initial_request, stored)
            self.requests_sent += 1
            return HttpExchange(
                response=resp,
                evidence=_build_evidence(
                    method,
                    str(initial_request.url),
                    req_headers,
                    body,
                    resp,
                    redactor=self._redactor,
                ),
            )

        key = _cassette_key(initial_request, body)
        last_exc: Exception | None = None

        for attempt in range(self._retries + 1):
            async with self._sem:
                await self._rl.wait()
                self.requests_sent += 1
                try:
                    resp = await self._client.send(_build())
                except (httpx.TransportError, httpx.TimeoutException) as exc:
                    last_exc = exc
                else:
                    if self._cassette is not None and self._cassette.mode == "record":
                        self._cassette.record(
                            key,
                            {"method": method.upper(), "url": str(resp.request.url), "body": body},
                            {
                                "status": resp.status_code,
                                "headers": dict(resp.headers),
                                "body": resp.text,
                            },
                        )
                    return HttpExchange(
                        response=resp,
                        evidence=_build_evidence(
                            method,
                            str(resp.request.url),
                            req_headers,
                            body,
                            resp,
                            redactor=self._redactor,
                        ),
                    )
            await asyncio.sleep(0.25 * (2**attempt))  # backoff between retries

        assert last_exc is not None
        raise last_exc

    async def probe(
        self,
        endpoint: Endpoint,
        base_url: str,
        *,
        values: dict[str, Any] | None = None,
        headers: dict[str, str] | None = None,
    ) -> HttpExchange:
        """Send a baseline request built from an Endpoint (path params filled)."""
        method, url, req_headers, query, body_text = build_request(
            endpoint, base_url, values, headers
        )
        return await self.send(method, url, headers=req_headers, params=query, body=body_text)
