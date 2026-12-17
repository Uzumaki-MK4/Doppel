"""Ollama client with schema-enforced structured output (BRAIN.md D13).

Every call uses Ollama's ``format`` = a Pydantic JSON schema and validates the
untrusted reply with ``model_validate_json()`` — never regex (invariant 2). The
seed is pinned from config (invariant 3) and qwen3 "thinking" is disabled. On a
validation failure or transient timeout the call retries up to ``max_retries``
times, bumping the seed each attempt; timeouts, missing models, connection
errors, and exhausted retries all return an *inconclusive* `StructuredResult`
rather than raising. Every call is logged to ``logs/llm/`` with default privacy
redaction (or restrictive `0600` permissions when raw evidence is opt-in).
"""

from __future__ import annotations

import asyncio
import json
import logging
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Literal

import httpx
import ollama
from pydantic import BaseModel, ValidationError

from doppel.core.privacy import Redactor, write_private_text
from doppel.core.scope import ScopeError, ScopeGuard

FailureStatus = Literal[
    "ok",
    "invalid_output",
    "timeout",
    "missing_model",
    "unavailable",
    "error",
]


@dataclass
class StructuredResult:
    """Outcome of one structured LLM call."""

    ok: bool
    value: BaseModel | None
    model: str
    seed: int
    temperature: float
    prompt: str
    raw_response: str
    attempts: int
    error: str | None = None
    status: FailureStatus = "ok"

    @property
    def inconclusive(self) -> bool:
        return not self.ok


def _content_of(response: Any) -> str:
    message = getattr(response, "message", None)
    if message is not None:
        return getattr(message, "content", "") or ""
    try:
        return response["message"]["content"] or ""
    except (AttributeError, KeyError, IndexError, TypeError):
        return ""


def _render(messages: list[dict]) -> str:
    return "\n".join(f"[{m.get('role')}] {m.get('content')}" for m in messages)


def _validate_ollama_host(host: str) -> str:
    try:
        parsed = ScopeGuard._validate_url(host)
        port = parsed.port
    except (ScopeError, ValueError) as exc:
        raise ValueError(f"Invalid Ollama host URL {host!r}: {exc}") from exc
    if parsed.scheme.lower() not in ("http", "https") or not parsed.hostname:
        raise ValueError(f"Invalid Ollama host URL: {host!r}")
    if port is not None and not (1 <= port <= 65535):
        raise ValueError(f"Invalid Ollama host port in {host!r}: {port}")
    return host


def _model_matches(requested: str, installed: str) -> bool:
    req = requested.strip().lower()
    inst = installed.strip().lower()
    if req == inst:
        return True
    if ":" not in req and inst == f"{req}:latest":
        return True
    return bool(":" not in inst and req == f"{inst}:latest")


def _extract_model_names(list_response: Any) -> list[str] | None:
    models = getattr(list_response, "models", None)
    if models is None and isinstance(list_response, dict):
        models = list_response.get("models")
    if models is None:
        return None
    names: list[str] = []
    for item in models:
        name = getattr(item, "model", None) or getattr(item, "name", None)
        if name is None and isinstance(item, dict):
            name = item.get("model") or item.get("name")
        if isinstance(name, str) and name:
            names.append(name)
    return names


class OllamaClient:
    """Schema-constrained, seed-pinned, privacy-logged Ollama wrapper."""

    def __init__(
        self,
        *,
        model: str,
        host: str = "http://127.0.0.1:11434",
        seed: int = 42,
        max_retries: int = 2,
        timeout_s: float = 120.0,
        log_dir: str = "logs/llm",
        client: Any | None = None,
        redactor: Redactor | None = None,
        raw_evidence: bool = False,
    ) -> None:
        _validate_ollama_host(host)
        self._model = model
        self._seed = seed
        self._max_retries = max_retries
        self._timeout_s = timeout_s
        self._log_dir = Path(log_dir)
        self._raw_evidence = raw_evidence
        self._redactor = Redactor.noop() if raw_evidence else (redactor or Redactor())
        self._client = (
            client if client is not None else ollama.AsyncClient(host=host, timeout=timeout_s)
        )
        self._counter = 0

    @classmethod
    def from_settings(cls, settings, **overrides) -> OllamaClient:
        """Build a client from Settings (model/host/seed/timeout/privacy), with optional overrides."""
        raw_ev = bool(overrides.pop("raw_evidence", settings.privacy.raw_evidence))
        redactor = overrides.pop(
            "redactor", Redactor.from_settings(settings, raw_evidence=raw_ev)
        )
        timeout_s = overrides.pop("timeout_s", getattr(settings, "ollama_timeout_s", 120.0))
        return cls(
            model=settings.model,
            host=settings.ollama_host,
            seed=settings.seed,
            timeout_s=timeout_s,
            redactor=redactor,
            raw_evidence=raw_ev,
            **overrides,
        )

    async def available(self) -> bool:
        """True if Ollama is reachable and the configured model is installed."""
        try:
            listing = await asyncio.wait_for(
                self._client.list(), timeout=min(self._timeout_s, 10.0)
            )
        except Exception:  # noqa: BLE001 — health probe (incl. transport/respx mocks) must never raise
            return False
        names = _extract_model_names(listing)
        if names is None:
            return True
        return any(_model_matches(self._model, name) for name in names)

    async def structured(
        self,
        response_model: type[BaseModel],
        *,
        prompt: str | None = None,
        messages: list[dict] | None = None,
        system: str | None = None,
        temperature: float = 0.0,
        label: str = "call",
    ) -> StructuredResult:
        """Return a validated `response_model`, retrying on invalid output/timeouts."""
        msgs = self._build_messages(prompt, messages, system)
        schema = response_model.model_json_schema()
        raw = ""
        error: str | None = None
        status: FailureStatus = "invalid_output"
        attempts = 0
        last_seed = self._seed

        for attempt in range(self._max_retries + 1):
            attempts = attempt + 1
            seed = self._seed + attempt  # bump so retries differ yet stay reproducible
            last_seed = seed
            try:
                response = await asyncio.wait_for(
                    self._client.chat(
                        model=self._model,
                        messages=msgs,
                        format=schema,
                        think=False,
                        options={"temperature": temperature, "seed": seed},
                    ),
                    timeout=self._timeout_s,
                )
            except (TimeoutError, httpx.TimeoutException) as exc:
                status = "timeout"
                error = f"LLM call timed out after {self._timeout_s}s: {exc}"
                continue
            except ollama.ResponseError as exc:
                msg = str(exc)
                if getattr(exc, "status_code", None) == 404 or "not found" in msg.lower():
                    status = "missing_model"
                    error = msg
                    break
                status = "error"
                error = msg
                continue
            except (ConnectionError, OSError, httpx.HTTPError) as exc:
                status = "unavailable"
                error = str(exc)
                break
            except (RuntimeError, ValueError) as exc:
                status = "error"
                error = str(exc)
                continue

            raw = _content_of(response)
            if not isinstance(raw, str) or not raw.strip():
                status = "invalid_output"
                error = "Model returned an empty response."
                continue
            try:
                value = response_model.model_validate_json(raw)
            except (ValidationError, ValueError) as exc:
                status = "invalid_output"
                error = str(exc)
                continue

            result = StructuredResult(
                ok=True,
                value=value,
                model=self._model,
                seed=seed,
                temperature=temperature,
                prompt=_render(msgs),
                raw_response=raw,
                attempts=attempts,
                status="ok",
            )
            self._log(label, result)
            return result

        result = StructuredResult(
            ok=False,
            value=None,
            model=self._model,
            seed=last_seed,
            temperature=temperature,
            prompt=_render(msgs),
            raw_response=raw,
            attempts=attempts,
            error=error,
            status=status,
        )
        self._log(label, result)
        return result

    @staticmethod
    def _build_messages(prompt, messages, system) -> list[dict]:
        if messages is not None:
            return list(messages)
        built: list[dict] = []
        if system:
            built.append({"role": "system", "content": system})
        built.append({"role": "user", "content": prompt or ""})
        return built

    def _log(self, label: str, result: StructuredResult) -> None:
        try:
            self._counter += 1
            path = self._log_dir / f"{self._counter:04d}-{label}.json"
            prompt_text = (
                result.prompt if self._raw_evidence else self._redactor.redact_text(result.prompt)
            )
            raw_resp_text = (
                result.raw_response
                if self._raw_evidence
                else self._redactor.redact_text(result.raw_response)
            )
            err_text = (
                result.error
                if (self._raw_evidence or result.error is None)
                else self._redactor.redact_text(result.error)
            )
            payload = json.dumps(
                {
                    "ts": datetime.now(UTC).isoformat(),
                    "label": label,
                    "model": result.model,
                    "seed": result.seed,
                    "temperature": result.temperature,
                    "ok": result.ok,
                    "status": result.status,
                    "attempts": result.attempts,
                    "prompt": prompt_text,
                    "raw_response": raw_resp_text,
                    "error": err_text,
                },
                indent=2,
                ensure_ascii=False,
            )
            write_private_text(path, payload, restrict_permissions=True)
        except (OSError, TypeError, ValueError) as exc:
            logging.getLogger(__name__).debug("Skipped LLM trace write (%s)", type(exc).__name__)
