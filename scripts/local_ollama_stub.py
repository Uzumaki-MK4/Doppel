"""Loopback Ollama HTTP wire-protocol responder for offline integration testing (Phase 5).

Implements `/api/tags` and `/api/chat` over real loopback TCP HTTP sockets so
`OllamaClient`'s live `httpx`/`ollama.AsyncClient` HTTP transport can be exercised
across `ok`, `missing_model` (HTTP 404), `invalid_output`, and `timeout` modes
without downloading external multi-gigabyte models.
"""

from __future__ import annotations

import json
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Self


class OllamaStubServer:
    """In-process loopback HTTP server emulating Ollama REST endpoints."""

    def __init__(self, *, mode: str = "ok", model: str = "qwen3:8b", delay_s: float = 0.0) -> None:
        self.mode = mode
        self.model = model
        self.delay_s = delay_s
        self.calls: list[str] = []
        self._server: ThreadingHTTPServer | None = None
        self._thread: threading.Thread | None = None

    @property
    def url(self) -> str:
        if self._server is None:
            raise RuntimeError("Server is not started")
        host, port = self._server.server_address[:2]
        return f"http://{host}:{port}"

    def __enter__(self) -> Self:
        parent = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, format: str, *args) -> None:
                return

            def _send(self, status: int, body_obj: dict) -> None:
                raw = json.dumps(body_obj).encode("utf-8")
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                try:
                    self.wfile.write(raw)
                except (BrokenPipeError, ConnectionResetError):
                    return

            def do_GET(self) -> None:
                parent.calls.append(f"GET {self.path}")
                if self.path.startswith("/api/tags"):
                    models = [] if parent.mode == "missing_model" else [{"model": parent.model, "name": parent.model}]
                    self._send(200, {"models": models})
                    return
                self._send(404, {"error": "unknown endpoint"})

            def do_POST(self) -> None:
                length = int(self.headers.get("Content-Length", "0") or 0)
                if length > 0:
                    _ = self.rfile.read(length)
                parent.calls.append(f"POST {self.path}")
                if parent.delay_s > 0:
                    time.sleep(parent.delay_s)
                if parent.mode == "missing_model":
                    self._send(404, {"error": f"model '{parent.model}' not found"})
                    return
                if parent.mode == "invalid_output":
                    content = "NOT VALID JSON {["
                else:
                    content = json.dumps(
                        {
                            "is_leak": True,
                            "leaked_fields": ["book_id", "owner", "secret"],
                            "reasoning": "Cross-tenant book object exposed to User B.",
                        }
                    )
                self._send(
                    200,
                    {
                        "model": parent.model,
                        "message": {"role": "assistant", "content": content},
                        "done": True,
                    },
                )

        self._server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)
        self._thread.start()
        return self

    def __exit__(self, *args) -> None:
        if self._server is not None:
            self._server.shutdown()
            self._server.server_close()
            self._server = None
        if self._thread is not None:
            self._thread.join(timeout=2.0)
            self._thread = None
