"""Disposable local vulnerable+secure OpenAPI server for isolated integration testing (Phase 5).

Runs using only the Python standard library inside an existing local container
(`python:3-alpine`) or local loopback process (`127.0.0.1`). Intentionally
implements authorized local-lab vulnerabilities alongside negative controls so
`doppel` can be validated end-to-end over real HTTP/1.1 sockets without touching
any third-party target or pulling external Docker images.
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import hmac
import json
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, unquote, urlsplit

_JWT_SECRET = b"secret"  # intentional weak lab secret in jwt_secrets.txt


def _b64u_enc(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _b64u_dec(text: str) -> bytes:
    pad = "=" * ((4 - len(text) % 4) % 4)
    return base64.urlsafe_b64decode(text + pad)


def _issue_jwt(username: str) -> str:
    header = _b64u_enc(json.dumps({"alg": "HS256", "typ": "JWT"}, separators=(",", ":")).encode())
    payload = _b64u_enc(
        json.dumps({"sub": username, "iat": 1700000000}, separators=(",", ":")).encode()
    )
    msg = f"{header}.{payload}".encode("ascii")
    sig = _b64u_enc(hmac.new(_JWT_SECRET, msg, hashlib.sha256).digest())
    return f"{header}.{payload}.{sig}"


def _verify_jwt(token: str) -> str | None:
    parts = token.split(".")
    if len(parts) != 3:
        return None
    msg = f"{parts[0]}.{parts[1]}".encode("ascii")
    expected = _b64u_enc(hmac.new(_JWT_SECRET, msg, hashlib.sha256).digest())
    if not hmac.compare_digest(parts[2], expected):
        return None
    try:
        claims = json.loads(_b64u_dec(parts[1]).decode("utf-8"))
    except (ValueError, UnicodeDecodeError):
        return None
    sub = claims.get("sub")
    return str(sub) if isinstance(sub, str) and sub else None


def build_openapi_spec() -> dict[str, object]:
    return {
        "openapi": "3.0.0",
        "info": {"title": "DoppelLocalIntegrationLab", "version": "1.0.0"},
        "components": {"securitySchemes": {"bearerAuth": {"type": "http", "scheme": "bearer"}}},
        "paths": {
            "/": {"get": {"responses": {"200": {"description": "ok"}}}},
            "/users/v1/register": {
                "post": {
                    "requestBody": {
                        "content": {
                            "application/json": {
                                "schema": {
                                    "type": "object",
                                    "properties": {
                                        "username": {"type": "string"},
                                        "password": {"type": "string"},
                                    },
                                }
                            }
                        }
                    },
                    "responses": {"200": {"description": "registered"}},
                }
            },
            "/users/v1/login": {
                "post": {
                    "requestBody": {
                        "content": {
                            "application/json": {
                                "schema": {
                                    "type": "object",
                                    "properties": {
                                        "username": {"type": "string"},
                                        "password": {"type": "string"},
                                    },
                                }
                            }
                        }
                    },
                    "responses": {"200": {"description": "logged in"}},
                }
            },
            "/books": {
                "get": {"security": [{"bearerAuth": []}], "responses": {"200": {"description": "list"}}},
                "post": {
                    "security": [{"bearerAuth": []}],
                    "requestBody": {
                        "content": {
                            "application/json": {
                                "schema": {
                                    "type": "object",
                                    "properties": {
                                        "book_id": {"type": "string"},
                                        "title": {"type": "string"},
                                        "secret": {"type": "string"},
                                    },
                                }
                            }
                        }
                    },
                    "responses": {"200": {"description": "created"}},
                },
            },
            "/books/{book_id}": {
                "get": {
                    "security": [{"bearerAuth": []}],
                    "parameters": [
                        {"name": "book_id", "in": "path", "required": True, "schema": {"type": "string"}}
                    ],
                    "responses": {"200": {"description": "book detail"}},
                }
            },
            "/vaults": {
                "get": {"security": [{"bearerAuth": []}], "responses": {"200": {"description": "vault list"}}}
            },
            "/vaults/{vault_id}": {
                "get": {
                    "security": [{"bearerAuth": []}],
                    "parameters": [
                        {"name": "vault_id", "in": "path", "required": True, "schema": {"type": "string"}}
                    ],
                    "responses": {"200": {"description": "vault detail"}},
                }
            },
            "/admin/debug": {"get": {"responses": {"200": {"description": "debug dump"}}}},
            "/search": {
                "get": {
                    "parameters": [
                        {"name": "q", "in": "query", "required": True, "schema": {"type": "string"}}
                    ],
                    "responses": {"200": {"description": "search"}},
                }
            },
            "/users/profile": {
                "put": {
                    "security": [{"bearerAuth": []}],
                    "requestBody": {
                        "content": {
                            "application/json": {
                                "schema": {
                                    "type": "object",
                                    "properties": {"display_name": {"type": "string"}},
                                }
                            }
                        }
                    },
                    "responses": {"200": {"description": "updated"}},
                }
            },
        },
    }


LOCAL_LAB_GROUND_TRUTH = {
    "targets": {"container_lab": {"base_url_contains": "127.0.0.1"}},
    "vulns": [
        {
            "id": "cl-jwt-weak",
            "target": "container_lab",
            "title": "Weak HS256 JWT secret",
            "owasp_id": "API2:2023",
            "vuln_class": "broken_auth",
            "detectable": True,
            "match": {"scanner": "jwt"},
        },
        {
            "id": "cl-bola-books",
            "target": "container_lab",
            "title": "BOLA on /books/{book_id}",
            "owasp_id": "API1:2023",
            "vuln_class": "bola",
            "detectable": True,
            "match": {"scanner": "bola", "path": "/books/{book_id}"},
        },
        {
            "id": "cl-bfla-debug",
            "target": "container_lab",
            "title": "BFLA on /admin/debug",
            "owasp_id": "API5:2023",
            "vuln_class": "bfla",
            "detectable": True,
            "match": {"scanner": "bfla", "path": "/admin/debug"},
        },
        {
            "id": "cl-sqli-search",
            "target": "container_lab",
            "title": "SQLi on /search",
            "owasp_id": "API8:2023",
            "vuln_class": "injection",
            "detectable": True,
            "match": {"scanner": "injection", "path": "/search", "id_contains": "sqli"},
        },
        {
            "id": "cl-misconfig-headers",
            "target": "container_lab",
            "title": "Missing security headers",
            "owasp_id": "API8:2023",
            "vuln_class": "misconfig",
            "detectable": True,
            "match": {"scanner": "misconfig", "id_contains": "missing-security-headers"},
        },
        {
            "id": "cl-misconfig-version",
            "target": "container_lab",
            "title": "Server version disclosure",
            "owasp_id": "API8:2023",
            "vuln_class": "misconfig",
            "detectable": True,
            "match": {"scanner": "misconfig", "id_contains": "version-disclosure"},
        },
        {
            "id": "cl-rate-limit",
            "target": "container_lab",
            "title": "No rate limiting on /",
            "owasp_id": "API4:2023",
            "vuln_class": "rate_limit",
            "detectable": True,
            "match": {"scanner": "rate_limit"},
        },
        {
            "id": "cl-mass-assignment",
            "target": "container_lab",
            "title": "Mass assignment on PUT /users/profile (unsupported blindspot)",
            "owasp_id": "API3:2023",
            "vuln_class": "mass_assignment",
            "detectable": False,
        },
    ],
}


class LabState:
    def __init__(self) -> None:
        self.lock = threading.Lock()
        self.users: dict[str, str] = {}
        self.books: dict[str, dict[str, str]] = {}
        self.vaults: dict[str, dict[str, str]] = {}
        self.spec = build_openapi_spec()


def _make_handler(state: LabState):
    class Handler(BaseHTTPRequestHandler):
        server_version = "LocalLab/1.0"
        sys_version = ""

        def log_message(self, format: str, *args) -> None:
            return

        def _send_json(self, status: int, data: object) -> None:
            body = json.dumps(data).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def _read_json(self) -> dict:
            length = int(self.headers.get("Content-Length", "0") or 0)
            if length <= 0:
                return {}
            raw = self.rfile.read(length)
            try:
                val = json.loads(raw.decode("utf-8"))
                return val if isinstance(val, dict) else {}
            except (ValueError, UnicodeDecodeError):
                return {}

        def _caller(self) -> str | None:
            auth = self.headers.get("Authorization", "")
            if not auth.startswith("Bearer "):
                return None
            return _verify_jwt(auth.split(" ", 1)[1].strip())

        def do_GET(self) -> None:
            parsed = urlsplit(self.path)
            path = parsed.path
            if path == "/openapi.json":
                self._send_json(200, state.spec)
                return
            if path == "/":
                self._send_json(200, {"service": "doppel-local-lab", "status": "ok"})
                return
            if path == "/admin/debug":
                self._send_json(200, {"debug": True, "credential_dump": "lab-only-marker"})
                return
            if path == "/search":
                qs = parse_qs(parsed.query)
                q = unquote((qs.get("q") or [""])[0])
                if "'" in q:
                    body = b"sqlite3.OperationalError: unrecognized token"
                    self.send_response(500)
                    self.send_header("Content-Type", "text/html")
                    self.send_header("Content-Length", str(len(body)))
                    self.end_headers()
                    self.wfile.write(body)
                    return
                self._send_json(200, {"results": []})
                return

            caller = self._caller()
            if caller is None:
                self._send_json(401, {"error": "unauthorized"})
                return

            if path == "/books":
                with state.lock:
                    items = [v for v in state.books.values() if v["owner"] == caller]
                self._send_json(200, {"items": items})
                return

            if path.startswith("/books/"):
                book_id = path.split("/books/", 1)[1]
                with state.lock:
                    rec = state.books.get(book_id)
                if rec is None:
                    self._send_json(404, {"error": "not found"})
                    return
                # Intentional BOLA: fails to verify caller == rec["owner"]
                self._send_json(200, rec)
                return

            if path == "/vaults":
                with state.lock:
                    items = [v for v in state.vaults.values() if v["owner"] == caller]
                self._send_json(200, {"items": items})
                return

            if path.startswith("/vaults/"):
                vault_id = path.split("/vaults/", 1)[1]
                with state.lock:
                    rec = state.vaults.get(vault_id)
                if rec is None:
                    self._send_json(404, {"error": "not found"})
                    return
                # Strict ownership check (negative control)
                if rec["owner"] != caller:
                    self._send_json(403, {"error": "forbidden"})
                    return
                self._send_json(200, rec)
                return

            self._send_json(404, {"error": "not found"})

        def do_POST(self) -> None:
            path = urlsplit(self.path).path
            payload = self._read_json()

            if path in ("/users/v1/register", "/users/register"):
                uname = str(payload.get("username") or "").strip()
                pw = str(payload.get("password") or "")
                if not uname or not pw:
                    self._send_json(400, {"error": "missing credentials"})
                    return
                with state.lock:
                    state.users.setdefault(uname, pw)
                    bid = f"book-{uname}"
                    vid = f"vault-{uname}"
                    state.books.setdefault(
                        bid,
                        {
                            "book_id": bid,
                            "owner": uname,
                            "title": f"{uname}-book",
                            "secret": f"private-book-{uname}",
                        },
                    )
                    state.vaults.setdefault(
                        vid,
                        {
                            "vault_id": vid,
                            "owner": uname,
                            "secret": f"private-vault-{uname}",
                        },
                    )
                self._send_json(200, {"status": "ok", "username": uname})
                return

            if path in ("/users/v1/login", "/users/login"):
                uname = str(payload.get("username") or "").strip()
                pw = str(payload.get("password") or "")
                with state.lock:
                    ok = uname in state.users and state.users[uname] == pw
                if not ok:
                    self._send_json(401, {"error": "invalid credentials"})
                    return
                self._send_json(200, {"auth_token": _issue_jwt(uname)})
                return

            if path == "/books":
                caller = self._caller()
                if caller is None:
                    self._send_json(401, {"error": "unauthorized"})
                    return
                bid = str(payload.get("book_id") or f"book-{caller}-new")
                rec = {
                    "book_id": bid,
                    "owner": caller,
                    "title": str(payload.get("title") or "Untitled"),
                    "secret": str(payload.get("secret") or f"secret-{caller}"),
                }
                with state.lock:
                    state.books[bid] = rec
                self._send_json(200, rec)
                return

            self._send_json(404, {"error": "not found"})

        def do_PUT(self) -> None:
            path = urlsplit(self.path).path
            if path == "/users/profile":
                caller = self._caller()
                if caller is None:
                    self._send_json(401, {"error": "unauthorized"})
                    return
                payload = self._read_json()
                self._send_json(200, {"username": caller, **payload})
                return
            self._send_json(404, {"error": "not found"})

    return Handler


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Run disposable local OpenAPI lab server.")
    parser.add_argument("--bind", default="127.0.0.1", help="Bind address (default: 127.0.0.1)")
    parser.add_argument("--port", type=int, default=5555, help="Port to listen on")
    ns = parser.parse_args(argv)

    server = ThreadingHTTPServer((ns.bind, ns.port), _make_handler(LabState()))
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
    return 0


if __name__ == "__main__":
    sys.exit(main())
