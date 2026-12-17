"""Offline scope safety regression tests (Phase 2)."""

import asyncio

import pytest
import respx
from httpx import Response

from doppel.core.http_engine import HttpEngine
from doppel.core.models import Endpoint
from doppel.core.scope import ScopeError, ScopeGuard
from doppel.core.spec_parser import load_spec


@pytest.mark.parametrize(
    "url",
    [
        "http://evil.example/api",
        "https://8.8.8.8/dns-query",
        "http://169.254.169.254/latest/meta-data/",
        "http://0.0.0.0:5000/",
        "ftp://localhost/openapi.json",
        "file:///etc/passwd",
        "gopher://127.0.0.1:6379/_INFO",
        "javascript:alert(1)",
        "http://localhost@evil.example/x",
        "http://user:pass@localhost:5000/x",
        "http://localhost\\@evil.example/x",
        "http://localhost:99999/x",
        "http://localhost:0/x",
        "http://localhost:abc/x",
        "http://[::1/x",
        "http://localhost:5000/\r\nInjected: yes",
        " http://localhost:5000/x",
        "",
    ],
)
def test_scope_guard_blocks_disallowed_and_malformed_urls(url):
    guard = ScopeGuard()
    with pytest.raises(ScopeError):
        guard.check(url, confirm_authorized=True)


def test_scope_guard_port_and_hostport_allowlist():
    guard = ScopeGuard(allowlist=["localhost:5000", "[::1]:8443"], allowed_ports=[5000, 8443])
    assert guard.check("http://localhost:5000/health") == "localhost"
    assert guard.check("https://[::1]:8443/api") == "::1"
    with pytest.raises(ScopeError):
        guard.check("http://localhost:8080/health")
    with pytest.raises(ScopeError):
        guard.check("http://localhost/health")  # default port 80 != 5000


def test_scope_guard_redirect_checks():
    guard = ScopeGuard(allowlist=["localhost", "api.example.test"])
    # Same-host relative redirect allowed.
    assert (
        guard.check_redirect("https://api.example.test/v1", "/v2", confirm_authorized=True)
        == "https://api.example.test/v2"
    )
    # Cross-host redirect conservatively refused even if destination is allowlisted.
    with pytest.raises(ScopeError):
        guard.check_redirect("http://localhost:5000/a", "http://127.0.0.1:5000/b")
    # Out-of-scope redirect refused.
    with pytest.raises(ScopeError):
        guard.check_redirect("http://localhost:5000/a", "http://169.254.169.254/latest")
    # HTTPS -> HTTP downgrade refused.
    with pytest.raises(ScopeError):
        guard.check_redirect(
            "https://api.example.test/v1", "http://api.example.test/v2", confirm_authorized=True
        )
    # Malformed redirect refused.
    with pytest.raises(ScopeError):
        guard.check_redirect("http://localhost:5000/a", "http://localhost:5000/b\r\n")


def test_http_engine_enforces_scope_at_transport_boundary():
    async def run_direct():
        async with HttpEngine(rate_limit_per_s=0) as engine:
            await engine.send("GET", "http://evil.example/secret")

    with pytest.raises(ScopeError):
        asyncio.run(run_direct())

    # Crafted OpenAPI path that injects '@evil.example' into netloc is blocked before transport.
    crafted_ep = Endpoint(
        path="@evil.example/steal", method="GET", parameters=[], request_body_schema=None, security=[]
    )

    async def run_crafted():
        async with HttpEngine(rate_limit_per_s=0) as engine:
            await engine.probe(crafted_ep, "http://localhost:5000")

    with pytest.raises(ScopeError):
        asyncio.run(run_crafted())


@respx.mock
def test_http_engine_does_not_follow_redirects_by_default_and_blocks_unsafe_redirect_when_enabled():
    respx.get("http://localhost:5000/redir").mock(
        return_value=Response(302, headers={"Location": "http://169.254.169.254/latest"})
    )
    evil = respx.get("http://169.254.169.254/latest").mock(return_value=Response(200, text="nope"))

    async def run_default():
        async with HttpEngine(rate_limit_per_s=0) as engine:
            return await engine.send("GET", "http://localhost:5000/redir")

    ex = asyncio.run(run_default())
    assert ex.status == 302
    assert not evil.called

    async def run_follow():
        async with HttpEngine(rate_limit_per_s=0, follow_redirects=True) as engine:
            return await engine.send("GET", "http://localhost:5000/redir")

    with pytest.raises(ScopeError):
        asyncio.run(run_follow())
    assert not evil.called


@respx.mock
def test_load_spec_refuses_redirects_and_disallowed_schemes():
    respx.get("http://localhost:5000/openapi.json").mock(
        return_value=Response(302, headers={"Location": "http://localhost:5000/other.json"})
    )
    with pytest.raises(ScopeError):
        asyncio.run(load_spec("http://localhost:5000/openapi.json"))
    with pytest.raises(ScopeError):
        asyncio.run(load_spec("ftp://localhost:5000/openapi.json"))


def test_hostname_normalization_ollama_host_and_dashboard_read_only_isolation():
    import ast
    from pathlib import Path

    from doppel.ai.client import OllamaClient

    guard = ScopeGuard(["[::1]:8000", "localhost"])
    assert guard.check("http://LOCALHOST./api") == "localhost"
    assert guard.check("http://[::1]:8000/v1") == "::1"

    for bad_host in (
        "http://user:pw@127.0.0.1:11434",
        "file:///tmp/ollama.sock",
        "http://127.0.0.1:99999",
        "http://127.0.0.1:11434\n",
    ):
        with pytest.raises(ValueError):
            OllamaClient(model="qwen3:8b", host=bad_host)

    dash_path = Path(__file__).resolve().parent.parent / "dashboard.py"
    tree = ast.parse(dash_path.read_text(encoding="utf-8"))
    imported: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            imported.update(alias.name for alias in node.names)
        elif isinstance(node, ast.ImportFrom) and node.module:
            imported.add(node.module)
    for forbidden in ("doppel.runner", "doppel.core.http_engine", "doppel.ai", "httpx", "ollama"):
        assert not any(mod == forbidden or mod.startswith(f"{forbidden}.") for mod in imported)
