"""Isolated, authorized local fixture evaluation with negative controls (Phase 4).

Evaluates Doppel's scanning, BOLA/BFLA, SSRF, and inconclusive handling against
an in-memory `respx`-mocked local API fixture (`http://localhost:5999`) and a
mocked `OllamaClient`. Zero external network calls are made.

This suite complements the historical v1.0 VAmPI/crAPI measurements without
replacing or conflating them.
"""

from __future__ import annotations

import asyncio
import html
import json
import sys
import tempfile
import types
from pathlib import Path
from urllib.parse import unquote

import respx
from httpx import Response

from doppel import __version__
from doppel.ai.client import OllamaClient
from doppel.ai.oracle import BolaOracle
from doppel.ai.prompts import PROMPTS_VERSION
from doppel.core.findings import finalize
from doppel.core.http_engine import HttpEngine
from doppel.core.identity import IdentityManager, UserCredentials
from doppel.core.models import ScanResult
from doppel.core.privacy import Redactor
from doppel.core.scope import ScopeGuard
from doppel.core.spec_parser import load_spec, parse_spec
from doppel.engines.bfla import find_bfla_findings
from doppel.runner import find_bola_assessments
from doppel.scanners.base import ScanContext, build_scanners
from doppel.scanners.jwt_attacks import forge_hs256
from doppel.settings import ScopeConfig, Settings

BASE = "http://localhost:5999"
JWT_SECRET = "secret"  # in wordlists/jwt_secrets.txt

LOCAL_FIXTURE_SPEC = {
    "openapi": "3.0.0",
    "info": {"title": "LocalAuthLab", "version": "1.0.0"},
    "components": {"securitySchemes": {"bearerAuth": {"type": "http", "scheme": "bearer"}}},
    "paths": {
        "/": {"get": {"responses": {"200": {"description": "ok"}}}},
        "/me": {"get": {"security": [{"bearerAuth": []}], "responses": {"200": {"description": "ok"}}}},
        "/users/register": {
            "post": {
                "requestBody": {
                    "content": {
                        "application/json": {
                            "schema": {
                                "type": "object",
                                "properties": {"username": {"type": "string"}, "password": {"type": "string"}},
                            }
                        }
                    }
                },
                "responses": {"200": {"description": "ok"}},
            }
        },
        "/users/login": {
            "post": {
                "requestBody": {
                    "content": {
                        "application/json": {
                            "schema": {
                                "type": "object",
                                "properties": {"username": {"type": "string"}, "password": {"type": "string"}},
                            }
                        }
                    }
                },
                "responses": {"200": {"description": "ok"}},
            }
        },
        # Positive BOLA: User B reads User A's note (200 OK).
        "/notes": {
            "get": {"security": [{"bearerAuth": []}], "responses": {"200": {"description": "list"}}},
            "post": {
                "security": [{"bearerAuth": []}],
                "requestBody": {
                    "content": {
                        "application/json": {
                            "schema": {
                                "type": "object",
                                "properties": {"note_id": {"type": "string"}, "secret": {"type": "string"}},
                            }
                        }
                    }
                },
                "responses": {"200": {"description": "created"}},
            },
        },
        "/notes/{note_id}": {
            "get": {
                "security": [{"bearerAuth": []}],
                "parameters": [{"name": "note_id", "in": "path", "required": True, "schema": {"type": "string"}}],
                "responses": {"200": {"description": "ok"}},
            }
        },
        # Negative BOLA control 1: properly enforces ownership -> 403 for User B.
        "/vaults": {
            "get": {"security": [{"bearerAuth": []}], "responses": {"200": {"description": "list"}}},
        },
        "/vaults/{vault_id}": {
            "get": {
                "security": [{"bearerAuth": []}],
                "parameters": [{"name": "vault_id", "in": "path", "required": True, "schema": {"type": "string"}}],
                "responses": {"200": {"description": "ok"}},
            }
        },
        # Inconclusive control: returns 500 on cross-access (gate -> inconclusive).
        "/flaky": {
            "get": {"security": [{"bearerAuth": []}], "responses": {"200": {"description": "list"}}},
        },
        "/flaky/{flaky_id}": {
            "get": {
                "security": [{"bearerAuth": []}],
                "parameters": [{"name": "flaky_id", "in": "path", "required": True, "schema": {"type": "string"}}],
                "responses": {"200": {"description": "ok"}},
            }
        },
        # Positive BFLA: debug endpoint accessible by low-priv user.
        "/admin/debug": {
            "get": {"security": [{"bearerAuth": []}], "responses": {"200": {"description": "ok"}}},
        },
        # Negative BFLA control: properly returns 403.
        "/admin/audit": {
            "get": {"security": [{"bearerAuth": []}], "responses": {"200": {"description": "ok"}}},
        },
        # Positive SQLi + Negative safe search control.
        "/search": {
            "get": {
                "parameters": [{"name": "q", "in": "query", "required": True, "schema": {"type": "string"}}],
                "responses": {"200": {"description": "ok"}},
            }
        },
        "/safe-search": {
            "get": {
                "parameters": [{"name": "q", "in": "query", "required": True, "schema": {"type": "string"}}],
                "responses": {"200": {"description": "ok"}},
            }
        },
        # Positive SSRF (local mocked fixture).
        "/fetch": {
            "get": {
                "parameters": [{"name": "url", "in": "query", "required": True, "schema": {"type": "string", "format": "uri"}}],
                "responses": {"200": {"description": "ok"}},
            }
        },
    },
}

LOCAL_FIXTURE_GROUND_TRUTH = {
    "targets": {"local_lab": {"base_url_contains": ":5999"}},
    "vulns": [
        {
            "id": "lab-bola-notes",
            "target": "local_lab",
            "title": "BOLA on /notes/{note_id}",
            "owasp_id": "API1:2023",
            "vuln_class": "bola",
            "detectable": True,
            "match": {"scanner": "bola", "path": "/notes/{note_id}"},
        },
        {
            "id": "lab-bfla-debug",
            "target": "local_lab",
            "title": "BFLA on /admin/debug",
            "owasp_id": "API5:2023",
            "vuln_class": "bfla",
            "detectable": True,
            "match": {"scanner": "bfla", "path": "/admin/debug"},
        },
        {
            "id": "lab-jwt-weak",
            "target": "local_lab",
            "title": "Weak HS256 JWT secret",
            "owasp_id": "API2:2023",
            "vuln_class": "broken_auth",
            "detectable": True,
            "match": {"scanner": "jwt"},
        },
        {
            "id": "lab-sqli-search",
            "target": "local_lab",
            "title": "SQLi on /search",
            "owasp_id": "API8:2023",
            "vuln_class": "injection",
            "detectable": True,
            "match": {"scanner": "injection", "path": "/search", "id_contains": "sqli"},
        },
        {
            "id": "lab-ssrf-fetch",
            "target": "local_lab",
            "title": "SSRF on /fetch",
            "owasp_id": "API7:2023",
            "vuln_class": "ssrf",
            "detectable": True,
            "match": {"scanner": "ssrf", "path": "/fetch"},
        },
        {
            "id": "lab-misconfig-headers",
            "target": "local_lab",
            "title": "Missing security headers",
            "owasp_id": "API8:2023",
            "vuln_class": "misconfig",
            "detectable": True,
            "match": {"scanner": "misconfig", "id_contains": "missing-security-headers"},
        },
        {
            "id": "lab-misconfig-version",
            "target": "local_lab",
            "title": "Version disclosure",
            "owasp_id": "API8:2023",
            "vuln_class": "misconfig",
            "detectable": True,
            "match": {"scanner": "misconfig", "id_contains": "version-disclosure"},
        },
        {
            "id": "lab-rate-limit",
            "target": "local_lab",
            "title": "No rate limiting on /",
            "owasp_id": "API4:2023",
            "vuln_class": "rate_limit",
            "detectable": True,
            "match": {"scanner": "rate_limit"},
        },
        {
            "id": "lab-mass-assignment-blindspot",
            "target": "local_lab",
            "title": "Mass assignment on /users/register (no detector)",
            "owasp_id": "API3:2023",
            "vuln_class": "mass_assignment",
            "detectable": False,
        },
    ],
}


class _MockOracleClient:
    async def list(self):
        return {"models": [{"model": "mock-oracle:latest"}]}

    async def chat(self, **kwargs):
        return types.SimpleNamespace(
            message=types.SimpleNamespace(
                content=json.dumps(
                    {
                        "is_leak": True,
                        "leaked_fields": ["note_id", "owner", "secret"],
                        "reasoning": "Mock oracle observed User A note fields returned to User B.",
                    }
                )
            )
        )


def run_local_fixture_eval() -> tuple[ScanResult, dict]:
    """Run Doppel against the isolated local fixture and return (ScanResult, metrics)."""
    from benchmark.run_eval import GroundTruth, evaluate

    gt = GroundTruth.model_validate(LOCAL_FIXTURE_GROUND_TRUTH)
    settings = Settings(model="mock-oracle:latest", http={"rate_limit_per_s": 0})
    notes_owners = {}

    def _who(request) -> str:
        auth = request.headers.get("authorization", "")
        if not auth.lower().startswith("bearer "):
            return ""
        tok = auth[7:]
        # Validate against known HS256 secret.
        import base64
        import hashlib
        import hmac

        try:
            h, p, s = tok.split(".")
            hdr = json.loads(base64.urlsafe_b64decode(h + "=" * (-len(h) % 4)))
            if hdr.get("alg") != "HS256":
                return ""
            sig = base64.urlsafe_b64encode(
                hmac.new(JWT_SECRET.encode(), f"{h}.{p}".encode(), hashlib.sha256).digest()
            ).rstrip(b"=").decode()
            if not hmac.compare_digest(s, sig):
                return ""
            payload = json.loads(base64.urlsafe_b64decode(p + "=" * (-len(p) % 4)))
            if payload.get("exp", 10**12) < 1700000000:
                return ""
            return payload.get("sub", "")
        except (ValueError, KeyError, UnicodeDecodeError):
            return ""

    with respx.mock(assert_all_mocked=True, assert_all_called=False) as router:
        router.get(f"{BASE}/openapi.json").mock(return_value=Response(200, json=LOCAL_FIXTURE_SPEC))
        router.post(f"{BASE}/users/register").mock(return_value=Response(200, json={"status": "ok"}))

        def login(request):
            body = json.loads(request.content.decode())
            tok = forge_hs256({"sub": body["username"], "iat": 1700000000, "exp": 2000000000}, JWT_SECRET)
            return Response(200, json={"auth_token": tok})

        router.post(f"{BASE}/users/login").mock(side_effect=login)
        router.get(f"{BASE}/").mock(return_value=Response(200, json={"ok": True}, headers={"server": "LocalLab/1.0"}))
        router.get(f"{BASE}/me").mock(
            side_effect=lambda req: Response(200, json={"user": _who(req)})
            if _who(req)
            else Response(401, json={"error": "unauth"})
        )

        def post_notes(request):
            who = _who(request)
            if not who:
                return Response(401, json={"error": "unauth"})
            body = json.loads(request.content.decode())
            notes_owners[body["note_id"]] = (who, body.get("secret", ""))
            return Response(200, json={"ok": True})

        def list_notes(request):
            who = _who(request)
            if not who:
                return Response(401, json={"error": "unauth"})
            return Response(200, json={"notes": [{"note_id": k, "owner": v[0]} for k, v in notes_owners.items()]})

        def get_note(request):
            who = _who(request)
            if not who:
                return Response(401, json={"error": "unauth"})
            nid = request.url.path.rsplit("/", 1)[-1]
            owner, secret = notes_owners.get(nid, ("unknown", "none"))
            # Deliberate BOLA: serves A's note to any authenticated caller.
            return Response(200, json={"note_id": nid, "owner": owner, "secret": secret})

        router.post(f"{BASE}/notes").mock(side_effect=post_notes)
        router.get(f"{BASE}/notes").mock(side_effect=list_notes)
        router.get(url__regex=rf"{BASE}/notes/.+").mock(side_effect=get_note)

        # Negative BOLA control: enforces ownership -> 403 for User B.
        def list_vaults(request):
            who = _who(request)
            if not who:
                return Response(401, json={"error": "unauth"})
            vid = "vault-A" if who == "apiguard_a" else "vault-B"
            return Response(200, json={"vaults": [{"vault_id": vid, "owner": who}]})

        def get_vault(request):
            who = _who(request)
            if not who:
                return Response(401, json={"error": "unauth"})
            vid = request.url.path.rsplit("/", 1)[-1]
            expected_owner = "apiguard_a" if vid == "vault-A" else "apiguard_b"
            if who != expected_owner:
                return Response(403, json={"error": "forbidden"})
            return Response(200, json={"vault_id": vid, "owner": expected_owner, "balance": "100"})

        router.get(f"{BASE}/vaults").mock(side_effect=list_vaults)
        router.get(url__regex=rf"{BASE}/vaults/.+").mock(side_effect=get_vault)

        # Inconclusive control: 500 when B accesses A's object.
        def list_flaky(request):
            who = _who(request)
            fid = "flaky-A" if who == "apiguard_a" else "flaky-B"
            return Response(200, json={"items": [{"flaky_id": fid, "owner": who}]})

        def get_flaky(request):
            who = _who(request)
            fid = request.url.path.rsplit("/", 1)[-1]
            if fid == "flaky-A" and who == "apiguard_b":
                return Response(500, json={"error": "upstream error"})
            return Response(200, json={"flaky_id": fid, "owner": who})

        router.get(f"{BASE}/flaky").mock(side_effect=list_flaky)
        router.get(url__regex=rf"{BASE}/flaky/.+").mock(side_effect=get_flaky)

        # BFLA positive + negative control.
        router.get(f"{BASE}/admin/debug").mock(
            return_value=Response(200, json={"debug": True, "credential_dump": "lab-fixture-marker"})
        )
        router.get(f"{BASE}/admin/audit").mock(return_value=Response(403, json={"error": "forbidden"}))

        # SQLi positive + negative control.
        def search(request):
            q = unquote(request.url.params.get("q", ""))
            if "'" in q:
                return Response(500, text="sqlite3.OperationalError: unrecognized token", headers={"content-type": "text/html"})
            return Response(200, json={"results": []})

        router.get(f"{BASE}/search").mock(side_effect=search)
        router.get(f"{BASE}/safe-search").mock(return_value=Response(200, json={"results": []}))

        # SSRF positive fixture.
        def fetch(request):
            target = unquote(request.url.params.get("url", ""))
            if "169.254.169.254" in target:
                return Response(200, text="ami-id: ami-0labfixture")
            return Response(200, json={"ok": True})

        router.get(f"{BASE}/fetch").mock(side_effect=fetch)

        async def _go() -> ScanResult:
            redactor = Redactor.from_settings(settings)
            guard = ScopeGuard.from_config(settings.scope)
            with tempfile.TemporaryDirectory() as tmpdir:
                async with HttpEngine(
                    rate_limit_per_s=0, scope_guard=guard, redactor=redactor
                ) as engine:
                    spec = await load_spec(f"{BASE}/openapi.json", engine=engine, scope_guard=guard)
                    endpoints = parse_spec(spec)
                    from doppel.core.identity import AuthFlow

                    flow = AuthFlow(register_path="/users/register", login_path="/users/login")
                    identity = IdentityManager(engine, BASE, flow=flow)
                    users = {
                        name: UserCredentials(**cfg.model_dump())
                        for name, cfg in settings.users.items()
                    }
                    sessions = await identity.setup(users)
                    redactor.add_literals(s.token for s in sessions.values() if s.token)

                    ctx = ScanContext(
                        engine=engine,
                        base_url=BASE,
                        settings=settings,
                        sessions=sessions,
                        payload_mode="static",
                    )
                    scanners = build_scanners(ctx)
                    findings = []
                    for ep in endpoints:
                        for sc in scanners:
                            findings.extend(await sc.run(ep))

                    findings.extend(await find_bfla_findings(engine, BASE, sessions, endpoints))
                    oracle_client = OllamaClient(
                        model=settings.model,
                        seed=settings.seed,
                        log_dir=tmpdir,
                        client=_MockOracleClient(),
                        redactor=redactor,
                    )
                    oracle = BolaOracle(oracle_client, temperature=settings.temperature_oracle)
                    bola_hits, inconclusive = await find_bola_assessments(
                        engine,
                        BASE,
                        sessions,
                        endpoints,
                        oracle,
                        settings.confidence_weights.model_dump(),
                    )
                    findings.extend(bola_hits)

                    raw_res = ScanResult(
                        target=BASE,
                        spec_url=f"{BASE}/openapi.json",
                        model=settings.model,
                        seed=settings.seed,
                        payload_mode="static",
                        doppel_version=__version__,
                        prompts_version=PROMPTS_VERSION,
                        provenance="local-fixture-mocked",
                        endpoints=endpoints,
                        findings=finalize(findings),
                        inconclusive_checks=inconclusive,
                        requests_sent=engine.requests_sent,
                    )
                    return redactor.redact_scan_result(raw_res)

        scan_result = asyncio.run(_go())

    metrics = evaluate("local_fixture", scan_result, gt)
    summary = {
        "arm": metrics.arm,
        "target": metrics.target,
        "provenance": metrics.provenance,
        "doppel_version": __version__,
        "prompts_version": PROMPTS_VERSION,
        "known": len(gt.for_target(metrics.target)),
        "detectable": sum(1 for v in gt.for_target(metrics.target) if v.detectable),
        "tp": metrics.tp,
        "fp": metrics.fp,
        "fn": metrics.fn,
        "confirmed": metrics.confirmed_count,
        "suspected": metrics.suspected_count,
        "inconclusive": metrics.inconclusive,
        "precision": round(metrics.precision, 4),
        "recall": round(metrics.recall, 4),
        "f1": round(metrics.f1, 4),
        "all_matched": {
            "tp": metrics.tp,
            "fp": metrics.fp,
            "fn": metrics.fn,
            "precision": round(metrics.precision, 4),
            "recall": round(metrics.recall, 4),
            "f1": round(metrics.f1, 4),
        },
        "confirmed_only": {
            "tp": metrics.confirmed_tp,
            "fp": metrics.confirmed_fp,
            "fn": metrics.confirmed_fn,
            "precision": round(metrics.confirmed_precision, 4),
            "recall": round(metrics.confirmed_recall, 4),
            "f1": round(metrics.confirmed_f1, 4),
        },
        "ambiguous_finding_matches": metrics.ambiguous,
        "ambiguous_gt_matches": metrics.multi_finding_matches,
        "requests_sent": metrics.requests_sent,
        "matched_vuln_ids": metrics.matched_vuln_ids,
        "missed_vuln_ids": metrics.missed_vuln_ids,
        "fp_finding_ids": metrics.fp_finding_ids,
    }
    return scan_result, summary


BASE_HELDOUT = "http://localhost:5998"
_HELDOUT_STRONG_JWT_SECRET = "HeldOut-StrongSecret-NotInWordlist-0192837465!"

HELDOUT_SPEC = {
    "openapi": "3.0.0",
    "info": {"title": "HeldOutHardenedLab", "version": "1.0.0"},
    "components": {"securitySchemes": {"bearerAuth": {"type": "http", "scheme": "bearer"}}},
    "paths": {
        "/": {"get": {"responses": {"200": {"description": "ok"}}}},
        "/users/register": {
            "post": {
                "requestBody": {
                    "content": {
                        "application/json": {
                            "schema": {
                                "type": "object",
                                "properties": {"username": {"type": "string"}, "password": {"type": "string"}},
                            }
                        }
                    }
                },
                "responses": {"200": {"description": "ok"}},
            }
        },
        "/users/login": {
            "post": {
                "requestBody": {
                    "content": {
                        "application/json": {
                            "schema": {
                                "type": "object",
                                "properties": {"username": {"type": "string"}, "password": {"type": "string"}},
                            }
                        }
                    }
                },
                "responses": {"200": {"description": "ok"}},
            }
        },
        "/invoices": {"get": {"security": [{"bearerAuth": []}], "responses": {"200": {"description": "list"}}}},
        "/invoices/{invoice_id}": {
            "get": {
                "security": [{"bearerAuth": []}],
                "parameters": [{"name": "invoice_id", "in": "path", "required": True, "schema": {"type": "string"}}],
                "responses": {"200": {"description": "invoice"}},
            }
        },
        "/reports": {"get": {"security": [{"bearerAuth": []}], "responses": {"200": {"description": "list"}}}},
        "/reports/{report_id}": {
            "get": {
                "security": [{"bearerAuth": []}],
                "parameters": [{"name": "report_id", "in": "path", "required": True, "schema": {"type": "string"}}],
                "responses": {"200": {"description": "report"}},
            }
        },
        "/secrets": {"get": {"security": [{"bearerAuth": []}], "responses": {"200": {"description": "list"}}}},
        "/secrets/{secret_id}": {
            "get": {
                "security": [{"bearerAuth": []}],
                "parameters": [{"name": "secret_id", "in": "path", "required": True, "schema": {"type": "string"}}],
                "responses": {"200": {"description": "secret"}},
            }
        },
        "/drafts": {"get": {"security": [{"bearerAuth": []}], "responses": {"200": {"description": "list"}}}},
        "/drafts/{draft_id}": {
            "get": {
                "security": [{"bearerAuth": []}],
                "parameters": [{"name": "draft_id", "in": "path", "required": True, "schema": {"type": "string"}}],
                "responses": {"200": {"description": "draft"}},
            }
        },
        "/internal/stats": {"get": {"responses": {"200": {"description": "stats"}}}},
        "/echo": {
            "get": {
                "parameters": [{"name": "msg", "in": "query", "required": True, "schema": {"type": "string"}}],
                "responses": {"200": {"description": "echo"}},
            }
        },
        "/lookup": {
            "get": {
                "parameters": [{"name": "item", "in": "query", "required": True, "schema": {"type": "string"}}],
                "responses": {"200": {"description": "lookup"}},
            }
        },
    },
}

HELDOUT_GROUND_TRUTH = {
    "targets": {"heldout_lab": {"base_url_contains": ":5998"}},
    "vulns": [
        {
            "id": "ho-bola-invoice",
            "target": "heldout_lab",
            "title": "Confirmed BOLA on /invoices/{invoice_id}",
            "owasp_id": "API1:2023",
            "vuln_class": "bola",
            "detectable": True,
            "match": {"scanner": "bola", "path": "/invoices/{invoice_id}"},
        },
        {
            "id": "ho-bola-report-suspected",
            "target": "heldout_lab",
            "title": "Suspected BOLA on /reports/{report_id}",
            "owasp_id": "API1:2023",
            "vuln_class": "bola",
            "detectable": True,
            "match": {"scanner": "bola", "path": "/reports/{report_id}"},
        },
        {
            "id": "ho-bfla-stats",
            "target": "heldout_lab",
            "title": "Suspected BFLA on /internal/stats",
            "owasp_id": "API5:2023",
            "vuln_class": "bfla",
            "detectable": True,
            "match": {"scanner": "bfla", "path": "/internal/stats"},
        },
        {
            "id": "ho-sqli-boolean",
            "target": "heldout_lab",
            "title": "Suspected boolean SQLi on /lookup",
            "owasp_id": "API8:2023",
            "vuln_class": "injection",
            "detectable": True,
            "match": {"scanner": "injection", "path": "/lookup", "id_contains": "sqli"},
        },
    ],
}

_SECURE_HEADERS = {
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Content-Security-Policy": "default-src 'none'",
    "Strict-Transport-Security": "max-age=31536000",
    "Referrer-Policy": "no-referrer",
    "Server": "hardened-edge",
}


class _HeldoutOracleClient:
    async def list(self):
        return {"models": [{"model": "mock-heldout:latest"}]}

    async def chat(self, **kwargs):
        text = "\n".join(str(m.get("content", "")) for m in kwargs.get("messages", []))
        if "draft-A" in text:
            return types.SimpleNamespace(message=types.SimpleNamespace(content="not-valid-json{"))
        if "rep-A" in text:
            payload = {
                "is_leak": True,
                "leaked_fields": ["excerpt"],
                "reasoning": "Cross-tenant partial excerpt differs from benign response.",
            }
        else:
            payload = {
                "is_leak": True,
                "leaked_fields": ["invoice_id", "owner", "amount"],
                "reasoning": "Cross-tenant invoice record exposed to User B.",
            }
        return types.SimpleNamespace(message=types.SimpleNamespace(content=json.dumps(payload)))


def run_heldout_eval() -> tuple[ScanResult, dict[str, object]]:
    """Run an independent held-out evaluation covering confirmed, suspected, inconclusive, and negative controls."""
    from benchmark.run_eval import GroundTruth, evaluate

    gt = GroundTruth.model_validate(HELDOUT_GROUND_TRUTH)
    settings = Settings(
        model="mock-heldout:latest",
        seed=42,
        scope=ScopeConfig(allowlist=["localhost", "127.0.0.1"], allowed_ports=[5998]),
    )
    tokens: dict[str, str] = {}
    path_hits: dict[str, int] = {}

    def _who(req) -> str:
        auth = req.headers.get("authorization", "")
        if auth.startswith("Bearer "):
            return tokens.get(auth.split(" ", 1)[1], "anon")
        return "anon"

    def _rate_limited(path: str, limit: int = 4) -> Response | None:
        path_hits[path] = path_hits.get(path, 0) + 1
        if path_hits[path] > limit:
            return Response(429, json={"error": "rate_limited"}, headers=_SECURE_HEADERS)
        return None

    with respx.mock(assert_all_called=False) as router:
        router.get(f"{BASE_HELDOUT}/openapi.json").mock(
            return_value=Response(200, json=HELDOUT_SPEC, headers=_SECURE_HEADERS)
        )
        router.get(f"{BASE_HELDOUT}/").mock(
            side_effect=lambda req: _rate_limited("/") or Response(
                200, json={"status": "ok"}, headers=_SECURE_HEADERS
            )
        )
        router.post(f"{BASE_HELDOUT}/users/register").mock(
            return_value=Response(200, json={"status": "ok"}, headers=_SECURE_HEADERS)
        )

        def login(request):
            body = json.loads(request.content.decode("utf-8"))
            uname = body["username"]
            tok = forge_hs256({"sub": uname, "iat": 1700000000}, _HELDOUT_STRONG_JWT_SECRET)
            tokens[tok] = uname
            return Response(200, json={"auth_token": tok}, headers=_SECURE_HEADERS)

        router.post(f"{BASE_HELDOUT}/users/login").mock(side_effect=login)

        # 1) Confirmed BOLA: /invoices/{invoice_id} (strict auth on token validity; skips rate limit when authorized? Keep high limit for collection so BOLA discovery always completes while burst scan hits 429)
        def list_invoices(req):
            who = _who(req)
            if who == "anon":
                return Response(401, json={"error": "unauthorized"}, headers=_SECURE_HEADERS)
            return Response(
                200,
                json={"items": [{"invoice_id": "inv-A" if who == "apiguard_a" else "inv-B", "owner": who}]},
                headers=_SECURE_HEADERS,
            )

        def get_invoice(req):
            who = _who(req)
            if who == "anon":
                return Response(401, json={"error": "unauthorized"}, headers=_SECURE_HEADERS)
            iid = req.url.path.rsplit("/", 1)[-1]
            return Response(
                200,
                json={
                    "invoice_id": iid,
                    "owner": "apiguard_a" if iid == "inv-A" else "apiguard_b",
                    "amount": 950,
                    "secret": "inv-secret",
                },
                headers=_SECURE_HEADERS,
            )

        router.get(f"{BASE_HELDOUT}/invoices").mock(side_effect=list_invoices)
        router.get(url__regex=rf"{BASE_HELDOUT}/invoices/.+").mock(side_effect=get_invoice)

        # 2) Suspected BOLA: /reports/{report_id} returns partial excerpt without echoing id
        def list_reports(req):
            who = _who(req)
            if who == "anon":
                return Response(401, json={"error": "unauthorized"}, headers=_SECURE_HEADERS)
            return Response(
                200,
                json={"items": [{"report_id": "rep-A" if who == "apiguard_a" else "rep-B", "owner": who}]},
                headers=_SECURE_HEADERS,
            )

        def get_report(request):
            who = _who(request)
            if who == "anon":
                return Response(401, json={"error": "unauthorized"}, headers=_SECURE_HEADERS)
            rid = request.url.path.rsplit("/", 1)[-1]
            if rid == "rep-A" and who == "apiguard_b":
                return Response(
                    200,
                    json={"notice": "partial access", "excerpt": "sensitive-q4-projection"},
                    headers=_SECURE_HEADERS,
                )
            return Response(
                200,
                json={"report_id": rid, "owner": who, "title": "Q4 Report", "secret": f"{who}-data"},
                headers=_SECURE_HEADERS,
            )

        router.get(f"{BASE_HELDOUT}/reports").mock(side_effect=list_reports)
        router.get(url__regex=rf"{BASE_HELDOUT}/reports/.+").mock(side_effect=get_report)

        # 3) Negative control BOLA: /secrets/{secret_id} enforces 403
        def list_secrets(req):
            who = _who(req)
            if who == "anon":
                return Response(401, json={"error": "unauthorized"}, headers=_SECURE_HEADERS)
            return Response(
                200,
                json={"items": [{"secret_id": "sec-A" if who == "apiguard_a" else "sec-B", "owner": who}]},
                headers=_SECURE_HEADERS,
            )

        def get_secret(req):
            who = _who(req)
            if who == "anon":
                return Response(401, json={"error": "unauthorized"}, headers=_SECURE_HEADERS)
            sid = req.url.path.rsplit("/", 1)[-1]
            if sid == "sec-A" and who == "apiguard_b":
                return Response(403, json={"error": "forbidden"}, headers=_SECURE_HEADERS)
            return Response(200, json={"secret_id": sid, "owner": who}, headers=_SECURE_HEADERS)

        router.get(f"{BASE_HELDOUT}/secrets").mock(side_effect=list_secrets)
        router.get(url__regex=rf"{BASE_HELDOUT}/secrets/.+").mock(side_effect=get_secret)

        # 4) Inconclusive control: /drafts/{draft_id} oracle returns invalid JSON
        def list_drafts(req):
            who = _who(req)
            if who == "anon":
                return Response(401, json={"error": "unauthorized"}, headers=_SECURE_HEADERS)
            return Response(
                200,
                json={"items": [{"draft_id": "draft-A" if who == "apiguard_a" else "draft-B", "owner": who}]},
                headers=_SECURE_HEADERS,
            )

        def get_draft(req):
            who = _who(req)
            if who == "anon":
                return Response(401, json={"error": "unauthorized"}, headers=_SECURE_HEADERS)
            did = req.url.path.rsplit("/", 1)[-1]
            return Response(
                200,
                json={"draft_id": did, "owner": "apiguard_a", "summary": "draft text"},
                headers=_SECURE_HEADERS,
            )

        router.get(f"{BASE_HELDOUT}/drafts").mock(side_effect=list_drafts)
        router.get(url__regex=rf"{BASE_HELDOUT}/drafts/.+").mock(side_effect=get_draft)

        # 5) Suspected BFLA (non-credential 200 on privileged path)
        router.get(f"{BASE_HELDOUT}/internal/stats").mock(
            return_value=Response(200, json={"active_users": 12, "queue_depth": 0}, headers=_SECURE_HEADERS)
        )

        # 6) Negative control reflected XSS (HTML-escaped output)
        router.get(f"{BASE_HELDOUT}/echo").mock(
            side_effect=lambda req: Response(
                200,
                text=f"<html><body>{html.escape(unquote(req.url.params.get('msg', '')))}</body></html>",
                headers={**_SECURE_HEADERS, "Content-Type": "text/html"},
            )
        )

        # 7) Suspected boolean-differential SQLi on /lookup
        def lookup_handler(request):
            item = unquote(request.url.params.get("item", ""))
            if "'1'='1" in item:
                rows = [{"id": i, "label": f"record-{i}"} for i in range(1, 15)]
                return Response(200, json={"items": rows}, headers=_SECURE_HEADERS)
            return Response(200, json={"items": []}, headers=_SECURE_HEADERS)

        router.get(f"{BASE_HELDOUT}/lookup").mock(side_effect=lookup_handler)

        async def _go() -> ScanResult:
            redactor = Redactor.from_settings(settings)
            guard = ScopeGuard.from_config(settings.scope)
            with tempfile.TemporaryDirectory() as tmpdir:
                async with HttpEngine(
                    rate_limit_per_s=0, scope_guard=guard, redactor=redactor
                ) as engine:
                    spec = await load_spec(f"{BASE_HELDOUT}/openapi.json", engine=engine, scope_guard=guard)
                    endpoints = parse_spec(spec)
                    from doppel.core.identity import AuthFlow

                    flow = AuthFlow(register_path="/users/register", login_path="/users/login")
                    identity = IdentityManager(engine, BASE_HELDOUT, flow=flow)
                    users = {
                        name: UserCredentials(**cfg.model_dump())
                        for name, cfg in settings.users.items()
                    }
                    sessions = await identity.setup(users)
                    redactor.add_literals(s.token for s in sessions.values() if s.token)

                    ctx = ScanContext(
                        engine=engine,
                        base_url=BASE_HELDOUT,
                        settings=settings,
                        sessions=sessions,
                        payload_mode="static",
                    )
                    scanners = build_scanners(ctx)
                    findings = []
                    for ep in endpoints:
                        for sc in scanners:
                            findings.extend(await sc.run(ep))

                    findings.extend(await find_bfla_findings(engine, BASE_HELDOUT, sessions, endpoints))
                    oracle_client = OllamaClient(
                        model=settings.model,
                        seed=settings.seed,
                        max_retries=0,
                        log_dir=tmpdir,
                        client=_HeldoutOracleClient(),
                        redactor=redactor,
                    )
                    oracle = BolaOracle(oracle_client, temperature=settings.temperature_oracle)
                    bola_hits, inconclusive = await find_bola_assessments(
                        engine,
                        BASE_HELDOUT,
                        sessions,
                        endpoints,
                        oracle,
                        settings.confidence_weights.model_dump(),
                    )
                    findings.extend(bola_hits)

                    raw_res = ScanResult(
                        target=BASE_HELDOUT,
                        spec_url=f"{BASE_HELDOUT}/openapi.json",
                        model=settings.model,
                        seed=settings.seed,
                        payload_mode="static",
                        doppel_version=__version__,
                        prompts_version=PROMPTS_VERSION,
                        provenance="heldout-synthetic-mocked",
                        endpoints=endpoints,
                        findings=finalize(findings),
                        inconclusive_checks=inconclusive,
                        requests_sent=engine.requests_sent,
                    )
                    return redactor.redact_scan_result(raw_res)

        scan_result = asyncio.run(_go())

    metrics = evaluate("heldout_eval", scan_result, gt)
    summary = {
        "arm": metrics.arm,
        "target": metrics.target,
        "provenance": scan_result.provenance,
        "doppel_version": __version__,
        "prompts_version": PROMPTS_VERSION,
        "tp": metrics.tp,
        "fp": metrics.fp,
        "fn": metrics.fn,
        "confirmed": metrics.confirmed_count,
        "suspected": metrics.suspected_count,
        "inconclusive": metrics.inconclusive,
        "precision": round(metrics.precision, 4),
        "recall": round(metrics.recall, 4),
        "f1": round(metrics.f1, 4),
        "all_matched": {
            "tp": metrics.tp,
            "fp": metrics.fp,
            "fn": metrics.fn,
            "precision": round(metrics.precision, 4),
            "recall": round(metrics.recall, 4),
            "f1": round(metrics.f1, 4),
        },
        "confirmed_only": {
            "tp": metrics.confirmed_tp,
            "fp": metrics.confirmed_fp,
            "fn": metrics.confirmed_fn,
            "precision": round(metrics.confirmed_precision, 4),
            "recall": round(metrics.confirmed_recall, 4),
            "f1": round(metrics.confirmed_f1, 4),
        },
        "ambiguous_finding_matches": metrics.ambiguous,
        "ambiguous_gt_matches": metrics.multi_finding_matches,
        "requests_sent": metrics.requests_sent,
        "matched_vuln_ids": metrics.matched_vuln_ids,
        "missed_vuln_ids": metrics.missed_vuln_ids,
        "fp_finding_ids": metrics.fp_finding_ids,
    }
    return scan_result, summary


def main() -> int:
    _root = Path(__file__).resolve().parent.parent
    if str(_root) not in sys.path:
        sys.path.insert(0, str(_root))
    _, local_summary = run_local_fixture_eval()
    _, heldout_summary = run_heldout_eval()
    print(json.dumps({"local_fixture": local_summary, "heldout_eval": heldout_summary}, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
