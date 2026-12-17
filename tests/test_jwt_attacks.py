"""Tests for doppel.scanners.jwt_attacks (Day 9)."""

import asyncio
import base64
import hashlib
import hmac
import json
import logging
import time

import respx
from httpx import Response

from doppel.core.http_engine import HttpEngine
from doppel.core.identity import IdentityError, Session
from doppel.core.models import Endpoint
from doppel.scanners.base import ScanContext
from doppel.scanners.jwt_attacks import JwtScanner, forge_hs256, forge_none, token_payload

BASE = "http://localhost:5000"
SERVER_SECRET = "topsecret"


def _b64url(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()


def _b64url_decode(seg: str) -> bytes:
    return base64.urlsafe_b64decode(seg + "=" * (-len(seg) % 4))


def _valid_hs256(token: str, secret: str, check_exp: bool = True) -> bool:
    try:
        h, p, s = token.split(".")
        if json.loads(_b64url_decode(h)).get("alg") != "HS256":
            return False
        expected = _b64url(hmac.new(secret.encode(), f"{h}.{p}".encode(), hashlib.sha256).digest())
        if not hmac.compare_digest(s, expected):
            return False
        return not (
            check_exp and json.loads(_b64url_decode(p)).get("exp", 10**12) < time.time()
        )
    except (ValueError, KeyError, TypeError, UnicodeDecodeError):
        return False


def _token_of(request) -> str:
    auth = request.headers.get("authorization", "")
    return auth[7:] if auth.lower().startswith("bearer ") else ""


def _me_endpoint() -> Endpoint:
    return Endpoint(path="/me", method="GET", parameters=[], request_body_schema=None, security=["bearerAuth"])


def _valid_session() -> Session:
    payload = {"sub": "apiguard_a", "iat": int(time.time()), "exp": int(time.time()) + 300}
    token = forge_hs256(payload, SERVER_SECRET)
    return Session(username="apiguard_a", token=token, headers={"Authorization": f"Bearer {token}"})


def _run(scanner_wordlist, handler):
    respx.get(f"{BASE}/me").mock(side_effect=handler)
    session = _valid_session()

    async def go():
        async with HttpEngine(rate_limit_per_s=0) as engine:
            ctx = ScanContext(engine=engine, base_url=BASE, sessions={"userA": session})
            scanner = JwtScanner(ctx, secret_wordlist=scanner_wordlist)
            return await scanner.run(_me_endpoint())

    return asyncio.run(go())


def test_forge_helpers_roundtrip():
    payload = {"sub": "u", "exp": 1}
    assert token_payload(forge_hs256(payload, "s")) == payload
    assert forge_none(payload).endswith(".")  # empty signature segment


def _hs256_server(check_exp=True):
    def handler(request):
        if _valid_hs256(_token_of(request), SERVER_SECRET, check_exp):
            return Response(200, json={"data": {"username": "apiguard_a"}, "status": "success"})
        return Response(401, json={"status": "fail", "message": "Invalid token"})
    return handler


@respx.mock
def test_flags_weak_secret():
    findings = _run(["nope", "topsecret", "other"], _hs256_server())
    weak = [f for f in findings if "weak-secret" in f.id]
    assert len(weak) == 1
    assert weak[0].severity.value == "critical"
    assert weak[0].scanner == "jwt"
    # exp is enforced by this server, so no expired-replay finding
    assert not any("expired" in f.id for f in findings)


@respx.mock
def test_strong_server_no_findings():
    findings = _run(["nope", "other", "weak"], _hs256_server())  # real secret not in list
    assert findings == []


@respx.mock
def test_flags_alg_none():
    def handler(request):
        token = _token_of(request)
        try:
            header = json.loads(_b64url_decode(token.split(".")[0]))
        except (ValueError, TypeError, UnicodeDecodeError):
            return Response(401)
        if header.get("alg") == "none":  # insecurely trusts unsigned tokens
            return Response(200, json={"data": {}})
        if _valid_hs256(token, SERVER_SECRET):
            return Response(200, json={"data": {}})
        return Response(401, json={"status": "fail"})

    findings = _run(["nope", "other"], handler)  # real secret excluded -> only alg:none fires
    assert any("alg-none" in f.id for f in findings)
    assert not any("weak-secret" in f.id for f in findings)


@respx.mock
def test_flags_expired_replay_when_exp_ignored():
    findings = _run(["topsecret"], _hs256_server(check_exp=False))
    assert any("weak-secret" in f.id for f in findings)
    assert any("expired-replay" in f.id for f in findings)


# --- Session expiry mid-scan -------------------------------------------------
# Regression cover for the silent-failure path: sessions are established once,
# before the scanners run, and VAmPI's tokens live 60 seconds. A scan slow
# enough to outlive them (`--payloads ai` on a CPU-only machine takes minutes)
# left this scanner holding a dead token, reading the resulting 401 as "cannot
# tell acceptance from rejection", and disabling itself for the rest of the run
# - silently dropping a CRITICAL weak-secret finding.


def _endpoint(path: str) -> Endpoint:
    return Endpoint(
        path=path, method="GET", parameters=[], request_body_schema=None, security=["bearerAuth"]
    )


def _expired_session() -> Session:
    payload = {"sub": "apiguard_a", "iat": int(time.time()) - 7200, "exp": int(time.time()) - 3600}
    token = forge_hs256(payload, SERVER_SECRET)
    return Session(username="apiguard_a", token=token, headers={"Authorization": f"Bearer {token}"})


@respx.mock
def test_expired_session_is_refreshed_and_the_scan_continues(caplog):
    """A 401 from an expired token must trigger a re-auth, not end the scanner."""
    respx.get(f"{BASE}/me").mock(side_effect=_hs256_server())
    sessions = {"userA": _expired_session()}
    refreshes = []

    async def refresher():
        refreshes.append(1)
        sessions["userA"] = _valid_session()  # what IdentityManager.setup() gives the runner
        return dict(sessions)

    async def go():
        async with HttpEngine(rate_limit_per_s=0) as engine:
            ctx = ScanContext(
                engine=engine, base_url=BASE, sessions=sessions, session_refresher=refresher
            )
            scanner = JwtScanner(ctx, secret_wordlist=["topsecret"])
            return await scanner.run(_endpoint("/me")), scanner

    with caplog.at_level(logging.WARNING):
        findings, scanner = asyncio.run(go())

    assert len(refreshes) == 1, "an expired session should trigger exactly one re-auth"
    # The real assertion: the finding survives. Before the fix this was [].
    assert any("weak-secret" in f.id for f in findings)
    assert scanner._ran is True
    assert "re-authenticating" in caplog.text, "the expiry must be reported, not swallowed"


@respx.mock
def test_expired_session_without_a_refresher_still_gives_up_quietly():
    """With no refresher wired (unit tests, replay) the old behaviour stands: no crash."""
    respx.get(f"{BASE}/me").mock(side_effect=_hs256_server())

    async def go():
        async with HttpEngine(rate_limit_per_s=0) as engine:
            ctx = ScanContext(engine=engine, base_url=BASE, sessions={"userA": _expired_session()})
            scanner = JwtScanner(ctx, secret_wordlist=["topsecret"])
            return await scanner.run(_endpoint("/me")), scanner

    findings, scanner = asyncio.run(go())
    assert findings == []
    assert scanner._ran is False, "a bail must leave the scanner free for the next endpoint"


@respx.mock
def test_indiscriminate_endpoint_does_not_spend_the_scanner(caplog):
    """An endpoint that answers 200 to any token proves nothing and must not end the run."""
    respx.get(f"{BASE}/public").mock(return_value=Response(200, json={"data": {}}))
    respx.get(f"{BASE}/me").mock(side_effect=_hs256_server())

    async def go():
        async with HttpEngine(rate_limit_per_s=0) as engine:
            ctx = ScanContext(engine=engine, base_url=BASE, sessions={"userA": _valid_session()})
            scanner = JwtScanner(ctx, secret_wordlist=["topsecret"])
            first = await scanner.run(_endpoint("/public"))
            second = await scanner.run(_endpoint("/me"))
            return first, second, scanner

    with caplog.at_level(logging.WARNING):
        first, second, scanner = asyncio.run(go())

    assert first == []  # 200 for valid and garbage alike - no signal
    assert any("weak-secret" in f.id for f in second), "scanner gave up after the first endpoint"
    assert scanner._ran is True
    assert "next authenticated GET" in caplog.text


@respx.mock
def test_refresh_happens_at_most_once_per_scan(caplog):
    """A target that rejects every authenticated GET must not cause a login storm.

    `_ran` deliberately stays unset when an endpoint cannot discriminate, so the
    scanner goes on to the next authenticated GET. Without a latch, each of those
    would fire a blanket re-auth - register + login for every configured user,
    per endpoint - against a target that is already refusing us.
    """
    for path in ("/a", "/b", "/c"):
        respx.get(f"{BASE}{path}").mock(return_value=Response(401, json={"status": "fail"}))
    sessions = {"userA": _expired_session()}
    refreshes = []

    async def refresher():
        refreshes.append(1)
        sessions["userA"] = _valid_session()
        return dict(sessions)

    async def go():
        async with HttpEngine(rate_limit_per_s=0) as engine:
            ctx = ScanContext(
                engine=engine, base_url=BASE, sessions=sessions, session_refresher=refresher
            )
            scanner = JwtScanner(ctx, secret_wordlist=["topsecret"])
            out = [await scanner.run(_endpoint(p)) for p in ("/a", "/b", "/c")]
            return out, scanner

    with caplog.at_level(logging.WARNING):
        out, scanner = asyncio.run(go())

    assert out == [[], [], []]  # nothing is provable against a target that 401s everything
    assert len(refreshes) == 1, f"re-authenticated {len(refreshes)}x across 3 endpoints; expected 1"
    assert scanner._ran is False  # still never found a discriminating endpoint


@respx.mock
def test_failed_reauth_does_not_abort_the_scan(caplog):
    """A refresh that raises must degrade to the old bail-out, not kill the run.

    Re-auth is a recovery attempt; if it fails, the scanner has to return like it
    always did. Letting the exception escape would unwind through the CLI's
    catch-all and discard every finding the other scanners already collected.
    """
    respx.get(f"{BASE}/me").mock(side_effect=_hs256_server())

    async def failing_refresher():
        raise IdentityError("Login failed for 'apiguard_a': HTTP 500")

    async def go():
        async with HttpEngine(rate_limit_per_s=0) as engine:
            ctx = ScanContext(
                engine=engine,
                base_url=BASE,
                sessions={"userA": _expired_session()},
                session_refresher=failing_refresher,
            )
            scanner = JwtScanner(ctx, secret_wordlist=["topsecret"])
            return await scanner.run(_endpoint("/me")), scanner

    with caplog.at_level(logging.WARNING):
        findings, scanner = asyncio.run(go())  # must not raise

    assert findings == []
    assert scanner._ran is False
    assert "Re-authentication failed" in caplog.text
