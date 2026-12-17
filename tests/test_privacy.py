"""Privacy & redaction regression tests using synthetic secrets (Phase 1)."""

import asyncio
import json
import logging
import os
import stat
from pathlib import Path

import respx
from httpx import Response

from doppel.ai.client import OllamaClient
from doppel.core.http_engine import Cassette, HttpEngine
from doppel.core.models import AITrace, Endpoint, Evidence, Finding, ScanResult, Severity
from doppel.core.privacy import REDACTED, Redactor, install_log_redaction
from doppel.report.generator import render_report, write_report
from doppel.settings import PrivacyConfig, Settings

BASE = "http://localhost:5000"
SYNTH_JWT = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJzeW50aF91c2VyIn0.synthetic_sig_value_123"
SYNTH_API_KEY = "sk-syntheticSecretKeyValue9988776655"
SYNTH_COOKIE = "sessionid=synth-cookie-value-443322; HttpOnly; Path=/"
SYNTH_PASSWORD = "SynthPassword!987"
SYNTH_EMAIL = "synthetic.person@example.test"


def _sample_finding() -> Finding:
    ev = Evidence(
        request_method="GET",
        request_url=f"{BASE}/books?token=synth-query-token&page=2&email={SYNTH_EMAIL}",
        request_headers={
            "Authorization": f"Bearer {SYNTH_JWT}",
            "Cookie": "sessionid=synth-cookie-value-443322",
            "X-API-Key": SYNTH_API_KEY,
        },
        request_body=json.dumps({"password": SYNTH_PASSWORD, "email": SYNTH_EMAIL}),
        response_status=200,
        response_headers={"Set-Cookie": SYNTH_COOKIE, "Content-Type": "application/json"},
        response_body=json.dumps(
            {
                "book_title": "item1",
                "secret": "synth-book-secret-xyz",
                "auth_token": SYNTH_JWT,
                "email": SYNTH_EMAIL,
                "ssn": "000-00-0000",
            }
        ),
        curl_repro=(
            f"curl -X GET '{BASE}/books?token=synth-query-token&page=2' "
            f"-H 'Authorization: Bearer {SYNTH_JWT}' -H 'Cookie: sessionid=synth-cookie-value-443322'"
        ),
    )
    trace = AITrace(
        model="qwen3:8b",
        seed=42,
        temperature=0.0,
        prompt=f'<<<RESPONSE_A>>>\n{{"email": "{SYNTH_EMAIL}", "secret": "synth-book-secret-xyz"}}\n<<<END RESPONSE_A>>>',
        raw_response=f'{{"is_leak": true, "leaked_fields": ["secret"], "reasoning": "leaked {SYNTH_EMAIL}"}}',
        signals={"id_echo": 1.0},
    )
    return Finding(
        id="f-priv-1",
        title="BOLA test",
        scanner="bola",
        endpoint=Endpoint(path="/books", method="GET", parameters=[], request_body_schema=None, security=[]),
        severity=Severity.HIGH,
        owasp_id="API1:2023",
        confidence=0.8,
        description=f"Leaked {SYNTH_EMAIL} and token {SYNTH_JWT}",
        remediation="Fix authz",
        evidence=ev,
        ai_trace=trace,
    )


@respx.mock
def test_http_engine_redacts_evidence_by_default():
    respx.get(url__regex=rf"{BASE}/items.*").mock(
        return_value=Response(
            200,
            json={"auth_token": SYNTH_JWT, "password": SYNTH_PASSWORD, "ok": True},
            headers={"Set-Cookie": SYNTH_COOKIE, "Content-Type": "application/json"},
        )
    )

    async def go():
        async with HttpEngine(rate_limit_per_s=0) as engine:
            return await engine.send(
                "GET",
                f"{BASE}/items?token=synth-query-token&page=1",
                headers={"Authorization": f"Bearer {SYNTH_JWT}", "X-API-Key": SYNTH_API_KEY},
            )

    ex = asyncio.run(go())
    ev = ex.evidence
    assert SYNTH_JWT not in ev.request_headers["Authorization"]
    assert ev.request_headers["Authorization"] == f"Bearer {REDACTED}"
    assert ev.request_headers["X-API-Key"] == REDACTED
    assert "synth-query-token" not in ev.request_url
    assert f"token={REDACTED}" in ev.request_url
    assert "page=1" in ev.request_url
    assert "synth-cookie-value-443322" not in ev.response_headers["set-cookie"]
    assert "HttpOnly" in ev.response_headers["set-cookie"]
    assert SYNTH_JWT not in ev.response_body
    assert SYNTH_PASSWORD not in ev.response_body
    assert SYNTH_JWT not in ev.curl_repro
    assert "synth-query-token" not in ev.curl_repro


def test_redactor_handles_configurable_personal_data_and_patterns():
    privacy = PrivacyConfig(
        personal_data_fields=["custom_tax_id", "email"],
        personal_data_patterns=[r"TAX-[0-9]{6}"],
        custom_redact_values=["LiteralSecretPass!"],
    )
    redactor = Redactor.from_config(privacy)
    text = json.dumps(
        {
            "customTaxId": "ID-9911",
            "email": SYNTH_EMAIL,
            "note": "Identifier TAX-123456 and LiteralSecretPass! leaked",
        }
    )
    out = redactor.redact_text(text)
    assert "ID-9911" not in out
    assert SYNTH_EMAIL not in out
    assert "TAX-123456" not in out
    assert "LiteralSecretPass!" not in out
    assert REDACTED in out


def test_report_and_json_export_redacted_by_default(tmp_path):
    res = ScanResult(
        target=BASE,
        spec_url=f"{BASE}/openapi.json?api_key={SYNTH_API_KEY}",
        model="qwen3:8b",
        seed=42,
        findings=[_sample_finding()],
    )
    out_html = tmp_path / "report.html"
    write_report(res, str(out_html), generated_at="2026-12-18T00:00:00")
    html = out_html.read_text(encoding="utf-8")
    rendered = render_report(res, generated_at="2026-12-18T00:00:00")
    assert html == rendered
    for secret in (SYNTH_JWT, SYNTH_API_KEY, SYNTH_PASSWORD, SYNTH_EMAIL, "synth-query-token", "synth-cookie-value-443322", "synth-book-secret-xyz", "000-00-0000"):
        assert secret not in html

    redacted_json = Redactor().redact_scan_result(res).model_dump_json()
    for secret in (SYNTH_JWT, SYNTH_API_KEY, SYNTH_PASSWORD, SYNTH_EMAIL, "synth-query-token", "synth-cookie-value-443322", "synth-book-secret-xyz", "000-00-0000"):
        assert secret not in redacted_json


def test_cassette_redacts_by_default_and_raw_is_opt_in_with_0600(tmp_path):
    @respx.mock
    def record(raw_evidence: bool, target_dir: Path):
        respx.post(f"{BASE}/login").mock(
            return_value=Response(
                200,
                json={"auth_token": SYNTH_JWT},
                headers={"Set-Cookie": SYNTH_COOKIE},
            )
        )
        respx.get(f"{BASE}/me").mock(return_value=Response(200, json={"email": SYNTH_EMAIL}))

        async def go():
            cassette = Cassette(mode="record", raw_evidence=raw_evidence)
            async with HttpEngine(
                rate_limit_per_s=0, cassette=cassette, raw_evidence=raw_evidence
            ) as engine:
                await engine.send("POST", f"{BASE}/login", json_body={"password": SYNTH_PASSWORD})
                await engine.send(
                    "GET", f"{BASE}/me", headers={"Authorization": f"Bearer {SYNTH_JWT}"}
                )
            cassette.save(str(target_dir), meta={"spec_source": f"{BASE}/openapi.json?token=abc"})

        asyncio.run(go())

    redacted_dir = tmp_path / "redacted"
    record(False, redacted_dir)
    redacted_text = (redacted_dir / "cassette.json").read_text(encoding="utf-8")
    for secret in (SYNTH_PASSWORD, SYNTH_JWT, SYNTH_EMAIL, "synth-cookie-value-443322", "token=abc"):
        assert secret not in redacted_text
    assert "sha256:" in redacted_text

    # Replay still works from the sha256-keyed redacted cassette without hitting network.
    loaded = Cassette.load(str(redacted_dir))

    async def replay():
        async with HttpEngine(rate_limit_per_s=0, cassette=loaded) as engine:
            r1 = await engine.send("POST", f"{BASE}/login", json_body={"password": SYNTH_PASSWORD})
            r2 = await engine.send("GET", f"{BASE}/me", headers={"Authorization": f"Bearer {SYNTH_JWT}"})
            return r1.status, r2.status

    assert asyncio.run(replay()) == (200, 200)

    # Opt-in raw evidence preserves raw content and enforces restrictive 0600/0700 perms.
    raw_dir = tmp_path / "raw"
    record(True, raw_dir)
    raw_file = raw_dir / "cassette.json"
    raw_text = raw_file.read_text(encoding="utf-8")
    assert SYNTH_PASSWORD in raw_text
    assert SYNTH_JWT in raw_text
    if os.name == "posix":
        assert stat.S_IMODE(raw_file.stat().st_mode) == 0o600
        assert stat.S_IMODE(raw_dir.stat().st_mode) == 0o700


def test_llm_logs_and_python_logger_redacted(tmp_path, caplog):
    class FakeOllama:
        async def chat(self, **kwargs):
            return type(
                "R",
                (),
                {
                    "message": type(
                        "M",
                        (),
                        {
                            "content": json.dumps(
                                {
                                    "is_leak": True,
                                    "leaked_fields": ["email"],
                                    "reasoning": f"Exposed {SYNTH_EMAIL} and {SYNTH_JWT}",
                                }
                            )
                        },
                    )()
                },
            )()

    from doppel.ai.prompts import OracleVerdict

    client = OllamaClient(
        model="m",
        seed=42,
        log_dir=str(tmp_path / "llm"),
        client=FakeOllama(),
        redactor=Redactor(literal_secrets=[SYNTH_PASSWORD]),
    )
    asyncio.run(
        client.structured(
            OracleVerdict,
            prompt=f"Check {SYNTH_PASSWORD} and password={SYNTH_PASSWORD} and Authorization: Bearer {SYNTH_JWT}",
            label="oracle",
        )
    )
    log_files = list((tmp_path / "llm").glob("*.json"))
    assert len(log_files) == 1
    log_text = log_files[0].read_text(encoding="utf-8")
    assert SYNTH_PASSWORD not in log_text
    assert SYNTH_JWT not in log_text
    assert SYNTH_EMAIL not in log_text
    if os.name == "posix":
        assert stat.S_IMODE(log_files[0].stat().st_mode) == 0o600

    # Raw HTML opt-in sets 0600 permissions too.
    raw_html = tmp_path / "raw_report.html"
    write_report(
        ScanResult(target=BASE, spec_url=f"{BASE}/openapi.json", model="m", seed=42, findings=[_sample_finding()]),
        str(raw_html),
        raw_evidence=True,
    )
    assert SYNTH_EMAIL in raw_html.read_text(encoding="utf-8")
    if os.name == "posix":
        assert stat.S_IMODE(raw_html.stat().st_mode) == 0o600

    # Logging filter redacts secrets in doppel logger records.
    flt = install_log_redaction(Redactor.from_settings(Settings()), logger_name="doppel.test_priv")
    logger = logging.getLogger("doppel.test_priv")
    try:
        with caplog.at_level(logging.WARNING, logger="doppel.test_priv"):
            logger.warning("Token Authorization: Bearer %s failed for %s", SYNTH_JWT, SYNTH_EMAIL)
        assert SYNTH_JWT not in caplog.text
        assert SYNTH_EMAIL not in caplog.text
        assert REDACTED in caplog.text
    finally:
        logger.removeFilter(flt)
