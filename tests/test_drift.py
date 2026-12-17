"""Deterministic regression tests for Authorization Drift Monitor (Doppel v1.2.0)."""

from __future__ import annotations

import asyncio
import importlib.util
import json
import os
import stat
import sys
import types
from pathlib import Path

import httpx
import pytest
import respx
from httpx import Response
from pydantic import ValidationError
from typer.testing import CliRunner

from doppel.ai.client import OllamaClient
from doppel.cli import app
from doppel.core.models import Evidence, Severity
from doppel.core.privacy import REDACTED, Redactor
from doppel.core.scope import ScopeError
from doppel.drift import (
    ApprovedPolicyChange,
    DriftIdentity,
    DriftManifest,
    DriftResource,
    DriftSnapshot,
    ExpectedDecision,
    ObservedAccess,
    attach_advisory_summary,
    compare_snapshots,
    probe_manifest_environment,
    render_drift_report,
    write_drift_json,
    write_drift_report,
    write_snapshot,
)

_ROOT = Path(__file__).resolve().parent.parent


def _load_dashboard():
    spec = importlib.util.spec_from_file_location("dashboard", _ROOT / "dashboard.py")
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _load_drift_eval():
    spec = importlib.util.spec_from_file_location("drift_eval", _ROOT / "benchmark" / "drift_eval.py")
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules["drift_eval"] = mod
    spec.loader.exec_module(mod)
    return mod


def _base_manifest() -> DriftManifest:
    return DriftManifest(
        policy_version="1.0",
        name="UnitDriftTest",
        identities=[
            DriftIdentity(id="u_alpha", role="member", tenant="alpha"),
            DriftIdentity(id="u_admin", role="admin", tenant="alpha"),
            DriftIdentity(id="u_beta", role="member", tenant="beta"),
        ],
        resources=[
            DriftResource(id="r_alpha", path="/alpha/item", tenant="alpha", classification="tenant_private"),
            DriftResource(id="r_beta", path="/beta/item", tenant="beta", classification="tenant_private"),
            DriftResource(id="r_admin", path="/admin/cfg", tenant="platform", classification="admin"),
            DriftResource(id="r_shared", path="/shared/rep", tenant="alpha", classification="shared"),
            DriftResource(id="r_unmodeled", path="/exp/feature", tenant="alpha", classification="shared"),
        ],
        expected_policies=[
            ExpectedDecision(identity_id="u_alpha", resource_id="r_alpha", expected_decision="allow"),
            ExpectedDecision(identity_id="u_alpha", resource_id="r_beta", expected_decision="deny"),
            ExpectedDecision(identity_id="u_alpha", resource_id="r_admin", expected_decision="deny"),
            ExpectedDecision(identity_id="u_admin", resource_id="r_admin", expected_decision="allow"),
            ExpectedDecision(identity_id="u_beta", resource_id="r_shared", expected_decision="allow"),
            # Note: u_alpha -> r_unmodeled intentionally omitted to test unmodeled policy enforcement.
        ],
        approved_changes=[
            ApprovedPolicyChange(
                id="chg-share",
                policy_version="1.0",
                identity_id="u_beta",
                resource_id="r_shared",
                from_decision="deny",
                to_decision="allow",
                approved_by="sec-lead@example.test",
                ticket="SEC-101",
                reason="Intentional partner report sharing",
            )
        ],
    )


def _obs(ident: str, res: str, decision: str, status: int | None = 200, reason: str = "") -> ObservedAccess:
    return ObservedAccess(
        identity_id=ident,
        resource_id=res,
        decision=decision,  # type: ignore[arg-type]
        http_status=status,
        reason=reason,
    )


def test_manifest_rejects_unknown_references():
    with pytest.raises(ValidationError, match="Unknown identity_id"):
        DriftManifest(
            policy_version="1",
            name="bad",
            identities=[DriftIdentity(id="u1", role="member", tenant="t1")],
            resources=[DriftResource(id="r1", path="/r1", tenant="t1")],
            expected_policies=[
                ExpectedDecision(identity_id="missing_u", resource_id="r1", expected_decision="deny")
            ],
        )


def test_drift_classifications_require_explicit_policy_before_violation():
    m = _base_manifest()
    base = DriftSnapshot(
        environment="dev-a",
        target="http://localhost:6101",
        policy_version=m.policy_version,
        observations=[
            _obs("u_alpha", "r_alpha", "allow", 200),
            _obs("u_alpha", "r_beta", "deny", 403),
            _obs("u_alpha", "r_admin", "deny", 403),
            _obs("u_alpha", "r_unmodeled", "deny", 403),
            _obs("u_admin", "r_admin", "allow", 200),
            _obs("u_beta", "r_shared", "deny", 403),
        ],
    )
    cand = DriftSnapshot(
        environment="dev-b",
        target="http://localhost:6102",
        policy_version=m.policy_version,
        observations=[
            _obs("u_alpha", "r_alpha", "allow", 200),         # unchanged_allow
            _obs("u_alpha", "r_beta", "allow", 200),          # cross-tenant breach -> CRITICAL violation
            _obs("u_alpha", "r_admin", "allow", 200),         # role escalation -> CRITICAL violation
            _obs("u_alpha", "r_unmodeled", "allow", 200),     # unmodeled change -> NOT violation
            _obs("u_admin", "r_admin", "deny", 403),          # broken_expected_access
            _obs("u_beta", "r_shared", "allow", 200),         # approved_change (SEC-101)
            # Notice remaining pairs are omitted -> missing -> inconclusive!
        ],
    )

    rep = compare_snapshots(m, base, cand)
    by = {(e.identity_id, e.resource_id): e for e in rep.entries}

    # Unchanged allow
    assert by[("u_alpha", "r_alpha")].category == "unchanged_allow"
    assert not by[("u_alpha", "r_alpha")].is_violation

    # Tenant isolation violation (explicit expected policy 'deny')
    assert by[("u_alpha", "r_beta")].category == "unexpected_access_gain"
    assert by[("u_alpha", "r_beta")].is_violation is True
    assert by[("u_alpha", "r_beta")].severity == Severity.CRITICAL

    # Role escalation violation (explicit expected policy 'deny')
    assert by[("u_alpha", "r_admin")].category == "unexpected_access_gain"
    assert by[("u_alpha", "r_admin")].is_violation is True
    assert by[("u_alpha", "r_admin")].severity == Severity.CRITICAL

    # Changed deny -> allow WITHOUT explicit policy MUST NOT mark a security violation
    unm = by[("u_alpha", "r_unmodeled")]
    assert unm.category == "unmodeled_change"
    assert unm.is_violation is False
    assert unm.requires_policy is True

    # Expected allow stopped working
    brk = by[("u_admin", "r_admin")]
    assert brk.category == "broken_expected_access"
    assert brk.is_violation is False
    assert brk.severity == Severity.MEDIUM

    # Approved intentional policy change
    app_e = by[("u_beta", "r_shared")]
    assert app_e.category == "approved_change"
    assert app_e.is_violation is False
    assert app_e.approved_change_ref is not None and app_e.approved_change_ref.ticket == "SEC-101"

    # Missing observations cleanly become inconclusive
    inc = by[("u_alpha", "r_shared")]
    assert inc.category == "inconclusive"
    assert inc.is_violation is False
    assert rep.summary.violations == 2


@respx.mock
def test_collector_enforces_scope_and_handles_timeouts_and_ambiguous_responses():
    m = DriftManifest(
        policy_version="1",
        name="probe-test",
        identities=[DriftIdentity(id="u1", role="member", tenant="t1")],
        resources=[
            DriftResource(id="r_ok", path="/ok", tenant="t1"),
            DriftResource(id="r_gen", path="/gen", tenant="t1"),
            DriftResource(id="r_to", path="/slow", tenant="t1"),
            DriftResource(id="r_amb", path="/amb", tenant="t1"),
            DriftResource(id="r_500", path="/err", tenant="t1"),
        ],
    )
    # Out-of-scope host rejected by ScopeGuard
    with pytest.raises(ScopeError):
        asyncio.run(
            probe_manifest_environment(
                m, "https://evil.example/api", environment="bad", headers_by_identity={"u1": {}}
            )
        )

    base = "http://localhost:6199"
    respx.get(f"{base}/ok").mock(
        return_value=Response(200, json={"id": "ok-item", "tenant": "t1", "value": "verified"})
    )
    respx.get(f"{base}/gen").mock(return_value=Response(200, json={"ok": True}))
    respx.get(f"{base}/slow").mock(side_effect=httpx.ReadTimeout("timed out"))
    respx.get(f"{base}/amb").mock(return_value=Response(200, json={"status": "denied"}))
    respx.get(f"{base}/err").mock(return_value=Response(500, json={"err": "boom"}))

    tok = "synth-probe-" + "tok-123"
    snap = asyncio.run(
        probe_manifest_environment(
            m,
            base,
            environment="local-mock",
            headers_by_identity={"u1": {"Authorization": f"Bearer {tok}"}},
            rate_limit_per_s=0,
        )
    )
    by_r = {o.resource_id: o for o in snap.observations}
    assert by_r["r_ok"].decision == "allow"
    assert by_r["r_ok"].evidence_verified is True
    assert by_r["r_gen"].decision == "inconclusive"
    assert by_r["r_to"].decision == "inconclusive" and "timeout" in by_r["r_to"].reason
    assert by_r["r_amb"].decision == "inconclusive" and "ambiguous" in by_r["r_amb"].reason
    assert by_r["r_500"].decision == "inconclusive" and "5xx" in by_r["r_500"].reason
    # Authorization token must be redacted in captured evidence
    assert by_r["r_ok"].evidence is not None
    assert "synth-probe-tok-123" not in by_r["r_ok"].evidence.curl_repro
    assert REDACTED in by_r["r_ok"].evidence.request_headers["Authorization"]


def test_drift_reports_redact_secrets_and_escape_html(tmp_path: Path):
    m = DriftManifest(
        policy_version="1",
        name="privacy-check",
        identities=[DriftIdentity(id="u1", role="member", tenant="alpha")],
        resources=[DriftResource(id="r1", path="/items", tenant="beta")],
        expected_policies=[
            ExpectedDecision(identity_id="u1", resource_id="r1", expected_decision="deny")
        ],
    )
    synth_secret = "sk-" + "driftTestSecret99887766"
    synth_cookie = "sid=synth-cookie-value-112233"
    xss_probe = "<script>alert(1)</script>"
    ev = Evidence(
        request_method="GET",
        request_url=f"http://localhost:5000/items?token={synth_secret}",
        request_headers={"Cookie": synth_cookie},
        response_status=200,
        response_body=json.dumps({"tenant": "beta", "leak": xss_probe, "api_key": synth_secret}),
        curl_repro=f"curl -H 'Cookie: {synth_cookie}' 'http://localhost:5000/items?token={synth_secret}'",
    )
    b = DriftSnapshot(
        environment="a",
        target="http://localhost:5000",
        policy_version=m.policy_version,
        observations=[_obs("u1", "r1", "deny", 403)],
    )
    c = DriftSnapshot(
        environment="b",
        target="http://localhost:5000",
        policy_version=m.policy_version,
        observations=[
            ObservedAccess(identity_id="u1", resource_id="r1", decision="allow", http_status=200, evidence=ev)
        ],
    )
    rep = compare_snapshots(m, b, c)
    json_path = write_drift_json(rep, tmp_path / "drift.json")
    html_path = write_drift_report(rep, tmp_path / "drift.html", manifest=m)

    json_txt = json_path.read_text(encoding="utf-8")
    html_txt = html_path.read_text(encoding="utf-8")
    assert synth_secret not in json_txt and "synth-cookie-value-112233" not in json_txt
    assert synth_secret not in html_txt and "synth-cookie-value-112233" not in html_txt
    assert "<script>alert(1)</script>" not in html_txt
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in html_txt

    # Opt-in raw mode applies restrictive 0600 permissions cleanly
    raw_path = write_drift_json(rep, tmp_path / "raw_drift.json", redactor=Redactor.noop(), raw_evidence=True)
    mode = stat.S_IMODE(os.stat(raw_path).st_mode)
    assert mode == 0o600


def test_optional_ai_advisory_is_non_authoritative_and_handles_failures(tmp_path: Path):
    m = DriftManifest(
        policy_version="1",
        name="adv",
        identities=[DriftIdentity(id="u1", role="member", tenant="alpha")],
        resources=[DriftResource(id="r1", path="/beta/item", tenant="beta")],
        expected_policies=[ExpectedDecision(identity_id="u1", resource_id="r1", expected_decision="deny")],
    )
    rep = compare_snapshots(
        m,
        DriftSnapshot(
            environment="a",
            target="http://localhost:5000",
            policy_version=m.policy_version,
            observations=[_obs("u1", "r1", "deny", 403)],
        ),
        DriftSnapshot(
            environment="b",
            target="http://localhost:5000",
            policy_version=m.policy_version,
            observations=[_obs("u1", "r1", "allow", 200)],
        ),
    )

    class OkAdvisor:
        async def list(self):
            return {"models": [{"model": "qwen3:8b"}]}

        async def chat(self, **kwargs):
            return types.SimpleNamespace(
                message=types.SimpleNamespace(
                    content=json.dumps(
                        {
                            "summary": "One cross-tenant violation detected.",
                            "risk_highlights": ["u1 gained access to r1"],
                            "recommended_actions": ["Review beta tenant check"],
                        }
                    )
                )
            )

    ok_rep = asyncio.run(
        attach_advisory_summary(
            rep, OllamaClient(model="qwen3:8b", seed=42, log_dir=str(tmp_path), client=OkAdvisor())
        )
    )
    assert ok_rep.advisory is not None and ok_rep.advisory.status == "ok"
    assert ok_rep.advisory.advisory_only is True
    assert ok_rep.summary.violations == 1

    class BadAdvisor:
        async def list(self):
            return {"models": [{"model": "qwen3:8b"}]}

        async def chat(self, **kwargs):
            return types.SimpleNamespace(message=types.SimpleNamespace(content="{bad-json"))

    bad_rep = asyncio.run(
        attach_advisory_summary(
            rep,
            OllamaClient(model="qwen3:8b", seed=42, max_retries=0, log_dir=str(tmp_path), client=BadAdvisor()),
        )
    )
    assert bad_rep.advisory is not None and bad_rep.advisory.status == "invalid_output"
    assert bad_rep.summary.violations == 1


def test_cli_drift_compare_advisory_and_strict_gates_and_dashboard_matrix(tmp_path: Path):
    manifest_p = _ROOT / "benchmark" / "drift_fixtures" / "manifest.yaml"
    drift_eval = _load_drift_eval()
    report, bench_summary = drift_eval.evaluate_drift_benchmark(manifest_p)

    assert bench_summary["violation_precision"] == 1.0
    assert bench_summary["violation_recall"] == 1.0
    assert bench_summary["category_accuracy"] == 1.0
    assert bench_summary["inconclusive_exact_match"] is True
    assert bench_summary["violations_fp"] == 0

    # Persist baseline/candidate snapshots via benchmark fixture or compare via CLI
    base_p = tmp_path / "base.json"
    cand_p = tmp_path / "cand.json"
    # Build two minimal snapshots matching manifest
    base_snap = DriftSnapshot(
        environment="base",
        target="http://localhost:6101",
        policy_version="2026-12-18.v1",
        observations=[_obs("alpha_member", "beta_doc", "deny", 403)],
    )
    cand_snap = DriftSnapshot(
        environment="cand",
        target="http://localhost:6102",
        policy_version="2026-12-18.v1",
        observations=[_obs("alpha_member", "beta_doc", "allow", 200)],
    )
    base_p.write_text(base_snap.model_dump_json(), encoding="utf-8")
    cand_p.write_text(cand_snap.model_dump_json(), encoding="utf-8")

    assert bench_summary["confirmed_violations"] == 2
    assert bench_summary["suspected_findings"] == 3
    neg = drift_eval.run_drift_negative_controls()
    assert neg["passed"] is True
    assert neg["false_positive_violations"] == 0

    runner = CliRunner()
    out_j = tmp_path / "cli_drift.json"
    out_h = tmp_path / "cli_drift.html"
    # Default advisory mode exits 0 even with a violation
    res_adv = runner.invoke(
        app,
        [
            "drift",
            "compare",
            "--manifest",
            str(manifest_p),
            "--baseline",
            str(base_p),
            "--candidate",
            str(cand_p),
            "--out",
            str(out_j),
            "--report",
            str(out_h),
        ],
    )
    assert res_adv.exit_code == 0, res_adv.output
    assert out_j.is_file() and out_h.is_file()

    # Strict mode exits 1 on policy violation
    res_strict = runner.invoke(
        app,
        [
            "drift",
            "compare",
            "--manifest",
            str(manifest_p),
            "--baseline",
            str(base_p),
            "--candidate",
            str(cand_p),
            "--fail-on-violation",
        ],
    )
    assert res_strict.exit_code == 1

    # Dashboard pure matrix & upload redaction helpers
    dashboard = _load_dashboard()
    matrix_rows, detail_rows = dashboard.build_access_matrix_rows(report, tenant_filter="alpha")
    assert len(matrix_rows) == 2
    assert len(detail_rows) == 12
    parsed_up = dashboard.parse_uploaded_drift_report(out_j.read_bytes())
    assert parsed_up.summary.violations == 1
    assert "Authorization Drift Report" in render_drift_report(parsed_up)


def test_snapshot_compatibility_validation_and_duplicate_handling():
    m = _base_manifest()
    valid_b = DriftSnapshot(
        environment="base",
        target="http://localhost:6101",
        policy_version="1.0",
        observations=[_obs("u_alpha", "r_alpha", "allow", 200)],
    )

    # 1. Unsupported snapshot_version rejected by strict schema
    with pytest.raises(ValidationError):
        DriftSnapshot(snapshot_version="2.0", environment="cand", target="http://localhost:6102")  # type: ignore[arg-type]

    # 2. Policy version mismatch rejected under strict compatibility, or downgraded cleanly when opted out
    bad_pol = DriftSnapshot(
        environment="cand",
        target="http://localhost:6102",
        policy_version="0.9",
        observations=[_obs("u_alpha", "r_alpha", "allow", 200)],
    )
    with pytest.raises(ValueError, match="policy_version"):
        compare_snapshots(m, valid_b, bad_pol)

    downgraded = compare_snapshots(m, valid_b, bad_pol, strict_compatibility=False)
    by_pair = {(e.identity_id, e.resource_id): e for e in downgraded.entries}
    assert by_pair[("u_alpha", "r_alpha")].category == "inconclusive"
    assert downgraded.compatibility_issues

    # 3. Unknown observation identifier rejected cleanly
    unknown_obs = DriftSnapshot(
        environment="cand",
        target="http://localhost:6102",
        policy_version="1.0",
        observations=[_obs("u_ghost", "r_alpha", "allow", 200)],
    )
    with pytest.raises(ValueError, match="Unknown observation"):
        compare_snapshots(m, valid_b, unknown_obs)

    # 4. Duplicate observations NEVER silently overwrite — must turn inconclusive
    dup_snap = DriftSnapshot(
        environment="cand",
        target="http://localhost:6102",
        policy_version="1.0",
        observations=[
            _obs("u_alpha", "r_alpha", "allow", 200),
            _obs("u_alpha", "r_alpha", "deny", 403),
        ],
    )
    dup_rep = compare_snapshots(m, valid_b, dup_snap)
    dup_cell = {(e.identity_id, e.resource_id): e for e in dup_rep.entries}[("u_alpha", "r_alpha")]
    assert dup_cell.category == "inconclusive"
    assert dup_cell.status == "inconclusive"
    assert any("duplicate observations" in w for w in dup_rep.compatibility_issues)

    # 5. Method or path mismatch converted to inconclusive instead of misleading comparison
    bad_method_path = DriftSnapshot(
        environment="cand",
        target="http://localhost:6102",
        policy_version="1.0",
        observations=[
            ObservedAccess(
                identity_id="u_alpha",
                resource_id="r_alpha",
                method="POST",
                path="/alpha/item",
                decision="allow",
                http_status=200,
            ),
            ObservedAccess(
                identity_id="u_alpha",
                resource_id="r_beta",
                method="GET",
                path="/wrong/path",
                decision="allow",
                http_status=200,
            ),
        ],
    )
    mp_rep = compare_snapshots(m, valid_b, bad_method_path)
    mp_by = {(e.identity_id, e.resource_id): e for e in mp_rep.entries}
    assert mp_by[("u_alpha", "r_alpha")].category == "inconclusive"
    assert mp_by[("u_alpha", "r_beta")].category == "inconclusive"
    assert mp_rep.summary.violations == 0


@respx.mock
def test_response_classification_edge_cases_treat_ambiguous_outcomes_inconclusive():
    m = DriftManifest(
        policy_version="1.0",
        name="resp-edge-cases",
        identities=[DriftIdentity(id="u1", role="member", tenant="alpha")],
        resources=[
            DriftResource(id="r_404_amb", path="/missing", tenant="alpha"),
            DriftResource(id="r_404_exp", path="/stealth", tenant="alpha"),
            DriftResource(id="r_204_get", path="/nocontent", tenant="alpha", response_kind="json_object"),
            DriftResource(id="r_204_ok", path="/ping", tenant="alpha", response_kind="empty_ok"),
            DriftResource(id="r_empty_list", path="/items", tenant="alpha", response_kind="collection"),
            DriftResource(id="r_empty_wrap", path="/wrapped", tenant="alpha", response_kind="collection"),
            DriftResource(id="r_login_html", path="/portal", tenant="alpha"),
            DriftResource(id="r_soft_err", path="/soft", tenant="alpha"),
            DriftResource(id="r_bad_json", path="/broken", tenant="alpha"),
            DriftResource(
                id="r_status_mismatch",
                path="/create-ish",
                tenant="alpha",
                required_fields=["id"],
            ),
            DriftResource(id="r_timeout", path="/slow", tenant="alpha"),
        ],
        expected_policies=[
            ExpectedDecision(identity_id="u1", resource_id="r_404_exp", expected_decision="deny", expected_status_codes=[404]),
            ExpectedDecision(identity_id="u1", resource_id="r_status_mismatch", expected_decision="allow", expected_status_codes=[201]),
        ],
    )
    base = "http://localhost:6195"
    respx.get(f"{base}/missing").mock(return_value=Response(404, json={"detail": "Not found"}))
    respx.get(f"{base}/stealth").mock(return_value=Response(404, json={"detail": "Hidden"}))
    respx.get(f"{base}/nocontent").mock(return_value=Response(204, text=""))
    respx.get(f"{base}/ping").mock(return_value=Response(204, text=""))
    respx.get(f"{base}/items").mock(return_value=Response(200, json=[]))
    respx.get(f"{base}/wrapped").mock(return_value=Response(200, json={"items": [], "total": 0}))
    respx.get(f"{base}/portal").mock(
        return_value=Response(200, text="<!doctype html><form>Sign In</form>", headers={"Content-Type": "text/html"})
    )
    respx.get(f"{base}/soft").mock(return_value=Response(200, json={"ok": False, "message": "Access denied"}))
    respx.get(f"{base}/broken").mock(return_value=Response(200, text="{malformed"))
    respx.get(f"{base}/create-ish").mock(return_value=Response(200, json={"id": 1}))
    respx.get(f"{base}/slow").mock(side_effect=httpx.ReadTimeout("timeout"))

    snap = asyncio.run(
        probe_manifest_environment(m, base, environment="edge", headers_by_identity={"u1": {}}, rate_limit_per_s=0)
    )
    obs = {o.resource_id: o for o in snap.observations}
    assert obs["r_404_amb"].decision == "inconclusive" and "404" in obs["r_404_amb"].reason
    assert obs["r_404_exp"].decision == "deny" and obs["r_404_exp"].reason == "http-404"
    assert obs["r_204_get"].decision == "inconclusive" and "204" in obs["r_204_get"].reason
    assert obs["r_204_ok"].decision == "allow" and obs["r_204_ok"].reason == "http-204"
    assert obs["r_empty_list"].decision == "inconclusive" and "empty-collection" in obs["r_empty_list"].reason
    assert obs["r_empty_wrap"].decision == "inconclusive" and "empty-collection" in obs["r_empty_wrap"].reason
    assert obs["r_login_html"].decision == "inconclusive" and "login" in obs["r_login_html"].reason
    assert obs["r_soft_err"].decision == "inconclusive" and "soft-error" in obs["r_soft_err"].reason
    assert obs["r_bad_json"].decision == "inconclusive" and obs["r_bad_json"].reason == "malformed-json"
    assert obs["r_status_mismatch"].decision == "inconclusive" and "unexpected-allow-status" in obs["r_status_mismatch"].reason
    assert obs["r_timeout"].decision == "inconclusive" and "timeout" in obs["r_timeout"].reason


def test_approval_validation_rejects_conflicts_duplicates_and_policy_overrides():
    ident = [DriftIdentity(id="u1", role="member", tenant="alpha")]
    res = [DriftResource(id="r1", path="/r1", tenant="alpha")]

    # Mismatched policy_version rejected
    with pytest.raises(ValidationError, match="policy_version"):
        DriftManifest(
            policy_version="2.0",
            name="stale-app",
            identities=ident,
            resources=res,
            expected_policies=[ExpectedDecision(identity_id="u1", resource_id="r1", expected_decision="allow")],
            approved_changes=[
                ApprovedPolicyChange(
                    id="c1",
                    policy_version="1.0",
                    identity_id="u1",
                    resource_id="r1",
                    from_decision="deny",
                    to_decision="allow",
                    approved_by="sec",
                    reason="old approval",
                )
            ],
        )

    # Approval contradicting expected_decision='deny' rejected
    with pytest.raises(ValidationError, match="conflicts with expected_policies"):
        DriftManifest(
            policy_version="1.0",
            name="override-deny",
            identities=ident,
            resources=res,
            expected_policies=[ExpectedDecision(identity_id="u1", resource_id="r1", expected_decision="deny")],
            approved_changes=[
                ApprovedPolicyChange(
                    id="c1",
                    policy_version="1.0",
                    identity_id="u1",
                    resource_id="r1",
                    from_decision="deny",
                    to_decision="allow",
                    approved_by="sec",
                    reason="sneaky override",
                )
            ],
        )

    # Duplicate/conflicting approvals rejected
    with pytest.raises(ValidationError, match=r"Conflicting approved_changes|Duplicate approved_changes"):
        DriftManifest(
            policy_version="1.0",
            name="dup-app",
            identities=ident,
            resources=res,
            expected_policies=[ExpectedDecision(identity_id="u1", resource_id="r1", expected_decision="allow")],
            approved_changes=[
                ApprovedPolicyChange(
                    id="c1",
                    policy_version="1.0",
                    identity_id="u1",
                    resource_id="r1",
                    from_decision="deny",
                    to_decision="allow",
                    approved_by="sec",
                    reason="first",
                ),
                ApprovedPolicyChange(
                    id="c2",
                    policy_version="1.0",
                    identity_id="u1",
                    resource_id="r1",
                    from_decision="missing",
                    to_decision="deny",
                    approved_by="sec",
                    reason="conflict",
                ),
            ],
        )

    # Defense-in-depth inside comparator if model_construct bypassed validators
    bypassed = DriftManifest.model_construct(
        manifest_version="1.0",
        policy_version="2.0",
        name="bypassed",
        description="",
        policy_coverage="mandatory_resources",
        identities=ident,
        resources=res,
        expected_policies=[ExpectedDecision(identity_id="u1", resource_id="r1", expected_decision="deny")],
        approved_changes=[
            ApprovedPolicyChange(
                id="stale",
                policy_version="1.0",
                identity_id="u1",
                resource_id="r1",
                from_decision="deny",
                to_decision="allow",
                approved_by="sec",
                reason="stale",
            )
        ],
    )
    rep = compare_snapshots(
        bypassed,
        DriftSnapshot(environment="a", target="http://localhost:6101", policy_version="2.0", observations=[_obs("u1", "r1", "deny", 403)]),
        DriftSnapshot(environment="b", target="http://localhost:6102", policy_version="2.0", observations=[_obs("u1", "r1", "allow", 200)]),
    )
    assert rep.entries[0].is_violation is True
    assert rep.entries[0].status == "suspected"
    assert rep.summary.confirmed_violations == 0

    # With verified protected-resource body evidence, violation promotes cleanly to confirmed
    rep_confirmed = compare_snapshots(
        bypassed,
        DriftSnapshot(environment="a", target="http://localhost:6101", policy_version="2.0", observations=[_obs("u1", "r1", "deny", 403)]),
        DriftSnapshot(
            environment="b",
            target="http://localhost:6102",
            policy_version="2.0",
            observations=[
                ObservedAccess(
                    identity_id="u1",
                    resource_id="r1",
                    decision="allow",
                    http_status=200,
                    evidence_verified=True,
                    evidence=Evidence(
                        request_method="GET",
                        request_url="http://localhost:6102/r1",
                        response_status=200,
                        response_body=json.dumps({"id": "rec-1", "tenant": "alpha"}),
                        curl_repro="curl -X GET http://localhost:6102/r1",
                    ),
                )
            ],
        ),
    )
    assert rep_confirmed.entries[0].is_violation is True
    assert rep_confirmed.entries[0].status == "confirmed"
    assert rep_confirmed.summary.confirmed_violations == 1


@respx.mock
def test_read_only_collection_default_and_cli_exit_codes(tmp_path: Path):
    write_manifest = DriftManifest(
        policy_version="1.0",
        name="write-gate",
        identities=[DriftIdentity(id="u1", role="member", tenant="alpha")],
        resources=[DriftResource(id="r_del", method="DELETE", path="/alpha/item", tenant="alpha")],
        expected_policies=[ExpectedDecision(identity_id="u1", resource_id="r_del", expected_decision="allow")],
    )
    m_path = tmp_path / "write_manifest.json"
    m_path.write_text(write_manifest.model_dump_json(), encoding="utf-8")

    base = "http://localhost:6196"
    respx.delete(f"{base}/alpha/item").mock(return_value=Response(204, text=""))

    # Default probe refuses state-changing DELETE method
    with pytest.raises(ValueError, match="state-changing"):
        asyncio.run(
            probe_manifest_environment(write_manifest, base, environment="loc", headers_by_identity={"u1": {}})
        )
    # allow_state_changing=True without confirm_authorized=True ALSO refused
    with pytest.raises(ValueError, match="confirm_authorized"):
        asyncio.run(
            probe_manifest_environment(
                write_manifest,
                base,
                environment="loc",
                headers_by_identity={"u1": {}},
                allow_state_changing=True,
                confirm_authorized=False,
            )
        )
    # Double opt-in succeeds cleanly and classifies DELETE 204 as allow
    ok_snap = asyncio.run(
        probe_manifest_environment(
            write_manifest,
            base,
            environment="loc",
            headers_by_identity={"u1": {}},
            allow_state_changing=True,
            confirm_authorized=True,
            rate_limit_per_s=0,
        )
    )
    assert ok_snap.observations[0].decision == "allow"

    runner = CliRunner()
    # CLI probe refuses write manifest without --allow-writes (exit 4)
    res_no_writes = runner.invoke(
        app,
        ["drift", "probe", "-m", str(m_path), "-u", base, "-o", str(tmp_path / "s.json")],
    )
    assert res_no_writes.exit_code == 4

    # CLI compare completeness gate (exit 3) & incompatible input (exit 4)
    ro_manifest = _ROOT / "benchmark" / "drift_fixtures" / "manifest.yaml"
    inc_b = tmp_path / "inc_b.json"
    inc_c = tmp_path / "inc_c.json"
    inc_b.write_text(
        DriftSnapshot(environment="b", target=base, policy_version="2026-12-18.v1").model_dump_json(),
        encoding="utf-8",
    )
    inc_c.write_text(
        DriftSnapshot(environment="c", target=base, policy_version="2026-12-18.v1").model_dump_json(),
        encoding="utf-8",
    )
    res_inc = runner.invoke(
        app,
        ["drift", "compare", "-m", str(ro_manifest), "-b", str(inc_b), "-c", str(inc_c), "--fail-on-inconclusive"],
    )
    assert res_inc.exit_code == 3

    bad_ver = tmp_path / "bad_ver.json"
    bad_ver.write_text(
        DriftSnapshot(environment="c", target=base, policy_version="wrong-ver").model_dump_json(),
        encoding="utf-8",
    )
    res_incompat = runner.invoke(
        app,
        ["drift", "compare", "-m", str(ro_manifest), "-b", str(inc_b), "-c", str(bad_ver)],
    )
    assert res_incompat.exit_code == 4


def test_strict_completeness_and_cli_manifest_validation_regressions(tmp_path: Path):
    # 1. Empty identities or resources rejected explicitly (model ValidationError + CLI exit 4)
    with pytest.raises(ValidationError):
        DriftManifest(
            policy_version="1.0",
            name="no-idents",
            identities=[],
            resources=[DriftResource(id="r1", path="/r1", tenant="alpha")],
        )
    with pytest.raises(ValidationError):
        DriftManifest(
            policy_version="1.0",
            name="no-resources",
            identities=[DriftIdentity(id="u1", role="member", tenant="alpha")],
            resources=[],
        )

    runner = CliRunner()
    empty_m = tmp_path / "empty_manifest.yaml"
    empty_m.write_text(
        json.dumps(
            {
                "policy_version": "1.0",
                "name": "empty",
                "identities": [],
                "resources": [],
            }
        ),
        encoding="utf-8",
    )
    snap_ok_a = tmp_path / "snap_a.json"
    snap_ok_b = tmp_path / "snap_b.json"
    snap_ok_a.write_text(
        DriftSnapshot(
            environment="a",
            target="http://localhost:6101",
            policy_version="1.0",
            observations=[
                ObservedAccess(
                    identity_id="u1",
                    resource_id="r1",
                    decision="allow",
                    http_status=200,
                    evidence_verified=True,
                )
            ],
        ).model_dump_json(),
        encoding="utf-8",
    )
    snap_ok_b.write_text(snap_ok_a.read_text(encoding="utf-8"), encoding="utf-8")

    res_empty = runner.invoke(
        app,
        ["drift", "compare", "-m", str(empty_m), "-b", str(snap_ok_a), "-c", str(snap_ok_b), "--strict-complete"],
    )
    assert res_empty.exit_code == 4

    # 2. Unmodeled mandatory cell fails --strict-complete (exit 3), preserves advisory (exit 0)
    unmodeled_m = DriftManifest(
        policy_version="1.0",
        name="unmodeled-mandatory",
        identities=[DriftIdentity(id="u1", role="member", tenant="alpha")],
        resources=[DriftResource(id="r1", path="/r1", tenant="alpha", mandatory=True)],
        expected_policies=[],
    )
    unm_path = tmp_path / "unm_manifest.json"
    unm_path.write_text(unmodeled_m.model_dump_json(), encoding="utf-8")

    res_adv = runner.invoke(
        app,
        ["drift", "compare", "-m", str(unm_path), "-b", str(snap_ok_a), "-c", str(snap_ok_b)],
    )
    assert res_adv.exit_code == 0

    res_strict_unm = runner.invoke(
        app,
        ["drift", "compare", "-m", str(unm_path), "-b", str(snap_ok_a), "-c", str(snap_ok_b), "--strict-complete"],
    )
    assert res_strict_unm.exit_code == 3

    # 3. Missing observation on mandatory cell fails --strict-complete (exit 3), preserves advisory (exit 0)
    modeled_m = DriftManifest(
        policy_version="1.0",
        name="modeled-mandatory",
        identities=[DriftIdentity(id="u1", role="member", tenant="alpha")],
        resources=[
            DriftResource(id="r1", path="/r1", tenant="alpha", mandatory=True),
            DriftResource(id="r_opt", path="/opt", tenant="alpha", mandatory=False),
        ],
        expected_policies=[
            ExpectedDecision(identity_id="u1", resource_id="r1", expected_decision="allow")
        ],
    )
    mod_path = tmp_path / "mod_manifest.json"
    mod_path.write_text(modeled_m.model_dump_json(), encoding="utf-8")

    empty_obs_b = tmp_path / "empty_obs_b.json"
    empty_obs_b.write_text(
        DriftSnapshot(environment="b", target="http://localhost:6102", policy_version="1.0").model_dump_json(),
        encoding="utf-8",
    )
    res_miss_adv = runner.invoke(
        app,
        ["drift", "compare", "-m", str(mod_path), "-b", str(snap_ok_a), "-c", str(empty_obs_b)],
    )
    assert res_miss_adv.exit_code == 0
    res_miss_strict = runner.invoke(
        app,
        ["drift", "compare", "-m", str(mod_path), "-b", str(snap_ok_a), "-c", str(empty_obs_b), "--strict-complete"],
    )
    assert res_miss_strict.exit_code == 3

    # 4. Insufficient evidence (inconclusive) on mandatory cell fails --strict-complete (exit 3)
    bad_ev_snap = tmp_path / "bad_ev.json"
    bad_ev_snap.write_text(
        DriftSnapshot(
            environment="b",
            target="http://localhost:6102",
            policy_version="1.0",
            observations=[
                ObservedAccess(
                    identity_id="u1",
                    resource_id="r1",
                    decision="allow",
                    http_status=200,
                    evidence=Evidence(
                        request_method="GET",
                        request_url="http://localhost:6102/r1",
                        response_status=200,
                        response_body=json.dumps({"message": "Generic gateway ok"}),
                        curl_repro="curl -X GET http://localhost:6102/r1",
                    ),
                )
            ],
        ).model_dump_json(),
        encoding="utf-8",
    )
    res_insuff = runner.invoke(
        app,
        ["drift", "compare", "-m", str(mod_path), "-b", str(snap_ok_a), "-c", str(bad_ev_snap), "--strict-complete"],
    )
    assert res_insuff.exit_code == 3

    # 5. Complete mandatory cell with verified Evidence + observed optional resource passes --strict-complete (exit 0)
    complete_b = tmp_path / "complete_b.json"
    complete_b.write_text(
        DriftSnapshot(
            environment="b",
            target="http://localhost:6102",
            policy_version="1.0",
            observations=[
                ObservedAccess(
                    identity_id="u1",
                    resource_id="r1",
                    decision="allow",
                    http_status=200,
                    evidence_verified=True,
                    evidence=Evidence(
                        request_method="GET",
                        request_url="http://localhost:6102/r1",
                        response_status=200,
                        response_body=json.dumps({"id": "rec-1", "tenant": "alpha"}),
                        curl_repro="curl -X GET http://localhost:6102/r1",
                    ),
                ),
                ObservedAccess(
                    identity_id="u1",
                    resource_id="r_opt",
                    decision="allow",
                    http_status=200,
                    evidence_verified=True,
                    evidence=Evidence(
                        request_method="GET",
                        request_url="http://localhost:6102/opt",
                        response_status=200,
                        response_body=json.dumps({"id": "opt-1", "tenant": "alpha"}),
                        curl_repro="curl -X GET http://localhost:6102/opt",
                    ),
                ),
            ],
        ).model_dump_json(),
        encoding="utf-8",
    )
    complete_a = tmp_path / "complete_a.json"
    complete_a.write_text(complete_b.read_text(encoding="utf-8"), encoding="utf-8")
    res_clean = runner.invoke(
        app,
        ["drift", "compare", "-m", str(mod_path), "-b", str(complete_a), "-c", str(complete_b), "--strict-complete"],
    )
    assert res_clean.exit_code == 0, res_clean.output

    # Claiming evidence_verified=True alone in imported JSON without Evidence MUST fail --strict-complete (exit 3)
    res_unverified_claim = runner.invoke(
        app,
        ["drift", "compare", "-m", str(mod_path), "-b", str(snap_ok_a), "-c", str(snap_ok_b), "--strict-complete"],
    )
    assert res_unverified_claim.exit_code == 3


@respx.mock
def test_protected_resource_evidence_requirements_and_spoof_guards():
    m = DriftManifest(
        policy_version="1.0",
        name="evidence-hardening",
        identities=[DriftIdentity(id="u_other", role="member", tenant="alpha")],
        resources=[
            DriftResource(
                id="r_generic",
                path="/beta/secret",
                tenant="beta",
                classification="tenant_private",
            ),
            DriftResource(
                id="r_arbitrary",
                path="/beta/arbitrary",
                tenant="beta",
                classification="admin",
            ),
            DriftResource(
                id="r_strict_doc",
                path="/beta/docs/doc-9",
                tenant="beta",
                classification="tenant_private",
                expected_resource_ids=["doc-9"],
                required_fields=["doc", "owner"],
                expected_fields={"tenant": "beta"},
            ),
            DriftResource(
                id="r_mismatch_auto",
                path="/orders/order-9",
                tenant="beta",
                classification="tenant_private",
            ),
            DriftResource(
                id="r_login_json",
                path="/beta/profile",
                tenant="beta",
                classification="tenant_private",
            ),
        ],
        expected_policies=[
            ExpectedDecision(identity_id="u_other", resource_id=rid, expected_decision="deny")
            for rid in ("r_generic", "r_arbitrary", "r_strict_doc", "r_mismatch_auto", "r_login_json")
        ],
    )
    base_b = "http://localhost:6197"
    respx.get(f"{base_b}/beta/secret").mock(return_value=Response(200, json={"message": "Welcome to API v2"}))
    respx.get(f"{base_b}/beta/arbitrary").mock(return_value=Response(200, json={"foo": "bar", "count": 3}))
    respx.get(f"{base_b}/beta/docs/doc-9").mock(
        return_value=Response(200, json={"doc": "doc-1", "owner": "u_beta", "tenant": "beta"})
    )
    respx.get(f"{base_b}/orders/order-9").mock(
        return_value=Response(200, json={"id": "order-1", "tenant": "beta"})
    )
    respx.get(f"{base_b}/beta/profile").mock(
        return_value=Response(200, json={"authenticated": False, "status": "ok"})
    )

    cand_snap = asyncio.run(
        probe_manifest_environment(m, base_b, environment="cand", headers_by_identity={"u_other": {}}, rate_limit_per_s=0)
    )
    by_r = {o.resource_id: o for o in cand_snap.observations}
    assert by_r["r_generic"].decision == "inconclusive" and "generic" in by_r["r_generic"].reason
    assert by_r["r_arbitrary"].decision == "inconclusive" and "insufficient-protected-resource-evidence" in by_r["r_arbitrary"].reason
    assert by_r["r_strict_doc"].decision == "inconclusive" and "mismatched-resource-id" in by_r["r_strict_doc"].reason
    assert by_r["r_mismatch_auto"].decision == "inconclusive" and "mismatched-resource-id" in by_r["r_mismatch_auto"].reason
    assert by_r["r_login_json"].decision == "inconclusive" and "login-response" in by_r["r_login_json"].reason

    base_snap = DriftSnapshot(
        environment="base",
        target="http://localhost:6196",
        policy_version="1.0",
        observations=[_obs("u_other", rid, "deny", 403) for rid in by_r],
    )
    rep = compare_snapshots(m, base_snap, cand_snap)
    assert rep.summary.violations == 0
    assert rep.summary.confirmed_violations == 0
    assert rep.summary.inconclusive == 5

    # Positive configured-evidence verification confirms a violation cleanly
    respx.get(f"{base_b}/beta/docs/doc-9").mock(
        return_value=Response(200, json={"doc": "doc-9", "owner": "u_beta", "tenant": "beta"})
    )
    cand_leak = asyncio.run(
        probe_manifest_environment(m, base_b, environment="cand", headers_by_identity={"u_other": {}}, rate_limit_per_s=0)
    )
    rep_leak = compare_snapshots(m, base_snap, cand_leak)
    leak_entry = next(e for e in rep_leak.entries if e.resource_id == "r_strict_doc")
    assert leak_entry.is_violation is True
    assert leak_entry.status == "confirmed"
    assert rep_leak.summary.confirmed_violations == 1

    # Saved snapshot claiming allow with NO body proof never yields confirmed violation
    compact_cand = DriftSnapshot(
        environment="cand",
        target=base_b,
        policy_version="1.0",
        observations=[_obs("u_other", "r_strict_doc", "allow", 200)],
    )
    rep_unconfirmed = compare_snapshots(m, base_snap, compact_cand)
    unconf_entry = next(e for e in rep_unconfirmed.entries if e.resource_id == "r_strict_doc")
    assert unconf_entry.is_violation is True
    assert unconf_entry.status == "suspected"
    assert rep_unconfirmed.summary.confirmed_violations == 0

    # Saved snapshot claiming allow whose attached body is generic JSON gets downgraded to inconclusive
    spoofed_cand = DriftSnapshot(
        environment="cand",
        target=base_b,
        policy_version="1.0",
        observations=[
            ObservedAccess(
                identity_id="u_other",
                resource_id="r_strict_doc",
                decision="allow",
                http_status=200,
                evidence=Evidence(
                    request_method="GET",
                    request_url=f"{base_b}/beta/docs/doc-9",
                    response_status=200,
                    response_body=json.dumps({"message": "Welcome gateway"}),
                    curl_repro=f"curl -X GET {base_b}/beta/docs/doc-9",
                ),
            )
        ],
    )
    rep_spoofed = compare_snapshots(m, base_snap, spoofed_cand)
    spoof_entry = next(e for e in rep_spoofed.entries if e.resource_id == "r_strict_doc")
    assert spoof_entry.category == "inconclusive"
    assert spoof_entry.status == "inconclusive"
    assert spoof_entry.is_violation is False
    assert rep_spoofed.summary.violations == 0


def test_strict_completeness_rejects_missing_and_contradictory_evidence(tmp_path: Path):
    m = DriftManifest(
        policy_version="1.0",
        name="strict-evidence-gate",
        identities=[
            DriftIdentity(id="u_allow", role="member", tenant="alpha"),
            DriftIdentity(id="u_deny", role="member", tenant="beta"),
        ],
        resources=[DriftResource(id="r1", path="/alpha/doc-1", tenant="alpha")],
        expected_policies=[
            ExpectedDecision(identity_id="u_allow", resource_id="r1", expected_decision="allow"),
            ExpectedDecision(identity_id="u_deny", resource_id="r1", expected_decision="deny"),
        ],
    )
    m_path = tmp_path / "manifest.json"
    m_path.write_text(m.model_dump_json(), encoding="utf-8")

    # 1. Missing evidence on BOTH unchanged_allow and unchanged_deny (even with spoofed evidence_verified=True)
    snap_missing_ev = DriftSnapshot(
        environment="env",
        target="http://localhost:6101",
        policy_version="1.0",
        observations=[
            ObservedAccess(
                identity_id="u_allow",
                resource_id="r1",
                decision="allow",
                http_status=200,
                evidence_verified=True,
                evidence=None,
            ),
            ObservedAccess(
                identity_id="u_deny",
                resource_id="r1",
                decision="deny",
                http_status=403,
                evidence_verified=True,
                evidence=None,
            ),
        ],
    )
    rep_no_ev = compare_snapshots(m, snap_missing_ev, snap_missing_ev)
    assert rep_no_ev.summary.unchanged_allow == 1
    assert rep_no_ev.summary.unchanged_deny == 1
    assert rep_no_ev.summary.mandatory_insufficient_evidence == 2
    assert rep_no_ev.summary.mandatory_incomplete == 2
    assert all(e.status == "suspected" for e in rep_no_ev.entries)
    assert all(not e.baseline_evidence_verified and not e.candidate_evidence_verified for e in rep_no_ev.entries)

    b_p = tmp_path / "no_ev_b.json"
    c_p = tmp_path / "no_ev_c.json"
    b_p.write_text(snap_missing_ev.model_dump_json(), encoding="utf-8")
    c_p.write_text(snap_missing_ev.model_dump_json(), encoding="utf-8")

    runner = CliRunner()
    res_adv = runner.invoke(app, ["drift", "compare", "-m", str(m_path), "-b", str(b_p), "-c", str(c_p)])
    assert res_adv.exit_code == 0
    res_strict = runner.invoke(
        app, ["drift", "compare", "-m", str(m_path), "-b", str(b_p), "-c", str(c_p), "--strict-complete"]
    )
    assert res_strict.exit_code == 3

    # 2. Contradictory status, method, resource path, and decision vs Evidence
    contradictory = DriftSnapshot(
        environment="cand",
        target="http://localhost:6101",
        policy_version="1.0",
        observations=[
            # Status mismatch: http_status=200 vs evidence.response_status=403
            ObservedAccess(
                identity_id="u_allow",
                resource_id="r1",
                decision="allow",
                http_status=200,
                evidence=Evidence(
                    request_method="GET",
                    request_url="http://localhost:6101/alpha/doc-1",
                    response_status=403,
                    response_body=json.dumps({"error": "forbidden"}),
                    curl_repro="curl -X GET http://localhost:6101/alpha/doc-1",
                ),
            ),
            # Method / URL mismatch: claims deny, URL is wrong resource (/public/ping) with 200 body
            ObservedAccess(
                identity_id="u_deny",
                resource_id="r1",
                decision="deny",
                http_status=200,
                evidence=Evidence(
                    request_method="POST",
                    request_url="http://localhost:6101/public/ping",
                    response_status=200,
                    response_body=json.dumps({"id": "doc-1", "tenant": "alpha"}),
                    curl_repro="curl -X POST http://localhost:6101/public/ping",
                ),
            ),
        ],
    )
    valid_snap = DriftSnapshot(
        environment="base",
        target="http://localhost:6101",
        policy_version="1.0",
        observations=[
            ObservedAccess(
                identity_id="u_allow",
                resource_id="r1",
                decision="allow",
                http_status=200,
                evidence=Evidence(
                    request_method="GET",
                    request_url="http://localhost:6101/alpha/doc-1",
                    response_status=200,
                    response_body=json.dumps({"id": "doc-1", "tenant": "alpha"}),
                    curl_repro="curl -X GET http://localhost:6101/alpha/doc-1",
                ),
            ),
            ObservedAccess(
                identity_id="u_deny",
                resource_id="r1",
                decision="deny",
                http_status=403,
                evidence=Evidence(
                    request_method="GET",
                    request_url="http://localhost:6101/alpha/doc-1",
                    response_status=403,
                    response_body=json.dumps({"error": "forbidden"}),
                    curl_repro="curl -X GET http://localhost:6101/alpha/doc-1",
                ),
            ),
        ],
    )
    rep_contra = compare_snapshots(m, valid_snap, contradictory)
    assert rep_contra.summary.inconclusive == 2
    assert rep_contra.summary.mandatory_incomplete == 2
    assert len(rep_contra.compatibility_issues) >= 2

    vb_p = tmp_path / "valid_b.json"
    bad_c_p = tmp_path / "contra_c.json"
    vb_p.write_text(valid_snap.model_dump_json(), encoding="utf-8")
    bad_c_p.write_text(contradictory.model_dump_json(), encoding="utf-8")
    res_contra_strict = runner.invoke(
        app, ["drift", "compare", "-m", str(m_path), "-b", str(vb_p), "-c", str(bad_c_p), "--strict-complete"]
    )
    assert res_contra_strict.exit_code == 3


@respx.mock
def test_authentication_validity_anonymous_and_expired_sessions_never_report_deny(tmp_path: Path):
    m = DriftManifest(
        policy_version="1.0",
        name="auth-validity",
        require_identity_validity=True,
        identities=[
            DriftIdentity(
                id="u_valid",
                role="member",
                tenant="beta",
                username="synth_beta",
                whoami_path="/auth/me",
                expected_subject="synth_beta",
                validity_fields={"active": True},
            ),
            DriftIdentity(
                id="u_anon",
                role="anonymous",
                tenant="public",
                anonymous=True,
            ),
        ],
        resources=[DriftResource(id="r_alpha", path="/alpha/docs/doc-1", tenant="alpha")],
        expected_policies=[
            ExpectedDecision(identity_id="u_valid", resource_id="r_alpha", expected_decision="deny"),
            ExpectedDecision(identity_id="u_anon", resource_id="r_alpha", expected_decision="deny", expected_status_codes=[401]),
        ],
    )
    m_path = tmp_path / "auth_manifest.json"
    m_path.write_text(m.model_dump_json(), encoding="utf-8")

    base_a = "http://localhost:6191"
    base_b = "http://localhost:6192"
    tok_valid = "synth-" + "valid-tok"
    tok_expired = "synth-" + "expired-tok"

    # Baseline: both u_valid (genuine 403) and u_anon (explicit anonymous 401) are valid denials
    respx.get(f"{base_a}/auth/me").mock(return_value=Response(200, json={"username": "synth_beta", "active": True}))
    respx.get(f"{base_a}/alpha/docs/doc-1").mock(
        side_effect=lambda req: (
            Response(403, json={"error": "forbidden"})
            if req.headers.get("authorization")
            else Response(401, json={"error": "login required"})
        )
    )

    # Candidate 1 (valid auth + genuine 403 denial): passes --strict-complete cleanly (exit 0)
    respx.get(f"{base_b}/auth/me").mock(return_value=Response(200, json={"username": "synth_beta", "active": True}))
    respx.get(f"{base_b}/alpha/docs/doc-1").mock(
        side_effect=lambda req: (
            Response(403, json={"error": "forbidden"})
            if req.headers.get("authorization")
            else Response(401, json={"error": "login required"})
        )
    )

    snap_a = asyncio.run(
        probe_manifest_environment(m, base_a, environment="base", headers_by_identity={"u_valid": {"Authorization": f"Bearer {tok_valid}"}}, rate_limit_per_s=0)
    )
    snap_b_ok = asyncio.run(
        probe_manifest_environment(m, base_b, environment="cand-ok", headers_by_identity={"u_valid": {"Authorization": f"Bearer {tok_valid}"}}, rate_limit_per_s=0)
    )
    rep_ok = compare_snapshots(m, snap_a, snap_b_ok)
    assert rep_ok.summary.unchanged_deny == 2
    assert rep_ok.summary.mandatory_incomplete == 0
    assert rep_ok.summary.mandatory_invalid_identity == 0
    assert all(e.status == "confirmed" for e in rep_ok.entries)

    sa_p = tmp_path / "auth_a.json"
    sb_ok_p = tmp_path / "auth_b_ok.json"
    sa_p.write_text(snap_a.model_dump_json(), encoding="utf-8")
    sb_ok_p.write_text(snap_b_ok.model_dump_json(), encoding="utf-8")

    runner = CliRunner()
    res_valid = runner.invoke(
        app, ["drift", "compare", "-m", str(m_path), "-b", str(sa_p), "-c", str(sb_ok_p), "--strict-complete"]
    )
    assert res_valid.exit_code == 0, res_valid.output

    # Candidate 2: u_valid has expired session on /auth/me (401) -> NEVER verified as unchanged_deny -> exit 3
    respx.get(f"{base_b}/auth/me").mock(return_value=Response(401, json={"error": "token_expired"}))
    snap_b_exp = asyncio.run(
        probe_manifest_environment(m, base_b, environment="cand-exp", headers_by_identity={"u_valid": {"Authorization": f"Bearer {tok_expired}"}}, rate_limit_per_s=0)
    )
    assert snap_b_exp.identity_validity["u_valid"].status == "expired"
    rep_exp = compare_snapshots(m, snap_a, snap_b_exp)
    by_exp = {e.identity_id: e for e in rep_exp.entries}
    assert by_exp["u_valid"].category == "inconclusive"
    assert by_exp["u_valid"].category != "unchanged_deny"
    assert by_exp["u_anon"].category == "unchanged_deny"
    assert rep_exp.summary.mandatory_invalid_identity == 1
    assert rep_exp.summary.mandatory_incomplete == 1

    sb_exp_p = tmp_path / "auth_b_exp.json"
    sb_exp_p.write_text(snap_b_exp.model_dump_json(), encoding="utf-8")
    res_exp_strict = runner.invoke(
        app, ["drift", "compare", "-m", str(m_path), "-b", str(sa_p), "-c", str(sb_exp_p), "--strict-complete"]
    )
    assert res_exp_strict.exit_code == 3

    # Even without whoami_path configured, raw 401 in resource probe invalidates authenticated identity
    no_whoami_m = DriftManifest(
        policy_version="1.0",
        name="auth-401-no-whoami",
        identities=[DriftIdentity(id="u_valid", role="member", tenant="beta")],
        resources=[
            DriftResource(id="r1", path="/alpha/docs/doc-1", tenant="alpha"),
            DriftResource(id="r2", path="/alpha/docs/doc-2", tenant="alpha"),
        ],
        expected_policies=[
            ExpectedDecision(identity_id="u_valid", resource_id="r1", expected_decision="deny"),
            ExpectedDecision(identity_id="u_valid", resource_id="r2", expected_decision="deny"),
        ],
    )
    respx.get(f"{base_b}/alpha/docs/doc-1").mock(return_value=Response(401, json={"error": "expired"}))
    respx.get(f"{base_b}/alpha/docs/doc-2").mock(return_value=Response(403, json={"error": "forbidden"}))
    snap_401 = asyncio.run(
        probe_manifest_environment(no_whoami_m, base_b, environment="cand-401", headers_by_identity={"u_valid": {"Authorization": f"Bearer {tok_expired}"}}, rate_limit_per_s=0)
    )
    # 401 invalidated the session -> neither r1 nor r2 may be reported as verified deny
    assert all(o.decision == "inconclusive" for o in snap_401.observations)
    rep_401 = compare_snapshots(no_whoami_m, snap_401, snap_401)
    assert rep_401.summary.unchanged_deny == 0
    assert rep_401.summary.mandatory_invalid_identity == 2


@respx.mock
def test_sanitized_stripped_snapshot_hmac_attestation_workflow(tmp_path: Path):
    m = DriftManifest(
        policy_version="1.0",
        name="stripped-trust",
        require_identity_validity=True,
        identities=[DriftIdentity(id="u1", role="member", tenant="alpha",
                                  whoami_path="/auth/me", expected_subject="alice")],
        resources=[DriftResource(id="r1", path="/alpha/docs/doc-1", tenant="alpha")],
        expected_policies=[ExpectedDecision(identity_id="u1", resource_id="r1", expected_decision="allow")],
    )
    m_path = tmp_path / "m.json"
    m_path.write_text(m.model_dump_json(), encoding="utf-8")

    base = "http://localhost:6193"
    respx.get(f"{base}/auth/me").mock(return_value=Response(200, json={"username": "alice"}))
    respx.get(f"{base}/alpha/docs/doc-1").mock(
        return_value=Response(200, json={"id": "doc-1", "tenant": "alpha"})
    )
    raw_snap = asyncio.run(
        probe_manifest_environment(m, base, environment="staging", headers_by_identity={"u1": {}}, rate_limit_per_s=0)
    )

    att_key = "synth-attest-" + "signing-material-32bytes"
    stripped_a = write_snapshot(
        raw_snap,
        tmp_path / "stripped_a.json",
        strip_evidence=True,
        attestation_key=att_key,
        attestation_key_id="ci-staging",
    )
    stripped_b = write_snapshot(
        raw_snap,
        tmp_path / "stripped_b.json",
        strip_evidence=True,
        attestation_key=att_key,
        attestation_key_id="ci-staging",
    )
    parsed_stripped = json.loads(stripped_a.read_text(encoding="utf-8"))
    assert parsed_stripped["observations"][0]["evidence"] is None
    assert len(parsed_stripped["observations"][0]["evidence_sha256"]) == 64
    assert parsed_stripped["attestation"]["scheme"] == "hmac-sha256"

    # With matching attestation key, --strict-complete verifies cleanly (exit 0)
    runner = CliRunner()
    res_ok = runner.invoke(
        app,
        [
            "drift",
            "compare",
            "-m",
            str(m_path),
            "-b",
            str(stripped_a),
            "-c",
            str(stripped_b),
            "--attestation-key",
            att_key,
            "--strict-complete",
        ],
    )
    assert res_ok.exit_code == 0, res_ok.output

    # Without attestation key, stripped snapshots are NOT trusted under --strict-complete (exit 3)
    res_nokey = runner.invoke(
        app,
        ["drift", "compare", "-m", str(m_path), "-b", str(stripped_a), "-c", str(stripped_b), "--strict-complete"],
    )
    assert res_nokey.exit_code == 3

    # Tampering with an attested stripped snapshot is rejected (exit 4)
    tampered_data = json.loads(stripped_b.read_text(encoding="utf-8"))
    tampered_data["observations"][0]["decision"] = "deny"
    tampered_p = tmp_path / "tampered_b.json"
    tampered_p.write_text(json.dumps(tampered_data), encoding="utf-8")
    res_tampered = runner.invoke(
        app,
        [
            "drift",
            "compare",
            "-m",
            str(m_path),
            "-b",
            str(stripped_a),
            "-c",
            str(tampered_p),
            "--attestation-key",
            att_key,
            "--strict-complete",
        ],
    )
    assert res_tampered.exit_code == 4


@pytest.mark.parametrize("mutation", [
    {"http_status": 401},
    {"evidence": {"response_status": 401}},
    {"http_status": 401, "evidence": {"response_status": 401}},
    {"http_status": 403, "evidence": {"response_status": 403}},
    {"evidence": {"response_body": '<html><form>Login</form></html>'}},
    {"evidence": {"response_body": '{"login_required": true}'}},
    {"evidence": {"response_body": '{"username": "other", "active": true}'}},
    {"evidence": {"response_body": '{"username": true, "active": true}'}},
    {"evidence": {"response_body": '{"username": "alice", "active": false}'}},
    {"evidence": {"response_body": '{"username": "alice"}'}},
    {"identity_id": "other"},
    {"observed_subject": "other"},
    {"authenticated": False},
    {"status": "unverified"},
    {"evidence": {"request_method": "POST"}},
    {"evidence": {"request_url": "http://localhost:9999/auth/me"}},
    {"evidence": {"request_url": "http://localhost:6195/wrong"}},
    {"check_path": "/wrong"},
    {"evidence": None},
    None,
])
@respx.mock
def test_imported_identity_evidence_strict_complete(tmp_path: Path, mutation):
    m = DriftManifest(
        name="imported-validity", policy_version="1.0", require_identity_validity=True,
        identities=[DriftIdentity(id="u1", role="member", tenant="alpha",
                                  whoami_path="/auth/me", expected_subject="alice",
                                  validity_fields={"active": True})],
        resources=[DriftResource(id="r1", path="/private", tenant="alpha")],
        expected_policies=[ExpectedDecision(identity_id="u1", resource_id="r1", expected_decision="deny")],
    )
    base = "http://localhost:6195"
    respx.get(f"{base}/auth/me").mock(return_value=Response(200, json={"sub": "123", "username": "alice", "active": True}))
    respx.get(f"{base}/private").mock(return_value=Response(403, json={"error": "forbidden"}))
    snap = asyncio.run(probe_manifest_environment(
        m, base, environment="test", headers_by_identity={"u1": {}}, rate_limit_per_s=0,
    ))
    assert compare_snapshots(m, snap, snap).summary.mandatory_incomplete == 0
    data = json.loads(snap.model_dump_json())
    if mutation is None:
        data["identity_validity"] = {}
    else:
        validity = data["identity_validity"]["u1"]
        for key, value in mutation.items():
            if key == "evidence" and value is not None:
                validity[key].update(value)
            else:
                validity[key] = value
    imported = DriftSnapshot.model_validate(data)
    for baseline, candidate in [(snap, imported), (imported, snap)]:
        report = compare_snapshots(m, baseline, candidate)
        assert report.summary.mandatory_incomplete == 1
        assert report.summary.mandatory_invalid_identity == 1
        assert report.entries[0].status != "confirmed"
        paths = [tmp_path / name for name in ("manifest.json", "baseline.json", "candidate.json")]
        for path, model in zip(paths, (m, baseline, candidate), strict=True):
            path.write_text(model.model_dump_json(), encoding="utf-8")
        result = CliRunner().invoke(app, [
            "drift", "compare", "-m", str(paths[0]), "-b", str(paths[1]),
            "-c", str(paths[2]), "--strict-complete",
        ])
        assert result.exit_code == 3, result.output
