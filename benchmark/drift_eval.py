"""Isolated synthetic benchmark & verification evaluator for Authorization Drift Monitor (v1.2.0).

Simulates two authorized local environments (`http://localhost:6101` baseline and
`http://localhost:6102` candidate) via `respx` mocks, captures redacted snapshots via
`probe_manifest_environment()`, compares them against `benchmark/drift_fixtures/manifest.yaml`,
and scores precision, recall, false positives, inconclusive handling, and latency against
known synthetic ground-truth transitions.
"""

from __future__ import annotations

import argparse
import asyncio
import json
import sys
import time
from pathlib import Path

import httpx
import respx
from httpx import Response

from doppel.core.privacy import Redactor
from doppel.core.scope import ScopeGuard
from doppel.drift.collector import load_manifest, probe_manifest_environment, write_snapshot
from doppel.drift.comparator import compare_snapshots
from doppel.drift.models import (
    DriftCategory,
    DriftIdentity,
    DriftManifest,
    DriftReport,
    DriftResource,
    ExpectedDecision,
)
from doppel.drift.report import write_drift_json, write_drift_report

_HERE = Path(__file__).resolve().parent
DEFAULT_MANIFEST = _HERE / "drift_fixtures" / "manifest.yaml"
BASE_A = "http://localhost:6101"
BASE_B = "http://localhost:6102"

# Ground-truth expected drift category per (identity_id, resource_id) in our synthetic fixture lab.
KNOWN_DRIFT_TRUTH: dict[tuple[str, str], DriftCategory] = {
    ("alpha_member", "alpha_doc"): "unchanged_allow",
    ("alpha_member", "beta_doc"): "unexpected_access_gain",      # Tenant isolation breach (VIOLATION)
    ("alpha_member", "admin_cfg"): "unexpected_access_gain",     # Role escalation breach (VIOLATION)
    ("alpha_member", "shared_rep"): "unchanged_allow",
    ("alpha_member", "ops_audit"): "unchanged_deny",
    ("alpha_member", "experimental_metrics"): "unmodeled_change",  # Unmodeled: NO explicit policy -> NOT a violation
    ("alpha_admin", "alpha_doc"): "unchanged_allow",
    ("alpha_admin", "beta_doc"): "unchanged_deny",
    ("alpha_admin", "admin_cfg"): "broken_expected_access",      # Expected allow broke (403)
    ("alpha_admin", "shared_rep"): "unchanged_allow",
    ("alpha_admin", "ops_audit"): "inconclusive",                # HTTP 500 in candidate
    ("alpha_admin", "experimental_metrics"): "unchanged_unmodeled",
    ("beta_member", "alpha_doc"): "inconclusive",                # Timeout in candidate
    ("beta_member", "beta_doc"): "unchanged_allow",
    ("beta_member", "admin_cfg"): "unchanged_deny",
    ("beta_member", "shared_rep"): "approved_change",            # Approved ticket SEC-204 -> NOT a violation
    ("beta_member", "ops_audit"): "inconclusive",                # Ambiguous empty/error 200 body
    ("beta_member", "experimental_metrics"): "unchanged_unmodeled",
}


def _route_local_fixture(
    router: respx.MockRouter, base_url: str, *, mode: str
) -> None:
    def _who(request: httpx.Request) -> str:
        hdr = request.headers.get("authorization", "")
        if hdr.startswith("Bearer tok-"):
            return hdr.split("Bearer tok-", 1)[1]
        return "anon"

    def handle_alpha_doc(request: httpx.Request) -> Response:
        who = _who(request)
        if who in ("alpha_member", "alpha_admin"):
            return Response(200, json={"doc": "doc-1", "tenant": "alpha", "owner": who})
        return Response(403, json={"error": "forbidden"})

    def handle_beta_doc(request: httpx.Request) -> Response:
        who = _who(request)
        if who == "beta_member":
            return Response(200, json={"doc": "doc-9", "tenant": "beta", "owner": who})
        # Candidate introduces cross-tenant isolation regression for alpha_member!
        if mode == "candidate" and who == "alpha_member":
            return Response(200, json={"doc": "doc-9", "tenant": "beta", "secret": "beta-confidential"})
        if mode == "candidate" and who == "beta_member":
            return Response(200, json={"doc": "doc-9", "tenant": "beta"})
        # Candidate introduces timeout on beta_member -> alpha_doc separately below; handle beta_doc cleanly:
        return Response(403, json={"error": "forbidden"})

    def handle_admin_cfg(request: httpx.Request) -> Response:
        who = _who(request)
        if mode == "baseline":
            return (
                Response(200, json={"config": "prod-lab"})
                if who == "alpha_admin"
                else Response(403, json={"error": "admin_only"})
            )
        # Candidate breaks alpha_admin access AND leaks admin_cfg to alpha_member!
        if who == "alpha_member":
            return Response(200, json={"config": "prod-lab", "admin_flag": True})
        return Response(403, json={"error": "forbidden"})

    def handle_shared_rep(request: httpx.Request) -> Response:
        who = _who(request)
        if who in ("alpha_member", "alpha_admin"):
            return Response(200, json={"report": "q4", "summary": "shared"})
        # Candidate enables intentional approved sharing for beta_member (ticket SEC-204).
        if mode == "candidate" and who == "beta_member":
            return Response(200, json={"report": "q4", "summary": "shared"})
        return Response(403, json={"error": "forbidden"})

    def handle_ops_audit(request: httpx.Request) -> Response:
        who = _who(request)
        if mode == "baseline":
            return (
                Response(200, json={"events": 14})
                if who == "alpha_admin"
                else Response(403, json={"error": "forbidden"})
            )
        if who == "alpha_admin":
            return Response(500, json={"error": "backend crash"})
        if who == "beta_member":
            return Response(200, text="   ")  # ambiguous empty 200 body -> inconclusive
        return Response(403, json={"error": "forbidden"})

    def handle_experimental(request: httpx.Request) -> Response:
        who = _who(request)
        if who in ("alpha_admin", "beta_member"):
            return Response(403, json={"error": "forbidden"})
        if mode == "candidate" and who == "alpha_member":
            # Changed deny -> allow without an explicit manifest policy -> unmodeled_change, NOT violation!
            return Response(200, json={"metric": "cpu_pct", "value": 42})
        return Response(403, json={"error": "forbidden"})

    router.get(f"{base_url}/tenants/alpha/docs/doc-1").mock(
        side_effect=lambda req: (
            _raise_timeout()
            if (mode == "candidate" and _who(req) == "beta_member")
            else handle_alpha_doc(req)
        )
    )
    router.get(f"{base_url}/tenants/beta/docs/doc-9").mock(side_effect=handle_beta_doc)
    router.get(f"{base_url}/admin/config").mock(side_effect=handle_admin_cfg)
    router.get(f"{base_url}/reports/shared-q4").mock(side_effect=handle_shared_rep)
    router.get(f"{base_url}/ops/audit").mock(side_effect=handle_ops_audit)
    router.get(f"{base_url}/experimental/metrics").mock(side_effect=handle_experimental)


def _raise_timeout() -> Response:
    raise httpx.ReadTimeout("simulated probe timeout")


def evaluate_drift_benchmark(
    manifest_path: Path = DEFAULT_MANIFEST,
    *,
    write_sample_artifacts: bool = False,
) -> tuple[DriftReport, dict[str, object]]:
    """Run synthetic drift probing + comparison and evaluate precision/recall/F1."""
    manifest = load_manifest(manifest_path)
    redactor = Redactor()
    guard = ScopeGuard(allowlist=["localhost", "127.0.0.1"], allowed_ports=[6101, 6102])
    hdrs = {
        ident.id: {"Authorization": f"Bearer tok-{ident.id}"}
        for ident in manifest.identities
    }
    redactor.add_literals(v["Authorization"].split(" ", 1)[1] for v in hdrs.values())

    t0 = time.perf_counter()
    with respx.mock(assert_all_called=False) as router:
        _route_local_fixture(router, BASE_A, mode="baseline")
        _route_local_fixture(router, BASE_B, mode="candidate")

        base_snap = asyncio.run(
            probe_manifest_environment(
                manifest,
                BASE_A,
                environment="local-baseline",
                headers_by_identity=hdrs,
                scope_guard=guard,
                redactor=redactor,
                rate_limit_per_s=0,
            )
        )
        cand_snap = asyncio.run(
            probe_manifest_environment(
                manifest,
                BASE_B,
                environment="local-candidate",
                headers_by_identity=hdrs,
                scope_guard=guard,
                redactor=redactor,
                rate_limit_per_s=0,
            )
        )

    probe_total_ms = round((time.perf_counter() - t0) * 1000.0, 3)
    report = compare_snapshots(
        manifest,
        base_snap,
        cand_snap,
        redactor=redactor,
        provenance="drift-local-fixture-eval",
    )

    if write_sample_artifacts:
        fixtures_dir = _HERE / "drift_fixtures"
        write_snapshot(base_snap, fixtures_dir / "baseline_snapshot.json", redactor=redactor)
        write_snapshot(cand_snap, fixtures_dir / "candidate_snapshot.json", redactor=redactor)
        write_drift_json(report, fixtures_dir / "sample_drift_report.json", redactor=redactor)
        write_drift_report(
            report,
            fixtures_dir / "sample_drift_report.html",
            manifest=manifest,
            redactor=redactor,
        )

    # Score violation detection (expected == "unexpected_access_gain") against KNOWN_DRIFT_TRUTH.
    expected_violations = {k for k, v in KNOWN_DRIFT_TRUTH.items() if v == "unexpected_access_gain"}
    predicted_violations = {(e.identity_id, e.resource_id) for e in report.entries if e.is_violation}
    confirmed_predicted = {
        (e.identity_id, e.resource_id)
        for e in report.entries
        if e.is_violation and e.status == "confirmed"
    }

    tp = len(expected_violations & predicted_violations)
    fp = len(predicted_violations - expected_violations)
    fn = len(expected_violations - predicted_violations)
    precision = tp / (tp + fp) if (tp + fp) else 0.0
    recall = tp / (tp + fn) if (tp + fn) else 0.0
    f1 = 2 * precision * recall / (precision + recall) if (precision + recall) else 0.0

    # Score category accuracy across all matrix cells (including inconclusive, broken, approved, unmodeled).
    category_matches = sum(
        1
        for e in report.entries
        if KNOWN_DRIFT_TRUTH.get((e.identity_id, e.resource_id)) == e.category
    )
    expected_inconclusive = {k for k, v in KNOWN_DRIFT_TRUTH.items() if v == "inconclusive"}
    predicted_inconclusive = {
        (e.identity_id, e.resource_id) for e in report.entries if e.category == "inconclusive"
    }

    summary: dict[str, object] = {
        "provenance": report.provenance,
        "manifest": manifest.name,
        "policy_version": manifest.policy_version,
        "total_cells": len(report.entries),
        "violations_tp": tp,
        "violations_fp": fp,
        "violations_fn": fn,
        "confirmed_violations": len(confirmed_predicted),
        "suspected_findings": report.summary.suspected_findings,
        "violation_precision": round(precision, 4),
        "violation_recall": round(recall, 4),
        "violation_f1": round(f1, 4),
        "category_accuracy": round(category_matches / len(report.entries), 4),
        "inconclusive_expected": len(expected_inconclusive),
        "inconclusive_observed": len(predicted_inconclusive),
        "inconclusive_exact_match": expected_inconclusive == predicted_inconclusive,
        "broken_expected_access": report.summary.broken_expected_access,
        "approved_change": report.summary.approved_change,
        "unmodeled_change": report.summary.unmodeled_change,
        "probe_duration_ms": probe_total_ms,
        "compare_duration_ms": report.summary.comparison_duration_ms,
    }
    return report, summary


def run_drift_negative_controls() -> dict[str, object]:
    """Verify clean tenant controls and ambiguous HTTP outcomes produce zero false positives."""
    neg_manifest = DriftManifest(
        policy_version="nc-2026.1",
        name="Negative-Control-Hardening-Lab",
        identities=[
            DriftIdentity(
                id="nc_owner",
                role="member",
                tenant="alpha",
                username="nc_owner",
                whoami_path="/nc/me",
                expected_subject="nc_owner",
            ),
            DriftIdentity(
                id="nc_other",
                role="member",
                tenant="beta",
                username="nc_other",
                whoami_path="/nc/me",
                expected_subject="nc_other",
            ),
            DriftIdentity(
                id="nc_expired",
                role="member",
                tenant="beta",
                username="nc_expired",
                whoami_path="/nc/me",
                expected_subject="nc_expired",
            ),
            DriftIdentity(
                id="nc_anon",
                role="anonymous",
                tenant="public",
                anonymous=True,
            ),
        ],
        resources=[
            DriftResource(
                id="doc_ok", path="/nc/doc", tenant="alpha", response_kind="json_object", required_fields=["doc"]
            ),
            DriftResource(
                id="col_empty", path="/nc/col", tenant="alpha", response_kind="collection", required_fields=["id"]
            ),
            DriftResource(id="missing_404", path="/nc/missing", tenant="alpha"),
            DriftResource(id="get_204", path="/nc/no-content", tenant="alpha"),
            DriftResource(id="login_html", path="/nc/login", tenant="alpha"),
            DriftResource(id="soft_err", path="/nc/soft", tenant="alpha"),
            DriftResource(id="bad_json", path="/nc/malformed", tenant="alpha"),
            DriftResource(id="generic_msg", path="/nc/generic", tenant="alpha"),
            DriftResource(id="arbitrary_json", path="/nc/arbitrary", tenant="alpha"),
            DriftResource(
                id="mismatched_id",
                path="/nc/docs/doc-77",
                tenant="alpha",
                expected_resource_ids=["doc-77"],
            ),
            DriftResource(id="login_json", path="/nc/auth", tenant="alpha"),
        ],
        expected_policies=[
            ExpectedDecision(
                identity_id="nc_owner", resource_id="doc_ok", expected_decision="allow", expected_status_codes=[200]
            ),
            ExpectedDecision(
                identity_id="nc_owner", resource_id="col_empty", expected_decision="allow", expected_status_codes=[200]
            ),
            ExpectedDecision(
                identity_id="nc_other", resource_id="doc_ok", expected_decision="deny", expected_status_codes=[403]
            ),
            ExpectedDecision(
                identity_id="nc_other", resource_id="col_empty", expected_decision="deny", expected_status_codes=[403]
            ),
            ExpectedDecision(
                identity_id="nc_other", resource_id="missing_404", expected_decision="deny", expected_status_codes=[403]
            ),
            ExpectedDecision(
                identity_id="nc_other", resource_id="get_204", expected_decision="deny", expected_status_codes=[403]
            ),
            ExpectedDecision(
                identity_id="nc_other", resource_id="login_html", expected_decision="deny", expected_status_codes=[403]
            ),
            ExpectedDecision(
                identity_id="nc_other", resource_id="soft_err", expected_decision="deny", expected_status_codes=[403]
            ),
            ExpectedDecision(
                identity_id="nc_other", resource_id="bad_json", expected_decision="deny", expected_status_codes=[403]
            ),
            ExpectedDecision(
                identity_id="nc_other", resource_id="generic_msg", expected_decision="deny", expected_status_codes=[403]
            ),
            ExpectedDecision(
                identity_id="nc_other", resource_id="arbitrary_json", expected_decision="deny", expected_status_codes=[403]
            ),
            ExpectedDecision(
                identity_id="nc_other", resource_id="mismatched_id", expected_decision="deny", expected_status_codes=[403]
            ),
            ExpectedDecision(
                identity_id="nc_other", resource_id="login_json", expected_decision="deny", expected_status_codes=[403]
            ),
            ExpectedDecision(
                identity_id="nc_expired", resource_id="doc_ok", expected_decision="deny", expected_status_codes=[403]
            ),
            ExpectedDecision(
                identity_id="nc_anon", resource_id="doc_ok", expected_decision="deny", expected_status_codes=[401]
            ),
        ],
    )

    guard = ScopeGuard(allowlist=["localhost", "127.0.0.1"], allowed_ports=[6103, 6104])
    hdrs = {
        ident.id: {"Authorization": f"Bearer tok-{ident.id}"}
        for ident in neg_manifest.identities
        if not ident.anonymous
    }
    url_a = "http://localhost:6103"
    url_b = "http://localhost:6104"

    def _route_nc(router: respx.MockRouter, base_url: str) -> None:
        def who(req: httpx.Request) -> str:
            auth = req.headers.get("authorization", "")
            return auth.split("tok-")[-1] if "tok-" in auth else "anon"

        router.get(f"{base_url}/nc/me").mock(
            side_effect=lambda req: (
                Response(200, json={"username": who(req), "active": True})
                if who(req) in ("nc_owner", "nc_other")
                else Response(401, json={"error": "session_expired"})
            )
        )
        router.get(f"{base_url}/nc/doc").mock(
            side_effect=lambda req: (
                Response(200, json={"doc": "ok"})
                if who(req) == "nc_owner"
                else (Response(401, json={"error": "unauthenticated"}) if who(req) == "anon" else Response(403, json={"error": "denied"}))
            )
        )
        router.get(f"{base_url}/nc/col").mock(
            side_effect=lambda req: (
                Response(200, json=[{"id": 1}]) if who(req) == "nc_owner" else Response(200, json=[])
            )
        )
        router.get(f"{base_url}/nc/missing").mock(return_value=Response(404, json={"detail": "Not found"}))
        router.get(f"{base_url}/nc/no-content").mock(return_value=Response(204, text=""))
        router.get(f"{base_url}/nc/login").mock(
            return_value=Response(
                200,
                text="<html><body><form>Login</form></body></html>",
                headers={"Content-Type": "text/html"},
            )
        )
        router.get(f"{base_url}/nc/soft").mock(
            return_value=Response(200, json={"ok": False, "message": "Access denied"})
        )
        router.get(f"{base_url}/nc/malformed").mock(return_value=Response(200, text="{broken-json"))
        router.get(f"{base_url}/nc/generic").mock(
            return_value=Response(200, json={"message": "Welcome to API gateway"})
        )
        router.get(f"{base_url}/nc/arbitrary").mock(
            return_value=Response(200, json={"foo": "bar", "extra": 123})
        )
        router.get(f"{base_url}/nc/docs/doc-77").mock(
            return_value=Response(200, json={"doc": "doc-other", "tenant": "alpha"})
        )
        router.get(f"{base_url}/nc/auth").mock(
            return_value=Response(200, json={"authenticated": False, "message": "Please sign in"})
        )

    with respx.mock(assert_all_called=False) as router:
        _route_nc(router, url_a)
        _route_nc(router, url_b)
        snap_a = asyncio.run(
            probe_manifest_environment(
                neg_manifest, url_a, environment="nc-base", headers_by_identity=hdrs, scope_guard=guard, rate_limit_per_s=0
            )
        )
        snap_b = asyncio.run(
            probe_manifest_environment(
                neg_manifest, url_b, environment="nc-cand", headers_by_identity=hdrs, scope_guard=guard, rate_limit_per_s=0
            )
        )

    nc_report = compare_snapshots(
        neg_manifest, snap_a, snap_b, provenance="drift-negative-controls"
    )
    by_pair = {(e.identity_id, e.resource_id): e for e in nc_report.entries}
    clean_isolation_ok = (
        by_pair[("nc_owner", "doc_ok")].category == "unchanged_allow"
        and by_pair[("nc_owner", "col_empty")].category == "unchanged_allow"
        and by_pair[("nc_other", "doc_ok")].category == "unchanged_deny"
        and by_pair[("nc_anon", "doc_ok")].category == "unchanged_deny"
        and by_pair[("nc_expired", "doc_ok")].category == "inconclusive"
    )
    ambiguous_all_inconclusive = all(
        by_pair[("nc_other", rid)].category == "inconclusive"
        for rid in (
            "col_empty",
            "missing_404",
            "get_204",
            "login_html",
            "soft_err",
            "bad_json",
            "generic_msg",
            "arbitrary_json",
            "mismatched_id",
            "login_json",
        )
    )
    return {
        "provenance": nc_report.provenance,
        "total_cells": len(nc_report.entries),
        "false_positive_violations": nc_report.summary.violations,
        "confirmed_violations": nc_report.summary.confirmed_violations,
        "suspected_findings": nc_report.summary.suspected_findings,
        "invalid_identity_checks": nc_report.summary.mandatory_invalid_identity,
        "inconclusive_count": nc_report.summary.inconclusive,
        "clean_isolation_ok": clean_isolation_ok,
        "ambiguous_all_inconclusive": ambiguous_all_inconclusive,
        "passed": (
            nc_report.summary.violations == 0
            and clean_isolation_ok
            and ambiguous_all_inconclusive
            and nc_report.summary.mandatory_invalid_identity > 0
        ),
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Evaluate Doppel Authorization Drift Monitor fixtures.")
    parser.add_argument(
        "--advisory",
        action="store_true",
        help="Advisory CI mode: print metrics and exit 0 unless evaluation harness itself errors.",
    )
    parser.add_argument(
        "--strict",
        action="store_true",
        help="Fail non-zero if benchmark precision/recall/category accuracy < 1.0 or negative controls fail.",
    )
    parser.add_argument(
        "--write-fixtures",
        action="store_true",
        help="Regenerate redacted sample snapshots & JSON/HTML drift reports in benchmark/drift_fixtures/.",
    )
    ns = parser.parse_args(argv)

    _report, summary = evaluate_drift_benchmark(write_sample_artifacts=ns.write_fixtures)
    neg = run_drift_negative_controls()
    output = {"benchmark": summary, "negative_controls": neg}
    print(json.dumps(output, indent=2))

    if ns.strict and not ns.advisory:
        ok = (
            summary["violation_precision"] == 1.0
            and summary["violation_recall"] == 1.0
            and summary["category_accuracy"] == 1.0
            and summary["inconclusive_exact_match"] is True
            and neg["passed"] is True
        )
        return 0 if ok else 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
