"""Tests for the isolated local authorized fixture + negative-control benchmark (Phase 4)."""

import importlib.util
import sys
from pathlib import Path

_ROOT = Path(__file__).resolve().parent.parent
if str(_ROOT) not in sys.path:
    sys.path.insert(0, str(_ROOT))


def _load_local_eval():
    spec = importlib.util.spec_from_file_location("local_eval", _ROOT / "benchmark" / "local_eval.py")
    mod = importlib.util.module_from_spec(spec)
    sys.modules["local_eval"] = mod
    spec.loader.exec_module(mod)
    return mod


def test_local_fixture_eval_with_negative_controls():
    local_eval = _load_local_eval()
    scan_result, summary = local_eval.run_local_fixture_eval()

    assert summary["tp"] == 8
    assert summary["fp"] == 0
    assert summary["fn"] == 1
    assert summary["inconclusive"] == 1
    assert summary["precision"] == 1.0
    assert len(scan_result.findings) == 8
    assert summary["missed_vuln_ids"] == ["lab-mass-assignment-blindspot"]
    assert scan_result.provenance == "local-fixture-mocked"
    # Verify negative controls did not produce findings.
    finding_paths = {f.endpoint.path for f in scan_result.findings}
    assert "/vaults/{vault_id}" not in finding_paths
    assert "/admin/audit" not in finding_paths
    assert "/safe-search" not in finding_paths
    assert "/flaky/{flaky_id}" not in finding_paths


def test_heldout_eval_confirmed_suspected_inconclusive_and_negative_controls():
    local_eval = _load_local_eval()
    scan_result, summary = local_eval.run_heldout_eval()

    assert summary["tp"] == 4
    assert summary["fp"] == 0
    assert summary["fn"] == 0
    assert summary["confirmed"] == 1
    assert summary["suspected"] == 3
    assert summary["inconclusive"] == 1
    assert summary["all_matched"] == {
        "tp": 4, "fp": 0, "fn": 0, "precision": 1.0, "recall": 1.0, "f1": 1.0,
    }
    assert summary["confirmed_only"] == {
        "tp": 1, "fp": 0, "fn": 3, "precision": 1.0, "recall": 0.25, "f1": 0.4,
    }
    assert summary["ambiguous_finding_matches"] == []
    assert summary["ambiguous_gt_matches"] == []
    assert scan_result.provenance == "heldout-synthetic-mocked"

    statuses = {f.endpoint.path: f.status for f in scan_result.findings}
    assert statuses["/invoices/{invoice_id}"] == "confirmed"
    assert statuses["/reports/{report_id}"] == "suspected"
    assert statuses["/internal/stats"] == "suspected"
    assert statuses["/lookup"] == "suspected"
    assert scan_result.inconclusive_checks[0].reason == "oracle:inconclusive"
    assert scan_result.inconclusive_checks[0].endpoint.path == "/drafts/{draft_id}"

    # Strong JWT, 403 secret endpoint, escaped echo, and rate-limited / must not fire.
    assert "/secrets/{secret_id}" not in statuses
    assert "/echo" not in statuses
    assert "/" not in statuses
    assert not any(f.scanner in ("jwt", "misconfig", "rate_limit") for f in scan_result.findings)
