"""Tests for dashboard.py's pure helpers (Day 28).

Only the non-Streamlit data-prep functions are tested (main() needs the Streamlit
runtime). Importing dashboard is cheap: streamlit is imported inside main(), not at
module top, and the `if __name__ == "__main__"` guard keeps main() from running on
import. These exercise the committed result JSONs + ground truth.
"""

import importlib.util
from pathlib import Path

_ROOT = Path(__file__).resolve().parent.parent
_spec = importlib.util.spec_from_file_location("dashboard", _ROOT / "dashboard.py")
dashboard = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(dashboard)

run_eval = dashboard._load_run_eval()
GT = run_eval.load_ground_truth()


def test_parse_oracle_valid_and_invalid():
    assert dashboard.parse_oracle('{"is_leak": true, "leaked_fields": ["secret"]}')["is_leak"] is True
    assert dashboard.parse_oracle("not json") == {}
    assert dashboard.parse_oracle(None) == {}


def test_arm_result_paths_exist_and_ordered():
    paths = dashboard.arm_result_paths()
    stems = [p.stem for p in paths]
    assert stems, "no arm result files found"
    assert all(s in dashboard.ARM_ORDER for s in stems)
    # order follows ARM_ORDER
    assert stems == [s for s in dashboard.ARM_ORDER if s in stems]


def test_load_result_full_arm():
    full = _ROOT / "benchmark" / "results" / "full.json"
    result = dashboard.load_result(full)
    assert result.target.endswith(":5000")
    assert len(result.findings) == 8


def test_bola_findings_have_ai_trace():
    result = dashboard.load_result(_ROOT / "benchmark" / "results" / "full.json")
    bolas = dashboard.bola_findings(result)
    assert len(bolas) == 2  # book-secret + public-user BOLA
    assert all(f.ai_trace is not None and f.ai_trace.signals for f in bolas)


def test_ablation_rows_tell_the_story():
    rows = dashboard.ablation_rows(run_eval, GT, dashboard.arm_result_paths())
    by = {r["_stem"]: r for r in rows}
    assert {"static", "full", "zap"}.issubset(by)
    # required columns present
    for col in ("Arm", "Target", "Recall", "Precision", "F1", "TP", "FP", "FN", "Requests", "Provenance"):
        assert col in rows[0]
    # the headline: Full > static > zap on recall; Full and static are clean
    assert by["full"]["Recall"] > by["static"]["Recall"] > by["zap"]["Recall"]
    assert by["full"]["Precision"] == 1.0 and by["full"]["FP"] == 0
    assert by["zap"]["Requests"] is None  # ZAP request count not tracked -> n/a


def test_dashboard_handles_missing_results_and_ground_truth(tmp_path):
    empty_dir = tmp_path / "empty_results"
    empty_dir.mkdir()
    assert dashboard.arm_result_paths(empty_dir) == []

    gt_missing, gt_err = dashboard.load_ground_truth_safe(run_eval, tmp_path / "missing.yaml")
    assert gt_missing is None and gt_err is not None

    rows, warnings = dashboard.safe_ablation_rows(
        run_eval, None, [ _ROOT / "benchmark" / "results" / "full.json" ]
    )
    assert len(rows) == 1 and rows[0]["Recall"] is None
    assert warnings == []

    bad = tmp_path / "corrupt.json"
    bad.write_text("{not valid", encoding="utf-8")
    rows2, warnings2 = dashboard.safe_ablation_rows(run_eval, GT, [bad])
    assert rows2 == [] and len(warnings2) == 1


def test_dashboard_upload_parser_redacts_secrets_and_enforces_size():
    import json

    import pytest

    data = json.loads((_ROOT / "benchmark" / "results" / "full.json").read_text(encoding="utf-8"))
    synth_pw = "PwA_" + "12345"
    synth_bearer = "Bearer " + "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ0ZXN0In0.synthsig12345"
    if data.get("findings"):
        data["findings"][0]["evidence"]["curl_repro"] = (
            f"curl -H 'Authorization: {synth_bearer}' --data '{{\"password\":\"{synth_pw}\"}}'"
        )
    parsed = dashboard.parse_uploaded_result(json.dumps(data).encode("utf-8"))
    dumped = parsed.model_dump_json()
    assert synth_pw not in dumped
    assert "synthsig12345" not in dumped

    with pytest.raises(ValueError):
        dashboard.parse_uploaded_result(b"x" * 100, max_bytes=10)
