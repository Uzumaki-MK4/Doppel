"""Doppel Streamlit dashboard (BRAIN.md D28).

A thin, read-only offline consumer of saved assessment artifacts: it presents
the committed `benchmark/results/*.json` runs, ground-truth evaluation, and
redacted HTML reports without performing any active network scanning or LLM calls.

Run:  streamlit run dashboard.py

All Streamlit calls live inside `main()`; the data-prep helpers above it are pure
(no `st.`) so they can be unit-tested without the Streamlit runtime, and handle
missing or empty result directories gracefully.
"""

from __future__ import annotations

import importlib.util
import json
import logging
import sys
from pathlib import Path
from typing import Any

import yaml

from doppel.core.models import ScanResult
from doppel.core.privacy import Redactor

_log = logging.getLogger(__name__)

ROOT = Path(__file__).resolve().parent
BENCH = ROOT / "benchmark"
RESULTS = BENCH / "results"
MAX_UPLOAD_BYTES = 5 * 1024 * 1024

# Canonical arm order for the ablation.
ARM_ORDER = ["static", "ai", "ai_repair", "full", "zap", "crapi"]
ARM_LABEL = {
    "static": "Static payloads",
    "ai": "AI payloads",
    "ai_repair": "AI + self-repair",
    "full": "Full (BOLA engine)",
    "zap": "OWASP ZAP (baseline)",
    "crapi": "crAPI (2nd target)",
}


def _load_run_eval():
    """Load benchmark/run_eval.py by path (it is a script dir, not a package)."""
    spec = importlib.util.spec_from_file_location("run_eval", BENCH / "run_eval.py")
    module = importlib.util.module_from_spec(spec)
    sys.modules["run_eval"] = module  # dataclass annotation resolution needs it registered
    spec.loader.exec_module(module)
    return module


def load_result(path: Path) -> ScanResult:
    return ScanResult.model_validate_json(path.read_text(encoding="utf-8"))


def apply_display_redaction(result: ScanResult) -> ScanResult:
    """Apply default privacy redaction before displaying saved or uploaded artifacts."""
    return Redactor().redact_scan_result(result)


def parse_uploaded_result(raw_bytes: bytes, *, max_bytes: int = MAX_UPLOAD_BYTES) -> ScanResult:
    """Parse and redact an uploaded ScanResult JSON safely with a bounded size limit."""
    if len(raw_bytes) > max_bytes:
        raise ValueError(f"Uploaded file exceeds {max_bytes // (1024 * 1024)} MB limit.")
    parsed = ScanResult.model_validate_json(raw_bytes.decode("utf-8"))
    return apply_display_redaction(parsed)


def load_ground_truth_safe(
    run_eval, path: Path | None = None
) -> tuple[Any | None, str | None]:
    """Load ground_truth.yaml gracefully, returning (gt, error_message)."""
    target_path = path or run_eval.DEFAULT_GROUND_TRUTH
    if not Path(target_path).is_file():
        return None, f"Ground truth file not found at {target_path}."
    try:
        return run_eval.load_ground_truth(Path(target_path)), None
    except (OSError, ValueError, yaml.YAMLError) as exc:
        return None, f"Could not load ground truth ({target_path}): {exc}"


def arm_result_paths(results_dir: Path | None = None) -> list[Path]:
    """The canonical arm JSONs, in ARM_ORDER, that actually exist on disk."""
    base = results_dir or RESULTS
    out = []
    for stem in ARM_ORDER:
        p = base / f"{stem}.json"
        if p.exists():
            out.append(p)
    return out


def ablation_rows(run_eval, gt, paths: list[Path]) -> list[dict]:
    """Score each arm against the ground truth -> one plain-dict row per arm."""
    rows, _warnings = safe_ablation_rows(run_eval, gt, paths)
    return rows


def safe_ablation_rows(
    run_eval, gt, paths: list[Path]
) -> tuple[list[dict], list[str]]:
    """Score each arm safely, degrading gracefully if ground truth or a file is missing/invalid."""
    rows: list[dict] = []
    warnings: list[str] = []
    for path in paths:
        try:
            result = load_result(path)
        except (OSError, ValueError, UnicodeDecodeError) as exc:
            warnings.append(f"Skipping {path.name}: {exc}")
            continue
        if gt is None:
            rows.append(
                {
                    "Arm": ARM_LABEL.get(path.stem, path.stem),
                    "Target": result.target,
                    "Known": None,
                    "TP": None,
                    "FP": None,
                    "FN": None,
                    "Precision": None,
                    "Recall": None,
                    "F1": None,
                    "Requests": result.requests_sent if result.requests_sent else None,
                    "Provenance": result.provenance or "saved-artifact",
                    "_stem": path.stem,
                }
            )
            continue
        try:
            m = run_eval.evaluate(path.stem, result, gt)
        except (ValueError, TypeError, KeyError) as exc:
            warnings.append(f"Could not score {path.name}: {exc}")
            continue
        rows.append(
            {
                "Arm": ARM_LABEL.get(path.stem, path.stem),
                "Target": m.target,
                "Known": len(gt.for_target(m.target)),
                "TP": m.tp,
                "FP": m.fp,
                "FN": m.fn,
                "Precision": round(m.precision, 2),
                "Recall": round(m.recall, 2),
                "F1": round(m.f1, 2),
                "Requests": m.requests_sent if m.requests_sent else None,  # None -> n/a
                "Provenance": f"{m.provenance} ({m.recorded_at})" if m.recorded_at else m.provenance,
                "_stem": path.stem,
            }
        )
    return rows, warnings


def bola_findings(result: ScanResult) -> list:
    return [f for f in result.findings if f.scanner == "bola" and f.ai_trace is not None]


def parse_oracle(raw_response: str) -> dict:
    """Best-effort parse of the schema-validated oracle response for display."""
    try:
        return json.loads(raw_response)
    except (ValueError, TypeError):
        return {}


# --------------------------------------------------------------------------- #
# Streamlit UI (everything below touches st.*; kept out of the pure helpers)
# --------------------------------------------------------------------------- #
def main() -> None:  # pragma: no cover - exercised by `streamlit run`, not pytest
    import streamlit as st

    from doppel.report.generator import render_report

    st.set_page_config(page_title="Doppel", page_icon="🛡️", layout="wide")
    run_eval = _load_run_eval()
    gt, gt_err = load_ground_truth_safe(run_eval)
    paths = arm_result_paths()

    st.title("🛡️ Doppel")
    st.caption(
        "AI-assisted API authorization assessment — surfacing 200-OK BOLA/IDOR leaks "
        "with deterministic gates, schema-constrained LLM verdicts, and computed heuristic scores."
    )
    st.info(
        "Offline read-only portfolio showcase — active scanning, outbound HTTP, and LLM "
        "execution are disabled. Panels load saved redacted artifacts (`benchmark/results/`).",
        icon="📴",
    )
    if gt_err:
        st.warning(gt_err)

    rows, eval_warnings = safe_ablation_rows(run_eval, gt, paths)
    for warn in eval_warnings:
        st.warning(warn)

    vampi = {r["_stem"]: r for r in rows if r.get("Target") == "vampi" and r.get("Recall") is not None}
    c1, c2, c3 = st.columns(3)
    if "full" in vampi:
        c1.metric(
            "Historical v1.0 Full — recall",
            f"{vampi['full']['Recall']:.2f}",
            help="8/12 VAmPI vulns, 0 FP (measured 2026-09-13)",
        )
    if "zap" in vampi:
        c2.metric(
            "Historical OWASP ZAP — recall",
            f"{vampi['zap']['Recall']:.2f}",
            delta=f"{(vampi['zap']['Recall'] - vampi['full']['Recall']):+.2f} vs Full"
            if "full" in vampi
            else None,
            help="ZAP 2.17.0 baseline (measured 2026-09-13)",
        )
    if "full" in vampi:
        c3.metric("Historical v1.0 Full — precision", f"{vampi['full']['Precision']:.2f}")

    # Optional read-only upload when saved files are missing or for offline inspection.
    uploaded_result: ScanResult | None = None
    with st.sidebar:
        st.subheader("Offline Artifact Viewer")
        st.caption("Upload a saved `ScanResult` JSON (read-only, redacted on load).")
        up = st.file_uploader("Upload ScanResult JSON", type=["json"])
        if up is not None:
            try:
                uploaded_result = parse_uploaded_result(up.getvalue())
                st.success(f"Loaded {len(uploaded_result.findings)} findings from {up.name}.")
            except (ValueError, UnicodeDecodeError) as exc:
                st.error(f"Invalid ScanResult JSON: {exc}")

    tab_abl, tab_find, tab_bola, tab_report, tab_about = st.tabs(
        ["📊 Ablation", "🔍 Findings", "🧠 BOLA deep-dive", "📄 Report", "📖 About"]
    )

    # ---- Ablation ----
    with tab_abl:
        st.subheader("Historical v1.0 ablation — precision / recall / F1 vs ground truth")
        if not rows:
            st.warning(
                "No saved benchmark results found in `benchmark/results/`. "
                "You can still inspect a saved `ScanResult` JSON via the sidebar uploader."
            )
        else:
            table = [
                {
                    k: ("n/a" if v is None else v)
                    for k, v in r.items()
                    if not k.startswith("_")
                }
                for r in rows
            ]
            st.dataframe(table, use_container_width=True, hide_index=True)
            st.caption(
                "Recall = TP / known vulns for that target. Precision = TP / (TP+FP). "
                "ZAP's request count is not in its report (n/a). Historical v1.0 measurements "
                "were recorded 2026-09-13 on local VAmPI/crAPI containers."
            )
            scored_vampi = [r for r in rows if r.get("Target") == "vampi" and r.get("Recall") is not None]
            if scored_vampi:
                st.markdown("**Recall by arm** — VAmPI (12 known vulns: 8 detectable, 4 blind spots)")
                for r in scored_vampi:
                    st.progress(r["Recall"], text=f"{r['Arm']} — {r['Recall']:.2f}")

    # Build available result sources (saved arms + optional uploaded artifact).
    result_sources: dict[str, ScanResult] = {}
    for p in paths:
        try:
            result_sources[ARM_LABEL.get(p.stem, p.stem)] = apply_display_redaction(load_result(p))
        except (OSError, ValueError, UnicodeDecodeError) as exc:
            _log.debug("Skipped result file %s: %s", p.name, exc)
    if uploaded_result is not None:
        result_sources["Uploaded ScanResult"] = uploaded_result

    # ---- Findings explorer ----
    with tab_find:
        if not result_sources:
            st.info("No saved results available. Place result JSONs in `benchmark/results/` or upload one in the sidebar.")
        else:
            default_idx = (
                list(result_sources).index(ARM_LABEL["full"])
                if ARM_LABEL["full"] in result_sources
                else 0
            )
            pick = st.selectbox("Result artifact", list(result_sources), index=default_idx)
            result = result_sources[pick]
            counts = result.severity_counts()
            st.write(
                f"**{len(result.findings)}** findings · "
                + " · ".join(f"{k} {v}" for k, v in counts.items() if v)
                + f" · {len(result.inconclusive_checks)} inconclusive"
                + f" · {result.requests_sent or 'n/a'} requests · model {result.model} seed {result.seed}"
            )
            if not result.findings:
                st.info("This result artifact contains 0 findings.")
            for f in result.findings:
                with st.expander(
                    f"{f.severity.value.upper()} · {f.status.upper()} · {f.owasp_id} · {f.title}"
                ):
                    st.markdown(
                        f"`{f.endpoint.method} {f.endpoint.path}` · scanner **{f.scanner}** · "
                        f"status **{f.status}** · heuristic score **{f.confidence:.2f}**"
                    )
                    st.markdown(f"**What:** {f.description}")
                    st.markdown(f"**Fix:** {f.remediation}")
                    if f.ai_trace and f.ai_trace.signals:
                        st.caption("Heuristic confidence signals (weighted mean; not a calibrated probability)")
                        for name, value in f.ai_trace.signals.items():
                            st.progress(value, text=f"{name.replace('_', ' ')} — {value:.2f}")
                    st.code(f.evidence.curl_repro, language="bash")
                    st.text(f"HTTP {f.evidence.response_status}")
                    st.code((f.evidence.response_body or "")[:2000], language="json")

    # ---- BOLA deep-dive ----
    with tab_bola:
        st.subheader("Semantic BOLA adjudication")
        st.caption(
            "A cross-user access returning 200 OK looks normal to a status scanner. "
            "Doppel runs deterministic gates first, invokes a schema-constrained LLM oracle only "
            "on ambiguous cases, and computes a heuristic score from measurable signals."
        )
        pool = [f for res in result_sources.values() for f in bola_findings(res)]
        if not pool:
            st.info("No AI-adjudicated BOLA findings in the loaded artifacts.")
        else:
            f = pool[
                st.selectbox(
                    "BOLA finding",
                    range(len(pool)),
                    format_func=lambda i: f"{pool[i].endpoint.method} {pool[i].endpoint.path} ({pool[i].id})",
                )
            ]
            oracle = parse_oracle(f.ai_trace.raw_response)
            m1, m2, m3 = st.columns(3)
            m1.metric("Heuristic score", f"{f.confidence:.2f}")
            m2.metric("Oracle verdict", "LEAK" if oracle.get("is_leak") else "—")
            m3.metric("Model / seed", f"{f.ai_trace.model} · {f.ai_trace.seed}")
            st.markdown("**Heuristic confidence signals** (weighted mean; not a calibrated probability):")
            for name, value in f.ai_trace.signals.items():
                st.progress(value, text=f"{name.replace('_', ' ')} — {value:.2f}")
            if oracle.get("leaked_fields"):
                st.markdown(f"**Leaked fields:** `{', '.join(oracle['leaked_fields'])}`")
            if oracle.get("reasoning"):
                st.markdown(f"**Oracle reasoning:** {oracle['reasoning']}")
            with st.expander("Oracle prompt (redacted untrusted bodies)"):
                st.code(f.ai_trace.prompt[:6000])
            with st.expander("Cross-access response (redacted)"):
                st.code(f.evidence.curl_repro, language="bash")
                st.code((f.evidence.response_body or "")[:3000], language="json")

    # ---- Report ----
    with tab_report:
        if not result_sources:
            st.info("No result artifacts available to render an HTML report.")
        else:
            default_idx = (
                list(result_sources).index(ARM_LABEL["full"])
                if ARM_LABEL["full"] in result_sources
                else 0
            )
            pick = st.selectbox("Report for artifact", list(result_sources), index=default_idx, key="report_arm")
            html = render_report(result_sources[pick])
            slug = pick.lower().replace(" ", "_")
            st.download_button(
                "⬇️ Download redacted HTML report",
                html,
                file_name=f"doppel_{slug}.html",
                mime="text/html",
            )
            st.components.v1.html(html, height=680, scrolling=True)

    # ---- About ----
    with tab_about:
        st.markdown(
            "### What this is\n"
            "Doppel parses an OpenAPI spec, performs authorized two-user testing against local/allowlisted "
            "targets, and uses a **locally-hosted LLM** under deterministic gates and strict schemas to "
            "adjudicate `200 OK` cross-user reads (BOLA/IDOR).\n\n"
            "### Defensible design properties\n"
            "- **Privacy-first defaults** — credentials, cookies, tokens, sensitive query parameters, and "
            "personal data fields are redacted across exports, reports, cassettes, and logs unless raw evidence is opted in.\n"
            "- **Transport-boundary scope guard** — scheme, host, port, and redirects are validated on every outbound request.\n"
            "- **Deterministic first, LLM second** — cheap gates clear or mark insufficient evidence inconclusive without calling the model.\n"
            "- **Heuristic scoring** — confidence is a weighted signal score in `[0, 1]`, not a calibrated probability.\n\n"
            "### Limitations & Authors\n"
            "Historical v1.0 VAmPI/crAPI benchmarks (2026-09-13) reflect read-side BOLA assessment on two local lab targets; "
            "write-side BOLA and automated email-claim discovery remain future work. Authors: Mayurdhvajsinh and Aachal."
        )


if __name__ == "__main__":
    main()
