"""HTML report generator (BRAIN.md D27).

A thin library consumer (invariant 1): turns a `ScanResult` into a single,
self-contained HTML file via jinja2 — inline CSS only, no external fonts/scripts,
so the report opens offline.

Security & privacy properties:
* **Autoescaping is ON.** Findings embed untrusted target responses; jinja2 HTML
  autoescaping renders them as inert text.
* **Redaction by default.** `render_report()` and `write_report()` apply the
  centralized `Redactor` unless `raw_evidence=True` is explicitly passed.
* **Heuristic scores are labeled honestly.** Confidence values are deterministic
  weighted signal scores, not calibrated statistical probabilities.
"""

from __future__ import annotations

from pathlib import Path

import jinja2

from doppel.core.models import ScanResult
from doppel.core.privacy import Redactor, write_private_text

_DIR = Path(__file__).resolve().parent
_TEMPLATE = "template.html"

_SEVERITY_ORDER = ["critical", "high", "medium", "low", "info"]


def _environment() -> jinja2.Environment:
    loader: jinja2.BaseLoader
    if (_DIR / _TEMPLATE).is_file():
        loader = jinja2.FileSystemLoader(str(_DIR))
    else:
        loader = jinja2.PackageLoader("doppel.report", "")
    return jinja2.Environment(
        loader=loader,
        autoescape=jinja2.select_autoescape(["html", "htm"]),  # escape untrusted bodies
        trim_blocks=True,
        lstrip_blocks=True,
    )


def render_report(
    result: ScanResult,
    *,
    generated_at: str | None = None,
    redactor: Redactor | None = None,
    raw_evidence: bool = False,
) -> str:
    """Render a ScanResult to a self-contained HTML string (redacted by default)."""
    active_redactor = Redactor.noop() if raw_evidence else (redactor or Redactor())
    safe_result = active_redactor.redact_scan_result(result)
    template = _environment().get_template(_TEMPLATE)
    return template.render(
        r=safe_result,
        severity_counts=safe_result.severity_counts(),
        severity_order=_SEVERITY_ORDER,
        generated_at=generated_at,
        n_findings=len(safe_result.findings),
        n_inconclusive=len(safe_result.inconclusive_checks),
        n_endpoints=len(safe_result.endpoints),
        n_ai=sum(1 for f in safe_result.findings if f.ai_trace is not None),
    )


def write_report(
    result: ScanResult,
    out_path: str,
    *,
    generated_at: str | None = None,
    redactor: Redactor | None = None,
    raw_evidence: bool = False,
) -> Path:
    """Render and write the HTML report; returns the path written."""
    html = render_report(
        result, generated_at=generated_at, redactor=redactor, raw_evidence=raw_evidence
    )
    return write_private_text(Path(out_path), html, restrict_permissions=raw_evidence)
