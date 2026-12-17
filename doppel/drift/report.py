"""Privacy-redacted JSON and self-contained HTML reporting for DriftReport (v1.2.0)."""

from __future__ import annotations

from pathlib import Path
from types import SimpleNamespace

import jinja2

from doppel.core.privacy import Redactor, write_private_text
from doppel.drift.comparator import redact_drift_report
from doppel.drift.models import DriftEntry, DriftManifest, DriftReport

_DIR = Path(__file__).resolve().parent
_TEMPLATE = "template.html"


def _environment() -> jinja2.Environment:
    loader: jinja2.BaseLoader
    if (_DIR / _TEMPLATE).is_file():
        loader = jinja2.FileSystemLoader(str(_DIR))
    else:
        loader = jinja2.PackageLoader("doppel.drift", "")
    return jinja2.Environment(
        loader=loader,
        autoescape=jinja2.select_autoescape(["html", "htm"]),
        trim_blocks=True,
        lstrip_blocks=True,
    )


def _cell_css_class(entry: DriftEntry) -> str:
    if entry.is_violation or entry.category == "unexpected_access_gain":
        return "cell-viol"
    if entry.category == "broken_expected_access":
        return "cell-brk"
    if entry.category == "approved_change":
        return "cell-app"
    if entry.category == "inconclusive":
        return "cell-inc"
    if entry.category in ("unmodeled_change", "unchanged_unmodeled"):
        return "cell-unm"
    return "cell-ok"


def render_drift_report(
    report: DriftReport,
    *,
    manifest: DriftManifest | None = None,
    generated_at: str | None = None,
    redactor: Redactor | None = None,
    raw_evidence: bool = False,
) -> str:
    """Render a DriftReport to a self-contained HTML string (redacted by default)."""
    active = Redactor.noop() if raw_evidence else (redactor or Redactor())
    safe_report = report if raw_evidence else redact_drift_report(report, redactor=active)

    if manifest is not None:
        identities = [
            SimpleNamespace(id=i.id, role=i.role, tenant=i.tenant) for i in manifest.identities
        ]
        resources = [
            SimpleNamespace(id=r.id, method=r.method.upper(), path=r.path, tenant=r.tenant)
            for r in manifest.resources
        ]
    else:
        seen_i: dict[str, object] = {}
        seen_r: dict[str, object] = {}
        for e in safe_report.entries:
            seen_i.setdefault(e.identity_id, SimpleNamespace(id=e.identity_id, role=e.role, tenant=e.tenant))
            seen_r.setdefault(
                e.resource_id,
                SimpleNamespace(id=e.resource_id, method=e.method, path=e.resource_path, tenant=e.resource_tenant),
            )
        identities = list(seen_i.values())
        resources = list(seen_r.values())

    matrix = {(e.identity_id, e.resource_id): e for e in safe_report.entries}
    notable = [
        e for e in safe_report.entries if e.category not in ("unchanged_allow", "unchanged_deny")
    ]
    template = _environment().get_template(_TEMPLATE)
    return template.render(
        r=safe_report,
        identities=identities,
        resources=resources,
        matrix=matrix,
        notable=notable,
        cell_class=_cell_css_class,
        generated_at=generated_at,
    )


def write_drift_report(
    report: DriftReport,
    out_path: Path | str,
    *,
    manifest: DriftManifest | None = None,
    generated_at: str | None = None,
    redactor: Redactor | None = None,
    raw_evidence: bool = False,
) -> Path:
    """Write redacted HTML drift report to disk cleanly."""
    html = render_drift_report(
        report,
        manifest=manifest,
        generated_at=generated_at,
        redactor=redactor,
        raw_evidence=raw_evidence,
    )
    return write_private_text(Path(out_path), html, restrict_permissions=raw_evidence)


def write_drift_json(
    report: DriftReport,
    out_path: Path | str,
    *,
    redactor: Redactor | None = None,
    raw_evidence: bool = False,
) -> Path:
    """Write redacted JSON drift report to disk cleanly."""
    active = Redactor.noop() if raw_evidence else (redactor or Redactor())
    safe_report = report if raw_evidence else redact_drift_report(report, redactor=active)
    return write_private_text(
        Path(out_path),
        safe_report.model_dump_json(indent=2),
        restrict_permissions=raw_evidence,
    )
