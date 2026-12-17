"""Doppel command-line interface (Typer).

Thin consumer of the engine — no business logic here (BRAIN.md invariant 1).
Exposes `parse` (table an OpenAPI spec) and `scan` (run the scanners + the
BOLA/BFLA engine, optionally writing a JSON result and/or an HTML report). All
output goes through `rich`.
"""

from __future__ import annotations

import asyncio
import json
from pathlib import Path

import httpx
import typer
import yaml
from openapi_spec_validator.exceptions import OpenAPIError
from rich.console import Console
from rich.progress import BarColumn, Progress, TextColumn, TimeElapsedColumn
from rich.table import Table

from doppel import runner
from doppel.core.http_engine import Cassette
from doppel.core.models import Endpoint, ScanResult
from doppel.core.privacy import Redactor, write_private_text
from doppel.core.scope import ScopeError, ScopeGuard
from doppel.core.spec_parser import load_spec, parse_spec
from doppel.settings import load_settings

app = typer.Typer(
    add_completion=False,
    help="Doppel — AI-assisted API authorization assessment tool.",
)
console = Console()


@app.callback()
def _root() -> None:
    """Doppel — AI-assisted API authorization assessment tool.

    A root callback keeps the subcommand style (`doppel parse ...`,
    `doppel scan ...`).
    """


@app.command()
def parse(
    source: str = typer.Argument(..., help="OpenAPI spec URL or file path."),
    confirm_authorized: bool = typer.Option(
        False,
        "--confirm-authorized",
        help="Authorize scanning a non-localhost target (invariant 7).",
    ),
    config: str = typer.Option(
        "config.yaml", "--config", help="Config YAML path (defaults are used if absent)."
    ),
) -> None:
    """Parse an OpenAPI spec and table every endpoint with its parameters."""
    settings = load_settings(config)
    guard = ScopeGuard.from_config(settings.scope)
    try:
        spec = asyncio.run(
            load_spec(
                source,
                allowlist=settings.scope.allowlist,
                confirm_authorized=confirm_authorized,
                scope_guard=guard,
            )
        )
    except ScopeError as exc:
        console.print(f"[bold red]Scope refused:[/bold red] {exc}")
        raise typer.Exit(code=2) from None
    except (
        OSError,
        ValueError,
        TypeError,
        RuntimeError,
        httpx.HTTPError,
        OpenAPIError,
        json.JSONDecodeError,
        yaml.YAMLError,
    ) as exc:  # network / file / invalid-spec errors, at the CLI boundary
        console.print(f"[bold red]Could not load spec[/bold red] ({source}): {exc}")
        raise typer.Exit(code=1) from None
    endpoints = parse_spec(spec)
    _render(endpoints, source)


def _render(endpoints: list[Endpoint], source: str) -> None:
    table = Table(title=f"Endpoints: {source}")
    table.add_column("Method", style="cyan", no_wrap=True)
    table.add_column("Path", style="white")
    table.add_column("Params (name:in:type, * = required)", style="green")
    table.add_column("Body", justify="center")
    table.add_column("Security", style="magenta")

    for ep in sorted(endpoints, key=lambda e: (e.path, e.method)):
        params = (
            ", ".join(
                f"{p.name}:{p.location}:{p.type_}{'*' if p.required else ''}"
                for p in ep.parameters
            )
            or "-"
        )
        table.add_row(
            ep.method,
            ep.path,
            params,
            "yes" if ep.request_body_schema else "-",
            ", ".join(ep.security) or "-",
        )

    console.print(table)
    console.print(f"[bold]{len(endpoints)}[/bold] endpoints parsed.")


@app.command()
def scan(
    spec: str = typer.Option(
        None, "--spec", help="OpenAPI spec URL or file path (optional with --replay)."
    ),
    dry_run: bool = typer.Option(
        False, "--dry-run", help="Run the full pipeline without vulnerability scanners."
    ),
    confirm_authorized: bool = typer.Option(
        False, "--confirm-authorized", help="Authorize a non-localhost target (invariant 7)."
    ),
    config: str = typer.Option(
        "config.yaml", "--config", help="Config YAML path (defaults are used if absent)."
    ),
    payloads: str = typer.Option(
        "static", "--payloads", help="Payload source: static | ai | both."
    ),
    repair: bool = typer.Option(
        True, "--repair/--no-repair", help="Self-repair of validation-rejected payloads (ai/both)."
    ),
    bola: bool = typer.Option(
        False, "--bola/--no-bola", help="Run the BOLA/BFLA engine (BOLA oracle uses Ollama if available)."
    ),
    deterministic: bool = typer.Option(
        False, "--deterministic", help="Disable all LLM calls (static payloads + deterministic checks only)."
    ),
    raw_evidence: bool = typer.Option(
        False,
        "--raw-evidence",
        help="Opt-in to unredacted evidence/logs/cassettes (written with 0600 permissions).",
    ),
    record: str = typer.Option(
        None, "--record", help="Record all HTTP into this cassette directory."
    ),
    replay: str = typer.Option(
        None, "--replay", help="Replay all HTTP from this cassette directory (offline)."
    ),
    out: str = typer.Option(None, "--out", help="Write the ScanResult JSON to this path."),
    report: str = typer.Option(None, "--report", help="Write a self-contained HTML report to this path."),
) -> None:
    """Scan an API for vulnerabilities. Use --dry-run for a plumbing-only pass."""
    settings = load_settings(config)
    effective_raw = raw_evidence or settings.privacy.raw_evidence

    if payloads not in ("static", "ai", "both"):
        console.print("[bold red]--payloads must be one of: static, ai, both.[/bold red]")
        raise typer.Exit(code=2)
    if record and replay:
        console.print("[bold red]Use either --record or --replay, not both.[/bold red]")
        raise typer.Exit(code=2)
    if dry_run and (record or replay):
        console.print("[bold red]Cassettes (--record/--replay) are not supported with --dry-run.[/bold red]")
        raise typer.Exit(code=2)

    if effective_raw:
        console.print(
            "[bold yellow]Warning:[/bold yellow] raw evidence mode enabled — outputs may contain "
            "unredacted credentials/tokens/personal data and will use restrictive permissions (0600)."
        )

    if replay and not spec:  # a cassette records its own spec source
        try:
            spec = Cassette.read_meta(replay).get("spec_source")
        except (OSError, json.JSONDecodeError, ValueError, KeyError) as exc:
            console.print(f"[bold red]Could not read cassette meta[/bold red] ({replay}): {exc}")
            raise typer.Exit(code=1) from None
    if not spec:
        console.print(
            "[bold red]--spec is required[/bold red] (except with --replay of a cassette that recorded it)."
        )
        raise typer.Exit(code=2)

    try:
        if dry_run:
            result = _run_dry_run(spec, settings, confirm_authorized, effective_raw)
        else:
            result = _run_scan(
                spec,
                settings,
                confirm_authorized,
                record,
                replay,
                payloads,
                repair,
                bola,
                deterministic,
                effective_raw,
            )
    except ScopeError as exc:
        console.print(f"[bold red]Scope refused:[/bold red] {exc}")
        raise typer.Exit(code=2) from None
    except (
        OSError,
        ValueError,
        TypeError,
        RuntimeError,
        httpx.HTTPError,
        OpenAPIError,
        json.JSONDecodeError,
        yaml.YAMLError,
    ) as exc:  # network / auth / spec errors, at the CLI boundary
        console.print(f"[bold red]Scan failed[/bold red] ({spec}): {exc}")
        raise typer.Exit(code=1) from None

    redactor = Redactor.from_settings(settings, raw_evidence=effective_raw)
    if dry_run:
        _render_scan_summary(result)
    else:
        _render_findings(result)
        if out:
            _write_result(out, result, redactor=redactor, raw_evidence=effective_raw)
        if report:
            _write_report(report, result, redactor=redactor, raw_evidence=effective_raw)


def _write_report(
    out: str, result: ScanResult, *, redactor: Redactor, raw_evidence: bool
) -> None:
    from datetime import datetime

    from doppel.report.generator import write_report

    path = write_report(
        result,
        out,
        generated_at=datetime.now().isoformat(timespec="seconds"),
        redactor=redactor,
        raw_evidence=raw_evidence,
    )
    console.print(f"[green]Wrote HTML report to {path}[/green]")


def _run_dry_run(
    spec: str, settings, confirm_authorized: bool, raw_evidence: bool
) -> ScanResult:
    with Progress(
        TextColumn("[progress.description]{task.description}"),
        BarColumn(),
        TextColumn("{task.completed}/{task.total}"),
        TimeElapsedColumn(),
        console=console,
    ) as progress:
        state: dict[str, object] = {"task": None}

        def on_progress(index: int, total: int, description: str) -> None:
            if state["task"] is None:
                state["task"] = progress.add_task("Touching endpoints", total=total)
            progress.update(state["task"], completed=index, description=f"Touching {description}")

        return asyncio.run(
            runner.dry_run(
                spec,
                settings,
                confirm_authorized=confirm_authorized,
                raw_evidence=raw_evidence,
                on_progress=on_progress,
            )
        )


def _render_scan_summary(result: ScanResult) -> None:
    table = Table(title="Dry-run summary")
    table.add_column("Field", style="cyan")
    table.add_column("Value", style="white")
    table.add_row("target", result.target)
    table.add_row("spec", result.spec_url)
    table.add_row("model / seed", f"{result.model} / {result.seed}")
    table.add_row("endpoints touched", str(len(result.endpoints)))
    table.add_row("requests sent", str(result.requests_sent))
    table.add_row("findings", str(len(result.findings)))
    console.print(table)
    console.print("[green]Dry-run complete. Plumbing works end to end.[/green]")


_SEVERITY_STYLE = {
    "critical": "bold red",
    "high": "red",
    "medium": "yellow",
    "low": "cyan",
    "info": "dim",
}


def _run_scan(
    spec: str,
    settings,
    confirm_authorized: bool,
    record_dir: str | None = None,
    replay_dir: str | None = None,
    payload_mode: str = "static",
    repair_enabled: bool = True,
    bola_enabled: bool = False,
    deterministic: bool = False,
    raw_evidence: bool = False,
) -> ScanResult:
    with Progress(
        TextColumn("[progress.description]{task.description}"),
        BarColumn(),
        TextColumn("{task.completed}/{task.total}"),
        TimeElapsedColumn(),
        console=console,
    ) as progress:
        state: dict[str, object] = {"task": None}

        def on_progress(index: int, total: int, description: str) -> None:
            if state["task"] is None:
                state["task"] = progress.add_task("Scanning", total=total)
            progress.update(state["task"], completed=index, description=f"Scanning {description}")

        return asyncio.run(
            runner.scan(
                spec,
                settings,
                confirm_authorized=confirm_authorized,
                payload_mode=payload_mode,
                repair_enabled=repair_enabled,
                bola_enabled=bola_enabled,
                deterministic=deterministic,
                raw_evidence=raw_evidence,
                record_dir=record_dir,
                replay_dir=replay_dir,
                on_progress=on_progress,
            )
        )


def _write_result(
    out: str, result: ScanResult, *, redactor: Redactor, raw_evidence: bool = False
) -> None:
    safe_result = result if raw_evidence else redactor.redact_scan_result(result)
    write_private_text(
        Path(out),
        safe_result.model_dump_json(indent=2),
        restrict_permissions=raw_evidence,
    )
    console.print(f"[green]Saved result to {out}[/green]")


def _render_findings(result: ScanResult) -> None:
    table = Table(title=f"Findings: {result.target}")
    table.add_column("Severity", no_wrap=True)
    table.add_column("Status", style="dim", no_wrap=True)
    table.add_column("OWASP", style="magenta", no_wrap=True)
    table.add_column("Scanner", style="cyan", no_wrap=True)
    table.add_column("Title")
    table.add_column("Endpoint", style="white")
    table.add_column("Score", justify="right")

    # result.findings is already deduped and severity-sorted by finalize().
    for finding in result.findings:
        sev = finding.severity.value
        table.add_row(
            f"[{_SEVERITY_STYLE.get(sev, 'white')}]{sev.upper()}[/]",
            finding.status.upper(),
            finding.owasp_id,
            finding.scanner,
            finding.title,
            f"{finding.endpoint.method} {finding.endpoint.path}",
            f"{finding.confidence:.2f}",
        )

    console.print(table)
    counts = result.severity_counts()
    breakdown = ", ".join(f"{k}={v}" for k, v in counts.items() if v) or "none"
    inc = (
        f"; {len(result.inconclusive_checks)} inconclusive"
        if result.inconclusive_checks
        else ""
    )
    console.print(
        f"[bold]{len(result.findings)}[/bold] findings ({breakdown}{inc}) across "
        f"{len(result.endpoints)} endpoints; {result.requests_sent} requests sent; "
        f"payloads={result.payload_mode}."
    )


drift_app = typer.Typer(
    add_completion=False,
    help="Authorization Drift Monitor across authorized local environments and saved snapshots.",
)
app.add_typer(drift_app, name="drift")


def _resolve_attestation_key(key: str | None, key_file: str | None) -> str | None:
    if key and key_file:
        raise ValueError("Pass either --attestation-key or --attestation-key-file, not both.")
    if key_file:
        raw = Path(key_file).read_text(encoding="utf-8").strip()
        if not raw:
            raise ValueError(f"Attestation key file is empty: {key_file}")
        return raw
    return key


@drift_app.command("compare")
def drift_compare(
    manifest: str = typer.Option(..., "--manifest", "-m", help="Versioned DriftManifest YAML/JSON file."),
    baseline: str = typer.Option(..., "--baseline", "-b", help="Baseline DriftSnapshot JSON/YAML file."),
    candidate: str = typer.Option(..., "--candidate", "-c", help="Candidate DriftSnapshot JSON/YAML file."),
    out: str | None = typer.Option(None, "--out", "-o", help="Write redacted DriftReport JSON to this path."),
    report: str | None = typer.Option(None, "--report", "-r", help="Write redacted HTML drift report here."),
    ai_explain: bool = typer.Option(
        False,
        "--ai-explain/--no-ai-explain",
        help="Optionally attach a non-authoritative local Ollama advisory summary.",
    ),
    fail_on_violation: bool = typer.Option(
        False,
        "--fail-on-violation",
        help="Exit 1 if verified policy violations exist (default: advisory exit 0).",
    ),
    fail_on_inconclusive: bool = typer.Option(
        False,
        "--fail-on-inconclusive",
        help="Exit 3 if inconclusive cells or compatibility warnings exist.",
    ),
    strict_complete: bool = typer.Option(
        False,
        "--strict-complete",
        help="Exit 3 if mandatory cells lack policies, observations, verified evidence, or valid identity sessions.",
    ),
    allow_incompatible: bool = typer.Option(
        False,
        "--allow-incompatible",
        help="Downgrade incompatible policy_version/unknown observations to inconclusive instead of exiting 4.",
    ),
    attestation_key: str | None = typer.Option(
        None,
        "--attestation-key",
        envvar="DOPPEL_DRIFT_ATTESTATION_KEY",
        help="HMAC-SHA256 verification key for body-stripped sanitized snapshots.",
    ),
    attestation_key_file: str | None = typer.Option(
        None,
        "--attestation-key-file",
        help="Path to file containing the HMAC-SHA256 verification key for stripped snapshots.",
    ),
    raw_evidence: bool = typer.Option(
        False,
        "--raw-evidence",
        help="Disable default privacy redaction on saved outputs (uses 0600 permissions).",
    ),
    config: str = typer.Option(
        "config.yaml", "--config", help="Config YAML path (defaults are used if absent)."
    ),
) -> None:
    """Compare two authorization snapshots against explicit manifest policies.

    Exit codes:
      0: Clean assessment (or advisory default)
      1: Verified policy violations detected (--fail-on-violation)
      3: Incomplete/inconclusive assessment or invalid identity sessions (--strict-complete / --fail-on-inconclusive)
      4: Invalid manifest, snapshot schema, tampered attestation, or incompatible inputs
    """
    from datetime import datetime

    from doppel.ai.client import OllamaClient
    from doppel.drift.collector import load_manifest, load_snapshot
    from doppel.drift.comparator import attach_advisory_summary, compare_snapshots
    from doppel.drift.report import write_drift_json, write_drift_report

    settings = load_settings(config)
    effective_raw = raw_evidence or settings.privacy.raw_evidence
    redactor = Redactor.from_settings(settings, raw_evidence=effective_raw)

    try:
        resolved_key = _resolve_attestation_key(attestation_key, attestation_key_file)
        manifest_obj = load_manifest(manifest)
        base_snap = load_snapshot(baseline)
        cand_snap = load_snapshot(candidate)
        drift_report = compare_snapshots(
            manifest_obj,
            base_snap,
            cand_snap,
            redactor=redactor,
            raw_evidence=effective_raw,
            strict_compatibility=not allow_incompatible,
            attestation_key=resolved_key,
        )
    except (OSError, ValueError, TypeError, json.JSONDecodeError, yaml.YAMLError) as exc:
        console.print(f"[bold red]Invalid or incompatible drift inputs:[/bold red] {exc}")
        raise typer.Exit(code=4) from None

    if ai_explain:
        ollama_client = OllamaClient.from_settings(settings, raw_evidence=effective_raw)
        drift_report = asyncio.run(attach_advisory_summary(drift_report, ollama_client))

    table = Table(title=f"Authorization Drift: {drift_report.baseline_env} -> {drift_report.candidate_env}")
    table.add_column("Identity", style="cyan", no_wrap=True)
    table.add_column("Role / Tenant", no_wrap=True)
    table.add_column("Resource", style="white")
    table.add_column("Expected", no_wrap=True)
    table.add_column("Observed", no_wrap=True)
    table.add_column("Category", no_wrap=True)
    table.add_column("Status", no_wrap=True)
    table.add_column("Severity", no_wrap=True)

    for entry in drift_report.entries:
        sev = entry.severity.value
        cat_label = f"[bold red]{entry.category}[/bold red]" if entry.is_violation else entry.category
        table.add_row(
            entry.identity_id,
            f"{entry.role} / {entry.tenant}",
            f"{entry.method} {entry.resource_path}",
            entry.expected_decision or "unmodeled",
            f"{entry.baseline_decision} -> {entry.candidate_decision}",
            cat_label,
            entry.status,
            f"[{_SEVERITY_STYLE.get(sev, 'white')}]{sev.upper()}[/]",
        )
    console.print(table)
    if drift_report.compatibility_issues:
        for issue in drift_report.compatibility_issues:
            console.print(f"[yellow]Compatibility warning:[/yellow] {issue}")

    s = drift_report.summary
    console.print(
        f"Summary: confirmed_violations={s.confirmed_violations} (total={s.violations}), "
        f"suspected={s.suspected_findings}, broken={s.broken_expected_access}, "
        f"approved={s.approved_change}, inconclusive={s.inconclusive}, "
        f"mandatory_incomplete={s.mandatory_incomplete}/{s.mandatory_cells} "
        f"(invalid_id={s.mandatory_invalid_identity}, insuff_ev={s.mandatory_insufficient_evidence}) "
        f"({s.comparison_duration_ms:.2f} ms)."
    )

    if out:
        out_path = write_drift_json(drift_report, out, redactor=redactor, raw_evidence=effective_raw)
        console.print(f"[green]Wrote drift JSON report to {out_path}[/green]")
    if report:
        html_path = write_drift_report(
            drift_report,
            report,
            manifest=manifest_obj,
            generated_at=datetime.now().isoformat(timespec="seconds"),
            redactor=redactor,
            raw_evidence=effective_raw,
        )
        console.print(f"[green]Wrote drift HTML report to {html_path}[/green]")

    if fail_on_violation and s.violations > 0:
        console.print(
            f"[bold red]Failing (exit 1) due to {s.violations} verified policy violation(s) "
            f"(confirmed={s.confirmed_violations}).[/bold red]"
        )
        raise typer.Exit(code=1)
    if strict_complete and (
        s.mandatory_cells == 0
        or s.mandatory_incomplete > 0
        or s.mandatory_invalid_identity > 0
        or s.inconclusive > 0
        or bool(drift_report.compatibility_issues)
    ):
        console.print(
            f"[bold yellow]Failing strict completeness check (exit 3): "
            f"mandatory_incomplete={s.mandatory_incomplete}/{s.mandatory_cells} "
            f"(missing_policy={s.mandatory_missing_policy}, "
            f"missing_obs={s.mandatory_missing_observation}, "
            f"insufficient_evidence={s.mandatory_insufficient_evidence}, "
            f"invalid_identity={s.mandatory_invalid_identity}), "
            f"inconclusive={s.inconclusive}, "
            f"compatibility_warnings={len(drift_report.compatibility_issues)}.[/bold yellow]"
        )
        raise typer.Exit(code=3)
    if fail_on_inconclusive and (s.inconclusive > 0 or drift_report.compatibility_issues):
        console.print(
            f"[bold yellow]Failing completeness check (exit 3): inconclusive={s.inconclusive}, "
            f"compatibility_warnings={len(drift_report.compatibility_issues)}.[/bold yellow]"
        )
        raise typer.Exit(code=3)


def _load_headers_file(path: str) -> dict[str, dict[str, str]]:
    raw_map = json.loads(Path(path).read_text(encoding="utf-8"))
    if not isinstance(raw_map, dict):
        raise TypeError("headers-file must be a JSON object.")
    return {
        str(k): {str(hk): str(hv) for hk, hv in dict(v).items()} for k, v in raw_map.items()
    }


@drift_app.command("probe")
def drift_probe(
    manifest: str = typer.Option(..., "--manifest", "-m", help="Versioned DriftManifest YAML/JSON file."),
    base_url: str = typer.Option(..., "--base-url", "-u", help="Target base URL (scope-guarded)."),
    env: str = typer.Option("local", "--env", help="Environment label for the snapshot."),
    out: str = typer.Option(..., "--out", "-o", help="Output DriftSnapshot JSON path."),
    headers_file: str | None = typer.Option(
        None, "--headers-file", help="Optional JSON file mapping identity_id -> header dict."
    ),
    confirm_authorized: bool = typer.Option(
        False,
        "--confirm-authorized",
        help="Required for non-localhost targets AND alongside --allow-writes for state-changing probes.",
    ),
    allow_writes: bool = typer.Option(
        False,
        "--allow-writes",
        help="Allow non-read-only HTTP methods (POST/PUT/PATCH/DELETE) when paired with --confirm-authorized.",
    ),
    strip_evidence: bool = typer.Option(
        False,
        "--strip-evidence",
        help="Strip HTTP evidence bodies/headers before saving; requires --attestation-key.",
    ),
    attestation_key: str | None = typer.Option(
        None,
        "--attestation-key",
        envvar="DOPPEL_DRIFT_ATTESTATION_KEY",
        help="HMAC-SHA256 signing key required with --strip-evidence.",
    ),
    attestation_key_file: str | None = typer.Option(
        None,
        "--attestation-key-file",
        help="Path to file containing the HMAC-SHA256 signing key for --strip-evidence.",
    ),
    attestation_key_id: str = typer.Option(
        "local-ci", "--attestation-key-id", help="Key identifier embedded in SnapshotAttestation."
    ),
    raw_evidence: bool = typer.Option(
        False, "--raw-evidence", help="Persist unredacted snapshot evidence with 0600 permissions."
    ),
    config: str = typer.Option(
        "config.yaml", "--config", help="Config YAML path (defaults are used if absent)."
    ),
) -> None:
    """Capture an access snapshot from an authorized local environment (read-only by default)."""
    from doppel.drift.collector import load_manifest, probe_manifest_environment, write_snapshot

    settings = load_settings(config)
    guard = ScopeGuard.from_config(settings.scope)
    effective_raw = raw_evidence or settings.privacy.raw_evidence
    redactor = Redactor.from_settings(settings, raw_evidence=effective_raw)

    try:
        resolved_key = _resolve_attestation_key(attestation_key, attestation_key_file)
        manifest_obj = load_manifest(manifest)
        headers_map = _load_headers_file(headers_file) if headers_file else None
    except (OSError, ValueError, TypeError, json.JSONDecodeError, yaml.YAMLError) as exc:
        console.print(f"[bold red]Invalid drift probe input:[/bold red] {exc}")
        raise typer.Exit(code=4) from None

    try:
        snap = asyncio.run(
            probe_manifest_environment(
                manifest_obj,
                base_url,
                environment=env,
                headers_by_identity=headers_map,
                confirm_authorized=confirm_authorized,
                allow_state_changing=allow_writes,
                scope_guard=guard,
                redactor=redactor,
                raw_evidence=effective_raw,
                timeout_s=settings.http.timeout_s,
                rate_limit_per_s=settings.http.rate_limit_per_s,
            )
        )
        saved = write_snapshot(
            snap,
            out,
            redactor=redactor,
            raw_evidence=effective_raw,
            strip_evidence=strip_evidence,
            attestation_key=resolved_key,
            attestation_key_id=attestation_key_id,
        )
    except ScopeError as exc:
        console.print(f"[bold red]Scope refused:[/bold red] {exc}")
        raise typer.Exit(code=2) from None
    except (ValueError, TypeError) as exc:
        console.print(f"[bold red]Unsafe or invalid drift probe configuration:[/bold red] {exc}")
        raise typer.Exit(code=4) from None
    except (OSError, RuntimeError, httpx.HTTPError) as exc:
        console.print(f"[bold red]Drift probe failed:[/bold red] {exc}")
        raise typer.Exit(code=1) from None

    console.print(f"[green]Saved {len(snap.observations)} observations to {saved}[/green]")


def main() -> None:
    app()


if __name__ == "__main__":
    main()
