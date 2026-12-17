"""benchmark/run_eval.py — precision / recall / F1 per ablation arm (BRAIN.md D25).

A thin consumer of the engine (invariant 1): it loads saved `ScanResult` JSONs
(one per ablation arm) and a hand-verified `ground_truth.yaml`, joins every
finding to a known vulnerability, and prints precision/recall/F1 per arm with
explicit provenance, version, and configuration metadata.

Scoring — standard for a vulnerability benchmark:

    TP = ground-truth vulns matched by >=1 finding        (each known vuln once)
    FP = findings that match NO ground-truth vuln
    FN = ground-truth vulns matched by no finding
    precision = TP / (TP + FP)
    recall    = TP / (TP + FN)
    F1        = 2 * P * R / (P + R)

Run:  python benchmark/run_eval.py                     # all benchmark/results/*.json
      python benchmark/run_eval.py results/full.json   # specific arms
      python benchmark/run_eval.py --details           # list TP/FP/FN per arm
      python benchmark/run_eval.py --json              # machine-readable provenance JSON
"""

from __future__ import annotations

import argparse
import json
import sys
from contextlib import suppress
from dataclasses import asdict, dataclass, field
from pathlib import Path

import yaml
from pydantic import BaseModel, ConfigDict, model_validator
from rich.console import Console
from rich.table import Table

from doppel.core.models import Finding, ScanResult

HERE = Path(__file__).resolve().parent
DEFAULT_GROUND_TRUTH = HERE / "ground_truth.yaml"
DEFAULT_RESULTS_DIR = HERE / "results"


# --------------------------------------------------------------------------- #
# Ground-truth model
# --------------------------------------------------------------------------- #
class Match(BaseModel):
    """Predicates that join a Finding to a known vuln. ALL present ones must hold."""

    model_config = ConfigDict(extra="forbid")

    scanner: str | None = None
    path: str | None = None
    method: str | None = None
    id_contains: str | None = None
    path_contains: str | None = None

    @model_validator(mode="after")
    def _non_vacuous(self) -> Match:
        if not any(
            v is not None
            for v in (self.scanner, self.path, self.method, self.id_contains, self.path_contains)
        ):
            raise ValueError("a match block must carry at least one predicate (else it matches everything)")
        return self

    def matches(self, f: Finding) -> bool:
        if self.scanner is not None and f.scanner != self.scanner:
            return False
        if self.path is not None and f.endpoint.path != self.path:
            return False
        if self.method is not None and f.endpoint.method.upper() != self.method.upper():
            return False
        if self.id_contains is not None and self.id_contains not in f.id:
            return False
        return not (self.path_contains is not None and self.path_contains not in f.endpoint.path)


class GroundTruthEntry(BaseModel):
    model_config = ConfigDict(extra="forbid")

    id: str
    target: str
    title: str
    owasp_id: str
    vuln_class: str
    detectable: bool
    match: Match | None = None
    note: str | None = None

    @model_validator(mode="after")
    def _match_consistency(self) -> GroundTruthEntry:
        if self.detectable and self.match is None:
            raise ValueError(f"{self.id!r}: detectable entry needs a `match` block")
        if not self.detectable and self.match is not None:
            raise ValueError(f"{self.id!r}: non-detectable entry must not have a `match` block")
        return self


class TargetRoute(BaseModel):
    model_config = ConfigDict(extra="forbid")
    base_url_contains: str


class GroundTruth(BaseModel):
    model_config = ConfigDict(extra="forbid")
    targets: dict[str, TargetRoute]
    vulns: list[GroundTruthEntry]

    @model_validator(mode="after")
    def _known_targets(self) -> GroundTruth:
        for v in self.vulns:
            if v.target not in self.targets:
                raise ValueError(f"{v.id!r}: unknown target {v.target!r} (not in `targets:`)")
        ids = [v.id for v in self.vulns]
        dupes = {i for i in ids if ids.count(i) > 1}
        if dupes:
            raise ValueError(f"duplicate ground-truth ids: {sorted(dupes)}")
        return self

    def route(self, target_url: str) -> str | None:
        """Map a ScanResult.target URL to a ground-truth target key, or None."""
        for name, route in self.targets.items():
            if route.base_url_contains in target_url:
                return name
        return None

    def for_target(self, name: str) -> list[GroundTruthEntry]:
        return [v for v in self.vulns if v.target == name]


def load_ground_truth(path: Path = DEFAULT_GROUND_TRUTH) -> GroundTruth:
    data = yaml.safe_load(path.read_text(encoding="utf-8"))
    return GroundTruth.model_validate(data)


# --------------------------------------------------------------------------- #
# Evaluation
# --------------------------------------------------------------------------- #
@dataclass
class ArmMetrics:
    arm: str
    target: str
    tp: int
    fp: int
    fn: int
    findings: int
    requests_sent: int
    matched_vuln_ids: list[str]
    missed_vuln_ids: list[str]  # false negatives
    fp_finding_ids: list[str]
    ambiguous: list[tuple[str, list[str]]]  # a finding that matched >1 vuln (matcher smell)
    model: str = ""
    seed: int = 0
    payload_mode: str = ""
    doppel_version: str = ""
    prompts_version: str = ""
    provenance: str = ""
    recorded_at: str = ""
    inconclusive: int = 0
    confirmed_count: int = 0
    suspected_count: int = 0
    confirmed_tp: int = 0
    confirmed_fp: int = 0
    confirmed_fn: int = 0
    multi_finding_matches: list[tuple[str, list[str]]] = field(default_factory=list)

    @property
    def precision(self) -> float:
        denom = self.tp + self.fp
        return self.tp / denom if denom else 0.0

    @property
    def recall(self) -> float:
        denom = self.tp + self.fn
        return self.tp / denom if denom else 0.0

    @property
    def f1(self) -> float:
        p, r = self.precision, self.recall
        return 2 * p * r / (p + r) if (p + r) else 0.0

    @property
    def confirmed_precision(self) -> float:
        denom = self.confirmed_tp + self.confirmed_fp
        return self.confirmed_tp / denom if denom else 0.0

    @property
    def confirmed_recall(self) -> float:
        denom = self.confirmed_tp + self.confirmed_fn
        return self.confirmed_tp / denom if denom else 0.0

    @property
    def confirmed_f1(self) -> float:
        p, r = self.confirmed_precision, self.confirmed_recall
        return 2 * p * r / (p + r) if (p + r) else 0.0


def evaluate(arm: str, result: ScanResult, gt: GroundTruth) -> ArmMetrics:
    target = gt.route(result.target)
    if target is None:
        raise ValueError(
            f"arm {arm!r}: target {result.target!r} matches no ground-truth target "
            f"({', '.join(gt.targets)})"
        )
    entries = gt.for_target(target)

    matched_vulns: set[str] = set()
    matched_findings: set[int] = set()
    ambiguous: list[tuple[str, list[str]]] = []
    gt_to_findings: dict[str, list[str]] = {}

    for i, f in enumerate(result.findings):
        hits = [e for e in entries if e.match is not None and e.match.matches(f)]
        if hits:
            matched_findings.add(i)
            matched_vulns.update(e.id for e in hits)
            for e in hits:
                gt_to_findings.setdefault(e.id, []).append(f.id)
            if len(hits) > 1:
                ambiguous.append((f.id, [e.id for e in hits]))

    multi_finding_matches = [
        (vid, fids) for vid, fids in sorted(gt_to_findings.items()) if len(fids) > 1
    ]

    confirmed_findings = [f for f in result.findings if f.status == "confirmed"]
    suspected_findings = [f for f in result.findings if f.status == "suspected"]
    c_matched_vulns: set[str] = set()
    c_matched_findings: set[int] = set()
    for i, f in enumerate(confirmed_findings):
        hits = [e for e in entries if e.match is not None and e.match.matches(f)]
        if hits:
            c_matched_findings.add(i)
            c_matched_vulns.update(e.id for e in hits)

    tp = len(matched_vulns)
    fp = len(result.findings) - len(matched_findings)
    fn = len(entries) - len(matched_vulns)
    confirmed_tp = len(c_matched_vulns)
    confirmed_fp = len(confirmed_findings) - len(c_matched_findings)
    confirmed_fn = len(entries) - len(c_matched_vulns)

    recorded_at = result.started_at.strftime("%Y-%m-%d") if result.started_at else ""
    provenance = result.provenance or (
        "historical-v1.0" if recorded_at.startswith("2026-09-13") else "current"
    )
    doppel_version = result.doppel_version or (
        "1.0.0 (historical)" if provenance == "historical-v1.0" else ""
    )

    return ArmMetrics(
        arm=arm,
        target=target,
        tp=tp,
        fp=fp,
        fn=fn,
        findings=len(result.findings),
        requests_sent=result.requests_sent,
        matched_vuln_ids=sorted(matched_vulns),
        missed_vuln_ids=sorted(e.id for e in entries if e.id not in matched_vulns),
        fp_finding_ids=[f.id for i, f in enumerate(result.findings) if i not in matched_findings],
        ambiguous=ambiguous,
        model=result.model,
        seed=result.seed,
        payload_mode=result.payload_mode,
        doppel_version=doppel_version,
        prompts_version=result.prompts_version or "",
        provenance=provenance,
        recorded_at=recorded_at,
        inconclusive=len(result.inconclusive_checks),
        confirmed_count=len(confirmed_findings),
        suspected_count=len(suspected_findings),
        confirmed_tp=confirmed_tp,
        confirmed_fp=confirmed_fp,
        confirmed_fn=confirmed_fn,
        multi_finding_matches=multi_finding_matches,
    )


def _pct(x: float) -> str:
    return f"{x:.2f}"


def render(metrics: list[ArmMetrics], gt: GroundTruth, console: Console, details: bool) -> None:
    table = Table(
        title="Doppel ablation - confirmed vs all matched metrics vs ground truth",
        caption=(
            "All=confirmed+suspected matches; Conf-P/R/F1=confirmed findings only; "
            "Inc=inconclusive checks; hist-v1=historical 2026-09-13 runs (pre-status split, defaulted to confirmed)."
        ),
        pad_edge=False,
    )
    table.add_column("Arm", style="bold", no_wrap=True)
    table.add_column("Target", no_wrap=True)
    table.add_column("GT", justify="right", no_wrap=True)
    table.add_column("Conf", justify="right", style="green", no_wrap=True)
    table.add_column("Susp", justify="right", style="yellow", no_wrap=True)
    table.add_column("Inc", justify="right", style="dim", no_wrap=True)
    table.add_column("TP", justify="right", style="green", no_wrap=True)
    table.add_column("FP", justify="right", style="red", no_wrap=True)
    table.add_column("FN", justify="right", style="yellow", no_wrap=True)
    table.add_column("P/R/F1 (All)", justify="right", no_wrap=True)
    table.add_column("P/R/F1 (Conf)", justify="right", no_wrap=True)
    table.add_column("Req", justify="right", no_wrap=True)
    table.add_column("Src", style="dim", no_wrap=True)

    for m in metrics:
        known = len(gt.for_target(m.target))
        req = str(m.requests_sent) if m.requests_sent else "n/a"
        prov_label = "hist-v1" if m.provenance == "historical-v1.0" else m.provenance
        prf_all = f"{_pct(m.precision)}/{_pct(m.recall)}/{_pct(m.f1)}"
        prf_conf = f"{_pct(m.confirmed_precision)}/{_pct(m.confirmed_recall)}/{_pct(m.confirmed_f1)}"
        table.add_row(
            m.arm,
            m.target,
            str(known),
            str(m.confirmed_count),
            str(m.suspected_count),
            str(m.inconclusive),
            str(m.tp),
            str(m.fp),
            str(m.fn),
            prf_all,
            prf_conf,
            req,
            prov_label,
        )
    console.print(table)

    for m in metrics:
        for fid, vids in m.ambiguous:
            console.print(f"[red]! matcher overlap in {m.arm}: finding {fid} matched {vids}[/red]")
        for vid, fids in m.multi_finding_matches:
            console.print(
                f"[yellow]! multi-finding GT match in {m.arm}: vuln {vid} matched {len(fids)} findings ({fids})[/yellow]"
            )

    if details:
        for m in metrics:
            console.print(
                f"\n[bold]{m.arm}[/bold] ({m.target}, model={m.model}, seed={m.seed}, "
                f"payloads={m.payload_mode}, provenance={m.provenance}, recorded={m.recorded_at})"
            )
            console.print(
                f"  counts   : confirmed={m.confirmed_count}, suspected={m.suspected_count}, "
                f"inconclusive={m.inconclusive}"
            )
            console.print(
                f"  conf-only: TP={m.confirmed_tp} FP={m.confirmed_fp} FN={m.confirmed_fn} "
                f"(P={_pct(m.confirmed_precision)}, R={_pct(m.confirmed_recall)}, F1={_pct(m.confirmed_f1)})"
            )
            console.print(f"  detected : {', '.join(m.matched_vuln_ids) or '(none)'}")
            console.print(f"  [yellow]missed   : {', '.join(m.missed_vuln_ids) or '(none)'}[/yellow]")
            if m.fp_finding_ids:
                console.print(f"  [red]false-pos: {', '.join(m.fp_finding_ids)}[/red]")


def _result_files(args_paths: list[str]) -> list[Path]:
    if args_paths:
        out = []
        for p in args_paths:
            path = Path(p)
            if not path.is_absolute() and not path.exists():
                alt = HERE / p
                path = alt if alt.exists() else (DEFAULT_RESULTS_DIR / Path(p).name)
            out.append(path)
        return out
    return sorted(p for p in DEFAULT_RESULTS_DIR.glob("*.json"))


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Precision/recall/F1 per ablation arm vs ground truth.")
    parser.add_argument("results", nargs="*", help="ScanResult JSON files (default: benchmark/results/*.json)")
    parser.add_argument("--ground-truth", default=str(DEFAULT_GROUND_TRUTH), help="ground_truth.yaml path")
    parser.add_argument("--details", action="store_true", help="list detected/missed/false-positive vuln ids per arm")
    parser.add_argument("--json", action="store_true", help="emit machine-readable evaluation JSON")
    ns = parser.parse_args(argv)

    with suppress(AttributeError, ValueError):
        sys.stdout.reconfigure(encoding="utf-8")

    console = Console()
    gt = load_ground_truth(Path(ns.ground_truth))

    files = _result_files(ns.results)
    if not files:
        console.print("[red]no result files found[/red]")
        return 1

    metrics: list[ArmMetrics] = []
    for path in files:
        if not path.exists():
            console.print(f"[red]missing: {path}[/red]")
            continue
        result = ScanResult.model_validate_json(path.read_text(encoding="utf-8"))
        metrics.append(evaluate(path.stem, result, gt))

    if not metrics:
        return 1
    if ns.json:
        payload = {
            "ground_truth": str(ns.ground_truth),
            "targets": {
                t: {
                    "total": len(gt.for_target(t)),
                    "detectable": sum(1 for v in gt.for_target(t) if v.detectable),
                }
                for t in gt.targets
            },
            "arms": [
                {
                    **asdict(m),
                    "precision": round(m.precision, 4),
                    "recall": round(m.recall, 4),
                    "f1": round(m.f1, 4),
                    "confirmed_precision": round(m.confirmed_precision, 4),
                    "confirmed_recall": round(m.confirmed_recall, 4),
                    "confirmed_f1": round(m.confirmed_f1, 4),
                }
                for m in metrics
            ],
        }
        print(json.dumps(payload, indent=2))
        return 0
    render(metrics, gt, console, ns.details)
    return 0


if __name__ == "__main__":
    sys.exit(main())
