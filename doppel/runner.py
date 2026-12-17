"""Scan orchestration (BRAIN.md invariant 1 — keeps the CLI logic-free).

`scan()` is the full pipeline: parse the spec, log in two users, run every
registered scanner over every endpoint, then the BOLA/BFLA engine, finalize +
dedupe findings, record inconclusive assessments, and apply default privacy
redaction before returning `ScanResult`. `dry_run()` is the baseline plumbing
check (parse + login + touch every endpoint, no scanners).
"""

from __future__ import annotations

import logging
import re
from collections.abc import Callable
from datetime import UTC, datetime
from urllib.parse import urlparse

from doppel import __version__
from doppel.ai.client import OllamaClient
from doppel.ai.oracle import BolaDecision, BolaOracle, gate
from doppel.ai.payload_gen import PayloadGenerator
from doppel.ai.prompts import PROMPTS_VERSION
from doppel.ai.repair import RepairLoop
from doppel.core.findings import finalize
from doppel.core.http_engine import Cassette, HttpEngine
from doppel.core.identity import IdentityManager, Session, UserCredentials
from doppel.core.models import (
    AITrace,
    Endpoint,
    Finding,
    InconclusiveCheck,
    ScanResult,
    Severity,
)
from doppel.core.privacy import Redactor, install_log_redaction
from doppel.core.scope import ScopeGuard
from doppel.core.spec_parser import load_spec, parse_spec
from doppel.engines.bfla import find_bfla_findings
from doppel.engines.bola import collect_triples
from doppel.scanners.base import ScanContext, build_scanners
from doppel.scoring.confidence import compute_signals, confidence
from doppel.settings import Settings


def _bola_finding_id(endpoint: Endpoint, object_id: str) -> str:
    raw = f"bola-{endpoint.method}-{endpoint.path}-{object_id}".lower()
    return re.sub(r"[^a-z0-9]+", "-", raw).strip("-")


def _ai_trace_from_decision(decision: BolaDecision, signals: dict[str, float]) -> AITrace | None:
    if decision.trace is None:
        return None
    return AITrace(
        model=decision.trace["model"],
        seed=decision.trace["seed"],
        temperature=decision.trace["temperature"],
        prompt=decision.trace["prompt"],
        raw_response=decision.trace["raw_response"],
        signals=signals,
    )


def bola_finding(triple, decision: BolaDecision, weights: dict[str, float]) -> Finding | None:
    """Assemble one scored BOLA Finding from an adjudicated triple.

    Returns None if the oracle cleared the access or the check was inconclusive.
    """
    if not decision.is_leak:
        return None
    signals = compute_signals(triple, decision.oracle_verdict)
    endpoint = triple.object_endpoint
    # Public endpoints (no security) leak by design -> lower severity, not suppressed.
    severity = Severity.HIGH if endpoint.security else Severity.MEDIUM
    ai_trace = _ai_trace_from_decision(decision, signals)
    public = " (public endpoint)" if not endpoint.security else ""
    score = confidence(signals, weights)
    finding_status = (
        "confirmed"
        if (
            decision.oracle_verdict == 1.0
            and signals.get("id_echo") == 1.0
            and signals.get("field_overlap", 0.0) >= 0.8
            and score >= 0.75
        )
        else "suspected"
    )
    return Finding(
        id=_bola_finding_id(endpoint, triple.a_object_id),
        title=f"BOLA: User B can read User A's object via {endpoint.method} {endpoint.path}{public}",
        scanner="bola",
        endpoint=endpoint,
        severity=severity,
        owasp_id="API1:2023",
        confidence=score,
        status=finding_status,
        description=(
            f"User B accessed User A's object (id={triple.a_object_id!r}) and received A's "
            f"data. Leaked fields: {decision.leaked_fields or 'see response body'}. "
            f"Oracle: {decision.reasoning}"
        ),
        remediation=(
            "Enforce object-level authorization: verify the authenticated caller owns or "
            "is permitted to access the requested object."
        ),
        evidence=triple.b_cross_access,
        ai_trace=ai_trace,
    )


def _inconclusive_from_decision(triple, decision: BolaDecision) -> InconclusiveCheck:
    signals = compute_signals(triple, decision.oracle_verdict)
    return InconclusiveCheck(
        id=_bola_finding_id(triple.object_endpoint, triple.a_object_id) + "-inconclusive",
        scanner="bola",
        endpoint=triple.object_endpoint,
        reason=decision.decided_by,
        detail=decision.reasoning,
        evidence=triple.b_cross_access,
        ai_trace=_ai_trace_from_decision(decision, signals),
    )


async def find_bola_assessments(
    engine: HttpEngine,
    base_url: str,
    sessions,
    endpoints: list[Endpoint],
    oracle: BolaOracle | None,
    weights: dict[str, float],
    *,
    attacker: str = "userB",
    deterministic_only: bool = False,
) -> tuple[list[Finding], list[InconclusiveCheck]]:
    """Run BOLA discovery + cross-access + gate/oracle, returning findings and inconclusive checks."""
    triples = await collect_triples(engine, base_url, sessions, endpoints, attacker=attacker)
    findings: list[Finding] = []
    inconclusive: list[InconclusiveCheck] = []
    for triple in triples:
        if oracle is None or deterministic_only:
            verdict, reason = gate(triple)
            if verdict == "not_leak":
                continue
            why_reason = (
                "oracle:disabled-deterministic"
                if deterministic_only and verdict == "ambiguous"
                else ("oracle:unavailable" if verdict == "ambiguous" else reason)
            )
            detail = (
                "Ambiguous cross-access could not be adjudicated (deterministic mode enabled)."
                if deterministic_only and verdict == "ambiguous"
                else (
                    "Ambiguous cross-access could not be adjudicated (Ollama or model unavailable)."
                    if verdict == "ambiguous"
                    else f"Insufficient evidence for BOLA adjudication ({reason})."
                )
            )
            inconclusive.append(
                InconclusiveCheck(
                    id=_bola_finding_id(triple.object_endpoint, triple.a_object_id) + "-inconclusive",
                    scanner="bola",
                    endpoint=triple.object_endpoint,
                    reason=why_reason,
                    detail=detail,
                    evidence=triple.b_cross_access,
                )
            )
            continue

        decision = await oracle.adjudicate(triple)
        if decision.outcome == "inconclusive":
            inconclusive.append(_inconclusive_from_decision(triple, decision))
            continue
        finding = bola_finding(triple, decision, weights)
        if finding is not None:
            findings.append(finding)
    return findings, inconclusive


async def find_bola_findings(
    engine: HttpEngine,
    base_url: str,
    sessions,
    endpoints: list[Endpoint],
    oracle: BolaOracle,
    weights: dict[str, float],
    *,
    attacker: str = "userB",
) -> list[Finding]:
    """Full BOLA engine returning confirmed findings (gate/oracle -> 5 signals -> confidence)."""
    findings, _ = await find_bola_assessments(
        engine, base_url, sessions, endpoints, oracle, weights, attacker=attacker
    )
    return findings


# on_progress(current_index, total, description)
ProgressCb = Callable[[int, int, str], None]

_log = logging.getLogger(__name__)


def _base_url_of(spec_source: str) -> str:
    parsed = urlparse(spec_source)
    if parsed.scheme in ("http", "https") and parsed.netloc:
        return f"{parsed.scheme}://{parsed.netloc}"
    raise ValueError(
        f"Cannot derive a base URL from {spec_source!r}; pass base_url explicitly."
    )


async def dry_run(
    spec_source: str,
    settings: Settings,
    *,
    base_url: str | None = None,
    confirm_authorized: bool = False,
    raw_evidence: bool = False,
    on_progress: ProgressCb | None = None,
) -> ScanResult:
    """Parse, log in both users, and touch every endpoint. No scanners."""
    base_url = base_url or _base_url_of(spec_source)
    guard = ScopeGuard.from_config(settings.scope)
    guard.check(base_url, confirm_authorized=confirm_authorized)
    redactor = Redactor.from_settings(settings, raw_evidence=raw_evidence)
    install_log_redaction(redactor)

    spec = await load_spec(
        spec_source,
        allowlist=settings.scope.allowlist,
        confirm_authorized=confirm_authorized,
        scope_guard=guard,
    )
    endpoints = parse_spec(spec)

    async with HttpEngine(
        max_concurrency=settings.http.max_concurrency,
        rate_limit_per_s=settings.http.rate_limit_per_s,
        timeout_s=settings.http.timeout_s,
        retries=settings.http.retries,
        scope_guard=guard,
        confirm_authorized=confirm_authorized,
        redactor=redactor,
        raw_evidence=raw_evidence,
    ) as engine:
        identity = IdentityManager(engine, base_url)
        users = {
            name: UserCredentials(**cfg.model_dump()) for name, cfg in settings.users.items()
        }
        sessions = await identity.setup(users)
        redactor.add_literals(s.token for s in sessions.values() if s.token)
        primary = sessions.get("userA") or next(iter(sessions.values()), None)
        headers = dict(primary.headers) if primary is not None else None

        total = len(endpoints)
        for index, endpoint in enumerate(endpoints, start=1):
            if on_progress is not None:
                on_progress(index, total, f"{endpoint.method} {endpoint.path}")
            await engine.probe(endpoint, base_url, headers=headers)

        result = ScanResult(
            target=base_url,
            spec_url=spec_source,
            model=settings.model,
            seed=settings.seed,
            payload_mode="static",
            doppel_version=__version__,
            prompts_version=PROMPTS_VERSION,
            provenance="dry-run",
            endpoints=endpoints,
            findings=[],
            requests_sent=engine.requests_sent,
            finished_at=datetime.now(UTC),
        )
        return redactor.redact_scan_result(result)


async def scan(
    spec_source: str,
    settings: Settings,
    *,
    base_url: str | None = None,
    confirm_authorized: bool = False,
    payload_mode: str = "static",
    repair_enabled: bool = True,
    bola_enabled: bool = False,
    deterministic: bool = False,
    raw_evidence: bool = False,
    record_dir: str | None = None,
    replay_dir: str | None = None,
    on_progress: ProgressCb | None = None,
) -> ScanResult:
    """Full scan pipeline across registered scanners and optional BOLA/BFLA engines."""
    base_url = base_url or _base_url_of(spec_source)
    guard = ScopeGuard.from_config(settings.scope)
    guard.check(base_url, confirm_authorized=confirm_authorized)

    effective_raw = raw_evidence or settings.privacy.raw_evidence
    redactor = Redactor.from_settings(settings, raw_evidence=effective_raw)
    install_log_redaction(redactor)

    if replay_dir is not None:
        cassette: Cassette | None = Cassette.load(replay_dir)
    elif record_dir is not None:
        cassette = Cassette(mode="record", raw_evidence=effective_raw, redactor=redactor)
    else:
        cassette = None

    if deterministic:
        payload_mode = "static"
        repair_enabled = False

    # AI payloads: build a generator for ai/both, degrading to static if Ollama
    # or the configured model is unreachable (invariant 4).
    generator = None
    repair_loop = None
    effective_mode = payload_mode
    if payload_mode in ("ai", "both") and not deterministic:
        ai_client = OllamaClient.from_settings(
            settings, redactor=redactor, raw_evidence=effective_raw
        )
        if await ai_client.available():
            generator = PayloadGenerator(ai_client, temperature=settings.temperature_payload)
            if repair_enabled:
                repair_loop = RepairLoop(ai_client, temperature=settings.temperature_payload)
        else:
            _log.warning("Ollama or model %r unavailable; degrading payload mode to static.", settings.model)
            effective_mode = "static"

    async with HttpEngine(
        max_concurrency=settings.http.max_concurrency,
        rate_limit_per_s=settings.http.rate_limit_per_s,
        timeout_s=settings.http.timeout_s,
        retries=settings.http.retries,
        cassette=cassette,
        scope_guard=guard,
        confirm_authorized=confirm_authorized,
        redactor=redactor,
        raw_evidence=effective_raw,
    ) as engine:
        spec = await load_spec(
            spec_source,
            allowlist=settings.scope.allowlist,
            confirm_authorized=confirm_authorized,
            engine=engine,
            scope_guard=guard,
        )
        endpoints = parse_spec(spec)

        identity = IdentityManager(engine, base_url)
        users = {
            name: UserCredentials(**cfg.model_dump()) for name, cfg in settings.users.items()
        }
        sessions = await identity.setup(users)
        redactor.add_literals(s.token for s in sessions.values() if s.token)

        async def reauthenticate() -> dict[str, Session]:
            refreshed = await identity.setup(users)
            redactor.add_literals(s.token for s in refreshed.values() if s.token)
            return refreshed

        context = ScanContext(
            engine=engine,
            base_url=base_url,
            settings=settings,
            sessions=sessions,
            payload_mode=effective_mode,
            payload_generator=generator,
            repair_loop=repair_loop,
            session_refresher=reauthenticate,
        )
        scanners = build_scanners(context)

        findings: list[Finding] = []
        inconclusive_checks: list[InconclusiveCheck] = []
        total = len(endpoints)
        for index, endpoint in enumerate(endpoints, start=1):
            if on_progress is not None:
                on_progress(index, total, f"{endpoint.method} {endpoint.path}")
            for scanner in scanners:
                findings.extend(await scanner.run(endpoint))

        if bola_enabled and len(sessions) >= 2:
            _log.info("Re-authenticating both users before the BOLA/BFLA phase.")
            bola_sessions = await context.refresh_sessions()

            # BFLA engine: deterministic, runs even without Ollama.
            findings.extend(
                await find_bfla_findings(engine, base_url, bola_sessions, endpoints)
            )

            # BOLA engine: runs deterministic gate first; invokes oracle if available.
            oracle: BolaOracle | None = None
            if not deterministic:
                bola_client = OllamaClient.from_settings(
                    settings, redactor=redactor, raw_evidence=effective_raw
                )
                if await bola_client.available():
                    oracle = BolaOracle(bola_client, temperature=settings.temperature_oracle)
            bola_hits, bola_inconclusive = await find_bola_assessments(
                engine,
                base_url,
                bola_sessions,
                endpoints,
                oracle,
                settings.confidence_weights.model_dump(),
                deterministic_only=deterministic,
            )
            findings.extend(bola_hits)
            inconclusive_checks.extend(bola_inconclusive)

        result = ScanResult(
            target=base_url,
            spec_url=spec_source,
            model=settings.model,
            seed=settings.seed,
            payload_mode=effective_mode,
            doppel_version=__version__,
            prompts_version=PROMPTS_VERSION,
            provenance="offline-replay" if replay_dir is not None else "live-scan",
            endpoints=endpoints,
            findings=finalize(findings),
            inconclusive_checks=inconclusive_checks,
            requests_sent=engine.requests_sent,
            finished_at=datetime.now(UTC),
        )
        result = redactor.redact_scan_result(result)

    if record_dir is not None and cassette is not None and cassette.mode == "record":
        cassette.save(record_dir, meta={"spec_source": spec_source, "base_url": base_url})

    return result
