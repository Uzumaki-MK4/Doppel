"""Deterministic Authorization Drift comparator, redactor, and advisory explainer (v1.2.0)."""

from __future__ import annotations

import hashlib
import hmac
import json
import time
from typing import TYPE_CHECKING
from urllib.parse import urlsplit

from doppel import __version__
from doppel.core.models import Evidence, Severity
from doppel.core.privacy import Redactor

if TYPE_CHECKING:
    from doppel.ai.client import OllamaClient
from doppel.drift.collector import classify_response_evidence, evaluate_identity_validity_response
from doppel.drift.models import (
    ApprovedPolicyChange,
    DriftAdvisoryOutput,
    DriftAdvisorySummary,
    DriftCategory,
    DriftEntry,
    DriftFindingStatus,
    DriftIdentity,
    DriftManifest,
    DriftReport,
    DriftResource,
    DriftSnapshot,
    DriftSummary,
    ExpectedDecision,
    ObservedAccess,
    SnapshotAttestation,
)

_ADVISORY_SYSTEM = (
    "You are summarizing pre-computed API authorization drift statistics for an authorized security "
    "review. Output ONLY strict JSON matching the requested schema. Your summary is strictly "
    "advisory and non-authoritative; do not invent findings or change severity labels."
)


def compute_evidence_sha256(evidence: Evidence) -> str:
    """Return a deterministic SHA-256 hex digest over canonical serialized HTTP Evidence."""
    payload = json.dumps(evidence.model_dump(mode="json"), sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def _attestation_payload_bytes(snapshot: DriftSnapshot) -> bytes:
    """Canonical byte representation signed by HMAC-SHA256 snapshot attestation."""
    canonical = {
        "snapshot_version": snapshot.snapshot_version,
        "environment": snapshot.environment,
        "target": snapshot.target,
        "policy_version": snapshot.policy_version,
        "provenance": snapshot.provenance,
        "identity_validity": {
            k: {
                "identity_id": v.identity_id,
                "authenticated": v.authenticated,
                "status": v.status,
                "check_path": v.check_path,
                "http_status": v.http_status,
                "observed_subject": v.observed_subject,
                "reason": v.reason,
                "evidence_sha256": v.evidence_sha256,
            }
            for k, v in sorted(snapshot.identity_validity.items())
        },
        "observations": [
            {
                "identity_id": o.identity_id,
                "resource_id": o.resource_id,
                "method": o.method.upper(),
                "path": o.path,
                "decision": o.decision,
                "http_status": o.http_status,
                "reason": o.reason,
                "evidence_verified": o.evidence_verified,
                "evidence_sha256": o.evidence_sha256,
            }
            for o in sorted(
                snapshot.observations,
                key=lambda x: (x.identity_id, x.resource_id, x.method.upper(), x.path),
            )
        ],
    }
    return json.dumps(canonical, sort_keys=True, separators=(",", ":")).encode("utf-8")


def _coerce_key_bytes(key: bytes | str) -> bytes:
    raw = key.encode("utf-8") if isinstance(key, str) else bytes(key)
    if not raw:
        raise ValueError("attestation_key must be non-empty.")
    return raw


def redact_drift_snapshot(
    snapshot: DriftSnapshot, *, redactor: Redactor | None = None
) -> DriftSnapshot:
    """Return a copy of `snapshot` with URLs, reasons, validity checks, and HTTP evidence redacted."""
    active = redactor or Redactor()
    if not active.enabled:
        return snapshot
    if snapshot.attestation is not None:
        has_inline_ev = any(o.evidence is not None for o in snapshot.observations) or any(
            v.evidence is not None for v in snapshot.identity_validity.values()
        )
        redacted_target = active.redact_url(snapshot.target, include_pii=True)
        if not has_inline_ev and redacted_target == snapshot.target:
            return snapshot

    clean_obs = [
        obs.model_copy(
            update={
                "reason": active.redact_text(obs.reason, include_pii=True, include_secret_key=True),
                "evidence": (
                    active.redact_evidence(obs.evidence, include_pii=True, include_secret_key=True)
                    if obs.evidence is not None
                    else None
                ),
            }
        )
        for obs in snapshot.observations
    ]
    clean_val = {
        k: v.model_copy(
            update={
                "reason": active.redact_text(v.reason, include_pii=True, include_secret_key=True),
                "evidence": (
                    active.redact_evidence(v.evidence, include_pii=True, include_secret_key=True)
                    if v.evidence is not None
                    else None
                ),
            }
        )
        for k, v in snapshot.identity_validity.items()
    }
    return snapshot.model_copy(
        update={
            "target": active.redact_url(snapshot.target, include_pii=True),
            "identity_validity": clean_val,
            "observations": clean_obs,
        }
    )


def attest_sanitized_snapshot(
    snapshot: DriftSnapshot,
    *,
    attestation_key: bytes | str,
    key_id: str = "default",
    redactor: Redactor | None = None,
) -> DriftSnapshot:
    """Strip inline Evidence from a redacted snapshot and bind integrity via HMAC-SHA256."""
    key_bytes = _coerce_key_bytes(attestation_key)
    redacted = redact_drift_snapshot(snapshot, redactor=redactor or Redactor())

    stripped_obs: list[ObservedAccess] = []
    for obs in redacted.observations:
        ev_hash = obs.evidence_sha256
        verified = obs.evidence_verified
        decision = obs.decision
        reason = obs.reason
        if obs.evidence is None:
            verified = False
            ev_hash = ""
        elif obs.http_status is None or obs.http_status != obs.evidence.response_status:
            decision = "inconclusive"
            verified = False
            reason = f"contradictory-status-at-strip:{obs.http_status}!={obs.evidence.response_status}"
            ev_hash = ""
        elif obs.method and obs.evidence.request_method.upper() != obs.method.upper():
            decision = "inconclusive"
            verified = False
            reason = f"contradictory-method-at-strip:{obs.method}!={obs.evidence.request_method}"
            ev_hash = ""
        else:
            ev_hash = compute_evidence_sha256(obs.evidence)
        stripped_obs.append(
            obs.model_copy(
                update={
                    "decision": decision,
                    "reason": reason,
                    "evidence_verified": verified,
                    "evidence_sha256": ev_hash,
                    "evidence": None,
                }
            )
        )

    stripped_val = {}
    for k, v in redacted.identity_validity.items():
        val_hash = v.evidence_sha256
        val_status = v.status
        val_reason = v.reason
        if v.evidence is None:
            val_hash = ""
        elif v.http_status is None or v.http_status != v.evidence.response_status:
            val_status = "error"
            val_reason = f"contradictory-validity-status-at-strip:{v.http_status}!={v.evidence.response_status}"
            val_hash = ""
        elif v.evidence.request_method.upper() != "GET":
            val_status = "error"
            val_reason = f"contradictory-validity-method-at-strip:{v.evidence.request_method}"
            val_hash = ""
        elif v.check_path and not _urls_match_target_and_path(
            v.evidence.request_url, v.check_path, redacted.target
        ):
            val_status = "error"
            val_reason = f"contradictory-validity-url-at-strip:{v.evidence.request_url}"
            val_hash = ""
        else:
            synth_ident = DriftIdentity(
                id=v.identity_id or k,
                role="member",
                tenant="default",
                anonymous=not v.authenticated,
            )
            re_val = evaluate_identity_validity_response(
                synth_ident, v.check_path, v.evidence.response_status, v.evidence
            )
            if v.status == "valid" and re_val.status != "valid":
                val_status = re_val.status
                val_reason = f"invalid-validity-at-strip:{re_val.reason}"
                val_hash = ""
            else:
                val_hash = compute_evidence_sha256(v.evidence)
        stripped_val[k] = v.model_copy(
            update={
                "status": val_status,
                "reason": val_reason,
                "evidence_sha256": val_hash,
                "evidence": None,
            }
        )
    base_snap = redacted.model_copy(
        update={
            "identity_validity": stripped_val,
            "observations": stripped_obs,
            "attestation": None,
        }
    )
    sig = hmac.new(key_bytes, _attestation_payload_bytes(base_snap), hashlib.sha256).hexdigest()
    return base_snap.model_copy(
        update={
            "attestation": SnapshotAttestation(
                scheme="hmac-sha256",
                key_id=key_id,
                stripped_evidence=True,
                signature=sig,
            )
        }
    )


def verify_snapshot_attestation(
    snapshot: DriftSnapshot,
    *,
    attestation_key: bytes | str | None,
    label: str = "snapshot",
) -> tuple[bool, str]:
    """Verify HMAC-SHA256 attestation on a stripped sanitized snapshot."""
    att = snapshot.attestation
    if att is None:
        has_any_inline = any(o.evidence is not None for o in snapshot.observations)
        return False, "inline-evidence" if has_any_inline else "no-attestation"
    if not attestation_key:
        return False, (
            f"{label} snapshot carries stripped-evidence attestation (key_id={att.key_id!r}), "
            "but no verifier attestation_key was supplied."
        )
    key_bytes = _coerce_key_bytes(attestation_key)
    expected_sig = hmac.new(key_bytes, _attestation_payload_bytes(snapshot), hashlib.sha256).hexdigest()
    if hmac.compare_digest(expected_sig, att.signature):
        return True, f"verified-hmac-sha256:{att.key_id}"
    return False, (
        f"{label} snapshot attestation HMAC verification failed for key_id={att.key_id!r} "
        "(tampered snapshot or incorrect key)."
    )


def redact_drift_report(
    report: DriftReport, *, redactor: Redactor | None = None
) -> DriftReport:
    """Return a copy of `report` with targets, reasons, and all HTTP evidence redacted."""
    active = redactor or Redactor()
    if not active.enabled:
        return report
    clean_entries = [
        entry.model_copy(
            update={
                "reason": active.redact_text(entry.reason, include_pii=True, include_secret_key=True),
                "baseline_evidence": (
                    active.redact_evidence(
                        entry.baseline_evidence, include_pii=True, include_secret_key=True
                    )
                    if entry.baseline_evidence is not None
                    else None
                ),
                "candidate_evidence": (
                    active.redact_evidence(
                        entry.candidate_evidence, include_pii=True, include_secret_key=True
                    )
                    if entry.candidate_evidence is not None
                    else None
                ),
            }
        )
        for entry in report.entries
    ]
    clean_issues = [
        active.redact_text(issue, include_pii=True, include_secret_key=True)
        for issue in report.compatibility_issues
    ]
    return report.model_copy(
        update={
            "baseline_target": active.redact_url(report.baseline_target, include_pii=True),
            "candidate_target": active.redact_url(report.candidate_target, include_pii=True),
            "compatibility_issues": clean_issues,
            "entries": clean_entries,
        }
    )


def validate_snapshot_compatibility(
    manifest: DriftManifest,
    snapshot: DriftSnapshot,
    *,
    label: str = "snapshot",
    strict_policy_version: bool = True,
    reject_unknown_observations: bool = True,
    reject_anomalies: bool = False,
) -> tuple[dict[tuple[str, str], ObservedAccess], list[str]]:
    """Validate snapshot schema, policy version, identifiers, method/path, and duplicates.

    Never silently overwrites duplicate observations: duplicates or method/path mismatches either
    raise ValueError (when `reject_anomalies=True`) or convert affected cells to `inconclusive`.
    """
    issues: list[str] = []
    if snapshot.snapshot_version != "1.0":
        raise ValueError(
            f"{label} snapshot schema version {snapshot.snapshot_version!r} is unsupported (expected '1.0')."
        )

    valid_ids = {i.id for i in manifest.identities}
    valid_res = {r.id: r for r in manifest.resources}

    policy_mismatch = not snapshot.policy_version or snapshot.policy_version != manifest.policy_version
    if policy_mismatch:
        msg = (
            f"{label} snapshot policy_version {snapshot.policy_version!r} is incompatible "
            f"with manifest policy_version {manifest.policy_version!r}."
        )
        if strict_policy_version:
            raise ValueError(msg)
        issues.append(msg)

    grouped: dict[tuple[str, str], list[ObservedAccess]] = {}
    for obs in snapshot.observations:
        if obs.identity_id not in valid_ids or obs.resource_id not in valid_res:
            msg = (
                f"Unknown observation coordinate {(obs.identity_id, obs.resource_id)!r} "
                f"in {label} snapshot (not declared in manifest)."
            )
            if reject_unknown_observations:
                raise ValueError(msg)
            issues.append(msg)
            continue
        grouped.setdefault((obs.identity_id, obs.resource_id), []).append(obs)

    obs_map: dict[tuple[str, str], ObservedAccess] = {}
    for pair, items in grouped.items():
        res = valid_res[pair[1]]
        if policy_mismatch:
            obs_map[pair] = ObservedAccess(
                identity_id=pair[0],
                resource_id=pair[1],
                method=res.method.upper(),
                path=res.path,
                decision="inconclusive",
                http_status=None,
                reason=f"policy-version-mismatch-in-{label}",
            )
            continue

        if len(items) > 1:
            dup_msg = (
                f"{label} snapshot contains {len(items)} duplicate observations for {pair!r}; "
                "classified as inconclusive instead of overwriting."
            )
            if reject_anomalies:
                raise ValueError(dup_msg)
            issues.append(dup_msg)
            obs_map[pair] = ObservedAccess(
                identity_id=pair[0],
                resource_id=pair[1],
                method=res.method.upper(),
                path=res.path,
                decision="inconclusive",
                http_status=None,
                reason=f"duplicate-observations-in-{label} (count={len(items)})",
            )
            continue

        obs = items[0]
        obs_method = (obs.method or "").upper()
        exp_method = res.method.upper()
        if obs_method != exp_method:
            m_msg = (
                f"{label} observation method mismatch for {pair!r}: "
                f"got {obs_method!r}, expected {exp_method!r}."
            )
            if reject_anomalies:
                raise ValueError(m_msg)
            issues.append(m_msg)
            obs_map[pair] = obs.model_copy(
                update={
                    "decision": "inconclusive",
                    "http_status": None,
                    "reason": f"method-mismatch-in-{label} ({obs_method} != {exp_method})",
                    "evidence": None,
                }
            )
            continue

        if obs.path and obs.path != res.path:
            p_msg = (
                f"{label} observation path mismatch for {pair!r}: "
                f"got {obs.path!r}, expected {res.path!r}."
            )
            if reject_anomalies:
                raise ValueError(p_msg)
            issues.append(p_msg)
            obs_map[pair] = obs.model_copy(
                update={
                    "decision": "inconclusive",
                    "http_status": None,
                    "reason": f"path-mismatch-in-{label} ({obs.path!r} != {res.path!r})",
                    "evidence": None,
                }
            )
            continue

        obs_map[pair] = obs

    return obs_map, issues


def _urls_match_target_and_path(
    request_url: str, resource_path: str, snapshot_target: str
) -> bool:
    req = urlsplit(request_url)
    tgt = urlsplit(snapshot_target)
    if tgt.scheme and req.scheme.lower() != tgt.scheme.lower():
        return False
    if tgt.netloc and req.netloc.lower() != tgt.netloc.lower():
        return False
    res_path = urlsplit(resource_path).path
    target_prefix = tgt.path.rstrip("/")
    expected_path = f"{target_prefix}{res_path}" if target_prefix else res_path
    return req.path == expected_path or (bool(target_prefix) and req.path == res_path)


def _validate_snapshot_identities(
    manifest: DriftManifest,
    snapshot: DriftSnapshot,
    obs_map: dict[tuple[str, str], ObservedAccess],
    *,
    label: str,
    strict_compatibility: bool,
    snapshot_attested: bool,
) -> tuple[dict[str, str], set[str], list[str]]:
    """Evaluate per-identity authentication & session validity for one snapshot."""
    issues: list[str] = []
    valid_ids = {i.id for i in manifest.identities}
    for key_id in snapshot.identity_validity:
        if key_id not in valid_ids:
            msg = f"Unknown identity_id {key_id!r} in {label} snapshot identity_validity."
            if strict_compatibility:
                raise ValueError(msg)
            issues.append(msg)

    invalid_ids: dict[str, str] = {}
    unverified_ids: set[str] = set()

    for ident in manifest.identities:
        val = snapshot.identity_validity.get(ident.id)
        ident_obs = [obs for (iid, _rid), obs in obs_map.items() if iid == ident.id]

        if ident.anonymous:
            if val is not None:
                if val.identity_id != ident.id:
                    msg = (
                        f"{label} anonymous identity {ident.id!r} has mismatched "
                        f"identity_id {val.identity_id!r}."
                    )
                    invalid_ids[ident.id] = "mismatched-identity-id"
                    issues.append(msg)
                elif val.authenticated:
                    msg = f"{label} anonymous identity {ident.id!r} recorded authenticated=True."
                    invalid_ids[ident.id] = "anonymous-marked-authenticated"
                    issues.append(msg)
                elif val.status != "anonymous":
                    msg = f"{label} anonymous identity {ident.id!r} has status={val.status!r}."
                    invalid_ids[ident.id] = f"invalid-anonymous-status:{val.status}"
                    issues.append(msg)
            continue

        cfg_check = ident.whoami_path or manifest.identity_validity_path
        must_verify_id = manifest.require_identity_validity or bool(cfg_check)

        # Any HTTP 401 observed for an authenticated identity invalidates the session.
        auth_fail_reasons: list[str] = []
        for obs in ident_obs:
            ev_stat = obs.evidence.response_status if obs.evidence is not None else None
            if (
                obs.http_status == 401
                or ev_stat == 401
                or obs.reason == "auth-failure-http-401"
                or "session-invalidated" in obs.reason
            ):
                auth_fail_reasons.append(f"{obs.resource_id} ({obs.http_status or obs.reason})")

        if val is not None:
            if val.identity_id != ident.id:
                msg = (
                    f"{label} identity_validity[{ident.id!r}] has mismatched "
                    f"identity_id {val.identity_id!r}."
                )
                invalid_ids[ident.id] = "mismatched-identity-id"
                issues.append(msg)
                continue

            if not val.authenticated:
                msg = (
                    f"{label} authenticated identity {ident.id!r} has "
                    "identity_validity.authenticated=False."
                )
                invalid_ids[ident.id] = "authenticated-identity-marked-unauthenticated"
                issues.append(msg)
                continue

            if val.status in ("expired", "invalid_subject", "error", "anonymous"):
                reason = f"identity-{val.status}: {val.reason or 'session invalid'}"
                invalid_ids[ident.id] = reason
                issues.append(f"{label} {ident.id!r} failed authentication validity ({reason}).")
                continue

            if cfg_check and val.check_path != cfg_check:
                msg = (
                    f"{label} identity_validity for {ident.id!r} check_path {val.check_path!r} "
                    f"does not match configured {cfg_check!r}."
                )
                invalid_ids[ident.id] = f"check-path-mismatch ({val.check_path!r} != {cfg_check!r})"
                issues.append(msg)
                continue

            if val.evidence is not None:
                if val.http_status is None or val.http_status != val.evidence.response_status:
                    msg = (
                        f"{label} identity_validity for {ident.id!r} has contradictory "
                        f"http_status={val.http_status!r} vs evidence={val.evidence.response_status!r}."
                    )
                    invalid_ids[ident.id] = "contradictory-validity-status"
                    issues.append(msg)
                    continue
                if val.evidence.request_method.upper() != "GET":
                    msg = f"{label} identity_validity for {ident.id!r} used non-GET evidence."
                    invalid_ids[ident.id] = "contradictory-validity-method"
                    issues.append(msg)
                    continue
                effective_path = cfg_check or val.check_path
                if not effective_path:
                    msg = (
                        f"{label} identity_validity for {ident.id!r} has inline evidence "
                        "without a declared check_path."
                    )
                    invalid_ids[ident.id] = "missing-validity-check-path"
                    issues.append(msg)
                    continue
                if not _urls_match_target_and_path(
                    val.evidence.request_url, effective_path, snapshot.target
                ):
                    msg = (
                        f"{label} identity_validity for {ident.id!r} URL {val.evidence.request_url!r} "
                        f"contradicts target/path ({snapshot.target}, {effective_path!r})."
                    )
                    invalid_ids[ident.id] = "contradictory-validity-url"
                    issues.append(msg)
                    continue

                re_val = evaluate_identity_validity_response(
                    ident, effective_path, val.evidence.response_status, val.evidence
                )
                if re_val.status != "valid":
                    reason = f"invalid-inline-validity:{re_val.status}:{re_val.reason}"
                    invalid_ids[ident.id] = reason
                    issues.append(
                        f"{label} identity_validity for {ident.id!r} inline evidence failed "
                        f"validation ({re_val.status}: {re_val.reason})."
                    )
                    continue
                if val.observed_subject and re_val.observed_subject and val.observed_subject != re_val.observed_subject:
                    invalid_ids[ident.id] = "contradictory-observed-subject"
                    issues.append(
                        f"{label} identity_validity for {ident.id!r} observed_subject {val.observed_subject!r} "
                        f"contradicts evidence subject {re_val.observed_subject!r}."
                    )
                    continue
                # The collector checks all recognized subject fields against the
                # expected principal; its first observed field may be another alias.
                if val.status != "valid":
                    unverified_ids.add(ident.id)
                    issues.append(
                        f"{label} {ident.id!r} reported identity_validity.status={val.status!r}."
                    )
            else:
                if val.http_status is not None and not (200 <= val.http_status < 300):
                    invalid_ids[ident.id] = f"contradictory-validity-http-status:{val.http_status}"
                    issues.append(
                        f"{label} identity_validity for {ident.id!r} has non-2xx status {val.http_status}."
                    )
                    continue
                expected_subj = ident.expected_subject or ident.username
                if expected_subj and val.observed_subject and val.observed_subject != expected_subj:
                    invalid_ids[ident.id] = "subject-mismatch"
                    issues.append(
                        f"{label} identity_validity for {ident.id!r} observed_subject {val.observed_subject!r} "
                        f"!= expected {expected_subj!r}."
                    )
                    continue
                attested_ok = (
                    snapshot_attested
                    and val.status == "valid"
                    and len(val.evidence_sha256) == 64
                    and val.http_status is not None
                )
                if not attested_ok and (must_verify_id or val.status == "valid"):
                    unverified_ids.add(ident.id)
                    issues.append(
                        f"{label} {ident.id!r} lacks inline identity Evidence or verified HMAC attestation."
                    )

        if auth_fail_reasons:
            reason = f"auth-failure-observed ({', '.join(auth_fail_reasons[:3])})"
            invalid_ids[ident.id] = reason
            issues.append(
                f"{label} {ident.id!r} observed HTTP 401 failure ({reason}); "
                "sessions not treated as valid deny."
            )
            continue

        if must_verify_id and val is None:
            unverified_ids.add(ident.id)
            issues.append(f"{label} {ident.id!r} lacks required identity_validity proof.")

    return invalid_ids, unverified_ids, issues


def _verify_observation_evidence(
    obs: ObservedAccess | None,
    *,
    resource: DriftResource,
    identity: DriftIdentity,
    expected: ExpectedDecision | None,
    snapshot_target: str,
    snapshot_attested: bool,
    identity_invalid_reason: str | None,
    label: str,
) -> tuple[ObservedAccess | None, bool, str | None]:
    """Independently verify supporting evidence consistency for both allow and deny observations.

    Never trusts `evidence_verified=True` alone from imported JSON unless backed by verified
    inline `Evidence` OR a caller-verified HMAC-SHA256 `SnapshotAttestation`.
    """
    if obs is None:
        return None, False, None

    if identity_invalid_reason is not None:
        downgraded = obs.model_copy(
            update={
                "decision": "inconclusive",
                "reason": f"invalid-identity-session:{identity_invalid_reason}",
                "evidence_verified": False,
            }
        )
        return downgraded, False, None

    if obs.decision in ("missing", "inconclusive"):
        return obs, False, None

    ev = obs.evidence
    if not identity.anonymous and (
        obs.http_status == 401 or (ev is not None and ev.response_status == 401)
    ):
        downgraded = obs.model_copy(
            update={
                "decision": "inconclusive",
                "reason": "auth-failure-http-401 (authenticated identity cannot establish deny via 401)",
                "evidence_verified": False,
            }
        )
        return downgraded, False, f"{label} {(identity.id, resource.id)!r}: HTTP 401 for authenticated identity treated as inconclusive."

    if ev is not None:
        if obs.http_status is None or obs.http_status != ev.response_status:
            err = f"{label} {(identity.id, resource.id)!r}: contradictory http_status={obs.http_status!r} vs evidence.response_status={ev.response_status!r}."
            downgraded = obs.model_copy(
                update={
                    "decision": "inconclusive",
                    "reason": f"contradictory-status ({obs.http_status} != {ev.response_status})",
                    "evidence_verified": False,
                }
            )
            return downgraded, False, err

        if ev.request_method.upper() != resource.method.upper():
            err = f"{label} {(identity.id, resource.id)!r}: contradictory evidence method {ev.request_method!r} vs resource method {resource.method.upper()!r}."
            downgraded = obs.model_copy(
                update={
                    "decision": "inconclusive",
                    "reason": f"contradictory-method ({ev.request_method} != {resource.method.upper()})",
                    "evidence_verified": False,
                }
            )
            return downgraded, False, err

        if not _urls_match_target_and_path(ev.request_url, resource.path, snapshot_target):
            err = f"{label} {(identity.id, resource.id)!r}: evidence URL {ev.request_url!r} does not match resource path {resource.path!r}."
            downgraded = obs.model_copy(
                update={
                    "decision": "inconclusive",
                    "reason": f"contradictory-resource-url ({urlsplit(ev.request_url).path} != {resource.path})",
                    "evidence_verified": False,
                }
            )
            return downgraded, False, err

        ctype = next(
            (v for k, v in ev.response_headers.items() if k.lower() == "content-type"),
            "",
        )
        re_dec, re_reason, re_verified = classify_response_evidence(
            ev.response_status,
            ev.response_body,
            resource.method,
            content_type=ctype,
            resource=resource,
            expected=expected,
            identity=identity,
        )
        if not re_verified or re_dec != obs.decision:
            err = (
                f"{label} {(identity.id, resource.id)!r}: observation decision {obs.decision!r} "
                f"contradicts/lacks evidence ({re_dec}:{re_reason})."
            )
            downgraded = obs.model_copy(
                update={
                    "decision": "inconclusive",
                    "reason": f"insufficient-or-contradictory-evidence:{re_reason}",
                    "evidence_verified": False,
                }
            )
            return downgraded, False, err

        return obs, True, None

    # No inline Evidence present (`obs.evidence is None`): ONLY trusted via verified HMAC attestation!
    if snapshot_attested and obs.evidence_verified is True and len(obs.evidence_sha256) == 64:
        st = obs.http_status
        if obs.decision == "allow" and st is not None and 200 <= st < 300:
            return obs, True, None
        if obs.decision == "deny" and (
            st == 403
            or (st == 401 and identity.anonymous)
            or (st == 404 and expected is not None and expected.expected_decision == "deny" and 404 in expected.expected_status_codes)
        ):
            return obs, True, None
        err = f"{label} {(identity.id, resource.id)!r}: attested stripped observation has inconsistent http_status={st!r} for decision={obs.decision!r}."
        downgraded = obs.model_copy(
            update={
                "decision": "inconclusive",
                "reason": f"contradictory-attested-status:{st}",
                "evidence_verified": False,
            }
        )
        return downgraded, False, err

    warn: str | None = None
    if obs.evidence_verified is True:
        warn = (
            f"{label} {(identity.id, resource.id)!r}: claimed evidence_verified=true without HTTP Evidence "
            "or verified snapshot attestation; treated as unverified."
        )
    return obs, False, warn


def _classify_cell(
    identity: DriftIdentity,
    resource: DriftResource,
    expected: ExpectedDecision | None,
    approved: ApprovedPolicyChange | None,
    b_obs: ObservedAccess | None,
    c_obs: ObservedAccess | None,
    *,
    policy_version: str,
    base_evidence_verified: bool = False,
    cand_evidence_verified: bool = False,
    identity_verified: bool = True,
) -> tuple[
    DriftCategory,
    DriftFindingStatus,
    Severity,
    bool,
    bool,
    str,
    ApprovedPolicyChange | None,
]:
    b_dec = b_obs.decision if b_obs is not None else "missing"
    c_dec = c_obs.decision if c_obs is not None else "missing"
    both_verified = base_evidence_verified and cand_evidence_verified and identity_verified
    if not identity_verified:
        unverified_note = " (unverified: missing required identity validity proof)"
    elif not (base_evidence_verified and cand_evidence_verified):
        unverified_note = " (unverified: missing supporting HTTP evidence)"
    else:
        unverified_note = ""

    # 1. Incomplete or ambiguous telemetry stays explicitly inconclusive — never guesses.
    if b_dec in ("inconclusive", "missing") or c_dec in ("inconclusive", "missing"):
        reasons: list[str] = []
        if b_dec in ("inconclusive", "missing"):
            reasons.append(f"baseline={b_dec} ({b_obs.reason if b_obs else 'absent'})")
        if c_dec in ("inconclusive", "missing"):
            reasons.append(f"candidate={c_dec} ({c_obs.reason if c_obs else 'absent'})")
        return (
            "inconclusive",
            "inconclusive",
            Severity.INFO,
            False,
            expected is None,
            "Insufficient evidence to classify drift: " + "; ".join(reasons),
            None,
        )

    # 2. Explicitly approved intentional policy transition scoped cleanly to policy_version & expectation.
    approval_valid = (
        approved is not None
        and approved.policy_version == policy_version
        and approved.from_decision == b_dec
        and approved.to_decision == c_dec
        and expected is not None
        and expected.expected_decision == approved.to_decision
    )
    if approval_valid and approved is not None:
        ticket_note = f" [{approved.ticket}]" if approved.ticket else ""
        return (
            "approved_change",
            "confirmed" if both_verified else "suspected",
            Severity.INFO,
            False,
            False,
            f"Approved policy change{ticket_note} by {approved.approved_by}: {approved.reason}{unverified_note}",
            approved,
        )

    # 3. No explicit expected policy defined -> NEVER mark a security violation.
    if expected is None:
        if b_dec != c_dec:
            return (
                "unmodeled_change",
                "suspected",
                Severity.INFO,
                False,
                True,
                (
                    f"Access changed ({b_dec} -> {c_dec}) with no explicit expected policy in manifest; "
                    "add an expected_policies rule before classifying as a violation."
                ),
                None,
            )
        return (
            "unchanged_unmodeled",
            "suspected",
            Severity.INFO,
            False,
            True,
            f"Observed unchanged {b_dec!r} without an explicit expected policy in manifest.",
            None,
        )

    # 4. Explicit expected policy present -> apply deterministic security & availability checks.
    exp = expected.expected_decision
    if exp == "deny":
        if c_dec == "allow":
            cross_tenant = bool(resource.tenant and identity.tenant and resource.tenant != identity.tenant)
            is_admin = resource.classification == "admin"
            sev = Severity.CRITICAL if (cross_tenant or is_admin) else Severity.HIGH
            verb = "gained unexpected access (deny -> allow)" if b_dec == "deny" else "persisted unexpected allow"
            scope_note = "cross-tenant resource" if cross_tenant else f"{resource.classification} resource"
            weak_status = c_obs is None or c_obs.http_status is None or c_obs.http_status in (202, 207)
            has_protected_proof = cand_evidence_verified and identity_verified and not weak_status
            status: DriftFindingStatus = "confirmed" if has_protected_proof else "suspected"
            suffix = "" if has_protected_proof else " (unconfirmed: lacking verified protected-resource body evidence)"
            return (
                "unexpected_access_gain",
                status,
                sev,
                True,
                False,
                f"Security policy violation on {scope_note}: {identity.id} {verb} against expected 'deny'{suffix}.",
                None,
            )
        if b_dec == "allow":
            return (
                "remediated_access",
                "confirmed" if both_verified else "suspected",
                Severity.INFO,
                False,
                False,
                f"Candidate enforces expected 'deny' where baseline previously allowed access (unapproved){unverified_note}.",
                None,
            )
        return (
            "unchanged_deny",
            "confirmed" if both_verified else "suspected",
            Severity.INFO,
            False,
            False,
            f"Access remains denied matching explicit expected policy{unverified_note}.",
            None,
        )

    # exp == "allow"
    if c_dec == "deny":
        return (
            "broken_expected_access",
            "confirmed" if both_verified else "suspected",
            Severity.MEDIUM,
            False,
            False,
            f"Expected 'allow' access stopped working in candidate ({b_dec} -> deny){unverified_note}.",
            None,
        )
    if b_dec == "deny":
        return (
            "restored_expected_access",
            "confirmed" if both_verified else "suspected",
            Severity.LOW,
            False,
            False,
            f"Candidate matches expected 'allow' where baseline previously denied (unapproved){unverified_note}.",
            None,
        )
    return (
        "unchanged_allow",
        "confirmed" if both_verified else "suspected",
        Severity.INFO,
        False,
        False,
        f"Access remains allowed matching explicit expected policy{unverified_note}.",
        None,
    )


def compare_snapshots(
    manifest: DriftManifest,
    baseline: DriftSnapshot,
    candidate: DriftSnapshot,
    *,
    redactor: Redactor | None = None,
    raw_evidence: bool = False,
    provenance: str = "snapshot-compare",
    strict_compatibility: bool = True,
    reject_anomalies: bool = False,
    attestation_key: bytes | str | None = None,
    baseline_attestation_key: bytes | str | None = None,
    candidate_attestation_key: bytes | str | None = None,
) -> DriftReport:
    """Compare two authorized environment snapshots against an explicit DriftManifest."""
    t0 = time.perf_counter()

    b_key = baseline_attestation_key if baseline_attestation_key is not None else attestation_key
    c_key = candidate_attestation_key if candidate_attestation_key is not None else attestation_key
    b_attested, b_att_msg = verify_snapshot_attestation(baseline, attestation_key=b_key, label="baseline")
    c_attested, c_att_msg = verify_snapshot_attestation(candidate, attestation_key=c_key, label="candidate")

    issues: list[str] = []
    if baseline.attestation is not None and not b_attested:
        if strict_compatibility and b_key is not None:
            raise ValueError(b_att_msg)
        issues.append(b_att_msg)
    if candidate.attestation is not None and not c_attested:
        if strict_compatibility and c_key is not None:
            raise ValueError(c_att_msg)
        issues.append(c_att_msg)

    base_obs, base_issues = validate_snapshot_compatibility(
        manifest,
        baseline,
        label="baseline",
        strict_policy_version=strict_compatibility,
        reject_unknown_observations=strict_compatibility,
        reject_anomalies=reject_anomalies,
    )
    cand_obs, cand_issues = validate_snapshot_compatibility(
        manifest,
        candidate,
        label="candidate",
        strict_policy_version=strict_compatibility,
        reject_unknown_observations=strict_compatibility,
        reject_anomalies=reject_anomalies,
    )
    issues.extend(base_issues)
    issues.extend(cand_issues)

    base_invalid_ids, base_unverified_ids, b_id_issues = _validate_snapshot_identities(
        manifest,
        baseline,
        base_obs,
        label="baseline",
        strict_compatibility=strict_compatibility,
        snapshot_attested=b_attested,
    )
    cand_invalid_ids, cand_unverified_ids, c_id_issues = _validate_snapshot_identities(
        manifest,
        candidate,
        cand_obs,
        label="candidate",
        strict_compatibility=strict_compatibility,
        snapshot_attested=c_attested,
    )
    issues.extend(b_id_issues)
    issues.extend(c_id_issues)

    invalid_identities_list = sorted(
        {f"baseline:{k}" for k in base_invalid_ids} | {f"candidate:{k}" for k in cand_invalid_ids}
    )

    policy_map = {(p.identity_id, p.resource_id): p for p in manifest.expected_policies}
    approved_map: dict[tuple[str, str, str, str, str], ApprovedPolicyChange] = {
        (a.identity_id, a.resource_id, a.policy_version, a.from_decision, a.to_decision): a
        for a in manifest.approved_changes
    }

    entries: list[DriftEntry] = []
    counts: dict[str, int] = {
        "unexpected_access_gain": 0,
        "broken_expected_access": 0,
        "approved_change": 0,
        "unmodeled_change": 0,
        "unchanged_allow": 0,
        "unchanged_deny": 0,
        "unchanged_unmodeled": 0,
        "remediated_access": 0,
        "restored_expected_access": 0,
        "inconclusive": 0,
    }
    violations = 0
    confirmed_violations = 0
    suspected_findings = 0
    mandatory_cells = 0
    mandatory_missing_policy = 0
    mandatory_missing_observation = 0
    mandatory_insufficient_evidence = 0
    mandatory_invalid_identity = 0
    mandatory_incomplete = 0

    for ident in manifest.identities:
        b_id_invalid = base_invalid_ids.get(ident.id)
        c_id_invalid = cand_invalid_ids.get(ident.id)
        for res in manifest.resources:
            pair = (ident.id, res.id)
            expected = policy_map.get(pair)
            is_mandatory = (
                (manifest.policy_coverage == "all_cells")
                or (ident.mandatory and res.mandatory)
                or (expected is not None)
            )

            b_o, b_verified, b_warn = _verify_observation_evidence(
                base_obs.get(pair),
                resource=res,
                identity=ident,
                expected=expected,
                snapshot_target=baseline.target,
                snapshot_attested=b_attested,
                identity_invalid_reason=b_id_invalid,
                label="baseline",
            )
            c_o, c_verified, c_warn = _verify_observation_evidence(
                cand_obs.get(pair),
                resource=res,
                identity=ident,
                expected=expected,
                snapshot_target=candidate.target,
                snapshot_attested=c_attested,
                identity_invalid_reason=c_id_invalid,
                label="candidate",
            )
            if b_warn:
                issues.append(b_warn)
            if c_warn:
                issues.append(c_warn)

            b_dec = b_o.decision if b_o is not None else "missing"
            c_dec = c_o.decision if c_o is not None else "missing"
            approved = approved_map.get((ident.id, res.id, manifest.policy_version, b_dec, c_dec))

            id_verified = (
                (b_id_invalid is None)
                and (c_id_invalid is None)
                and (ident.id not in base_unverified_ids)
                and (ident.id not in cand_unverified_ids)
            )
            category, status, sev, is_violation, requires_policy, reason, app_ref = _classify_cell(
                ident,
                res,
                expected,
                approved,
                b_o,
                c_o,
                policy_version=manifest.policy_version,
                base_evidence_verified=b_verified,
                cand_evidence_verified=c_verified,
                identity_verified=id_verified,
            )
            counts[category] += 1
            if is_violation:
                violations += 1
                if status == "confirmed":
                    confirmed_violations += 1
            if status == "suspected":
                suspected_findings += 1

            if is_mandatory:
                mandatory_cells += 1
                missing_pol = expected is None
                missing_obs = b_dec == "missing" or c_dec == "missing"
                id_invalid = (
                    (b_id_invalid is not None)
                    or (c_id_invalid is not None)
                    or (ident.id in base_unverified_ids)
                    or (ident.id in cand_unverified_ids)
                )
                insuff_ev = (not missing_obs) and (
                    (not b_verified)
                    or (not c_verified)
                    or (category == "inconclusive")
                )
                if missing_pol:
                    mandatory_missing_policy += 1
                if missing_obs:
                    mandatory_missing_observation += 1
                if id_invalid:
                    mandatory_invalid_identity += 1
                if insuff_ev:
                    mandatory_insufficient_evidence += 1
                if missing_pol or missing_obs or insuff_ev or id_invalid:
                    mandatory_incomplete += 1

            entries.append(
                DriftEntry(
                    identity_id=ident.id,
                    role=ident.role,
                    tenant=ident.tenant,
                    resource_id=res.id,
                    resource_path=res.path,
                    method=res.method.upper(),
                    resource_tenant=res.tenant,
                    expected_decision=expected.expected_decision if expected is not None else None,
                    baseline_decision=b_dec,
                    candidate_decision=c_dec,
                    baseline_status=b_o.http_status if b_o is not None else None,
                    candidate_status=c_o.http_status if c_o is not None else None,
                    category=category,
                    status=status,
                    severity=sev,
                    mandatory=is_mandatory,
                    is_violation=is_violation,
                    requires_policy=requires_policy,
                    baseline_evidence_verified=b_verified,
                    candidate_evidence_verified=c_verified,
                    reason=reason,
                    approved_change_ref=app_ref,
                    baseline_evidence=b_o.evidence if b_o is not None else None,
                    candidate_evidence=c_o.evidence if c_o is not None else None,
                )
            )

    elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 3)
    report = DriftReport(
        doppel_version=__version__,
        manifest_name=manifest.name,
        policy_version=manifest.policy_version,
        baseline_env=baseline.environment,
        candidate_env=candidate.environment,
        baseline_target=baseline.target,
        candidate_target=candidate.target,
        provenance=provenance,
        summary=DriftSummary(
            total_cells=len(entries),
            identities_count=len(manifest.identities),
            resources_count=len(manifest.resources),
            mandatory_cells=mandatory_cells,
            mandatory_missing_policy=mandatory_missing_policy,
            mandatory_missing_observation=mandatory_missing_observation,
            mandatory_insufficient_evidence=mandatory_insufficient_evidence,
            mandatory_invalid_identity=mandatory_invalid_identity,
            mandatory_incomplete=mandatory_incomplete,
            violations=violations,
            confirmed_violations=confirmed_violations,
            suspected_findings=suspected_findings,
            comparison_duration_ms=elapsed_ms,
            **counts,
        ),
        compatibility_issues=issues,
        invalid_identities=invalid_identities_list,
        attestation_status={"baseline": b_att_msg, "candidate": c_att_msg},
        entries=entries,
    )
    if raw_evidence:
        return report
    return redact_drift_report(report, redactor=redactor or Redactor())


async def attach_advisory_summary(
    report: DriftReport, client: OllamaClient
) -> DriftReport:
    """Optionally ask local Ollama for an advisory-only summary; never alters violations."""
    compact_entries = [
        {
            "identity": e.identity_id,
            "role": e.role,
            "tenant": e.tenant,
            "resource": e.resource_id,
            "expected": e.expected_decision,
            "baseline": e.baseline_decision,
            "candidate": e.candidate_decision,
            "category": e.category,
            "violation": e.is_violation,
        }
        for e in report.entries
        if e.category not in ("unchanged_allow", "unchanged_deny")
    ][:30]

    prompt = (
        f"Manifest: {report.manifest_name} (policy {report.policy_version})\n"
        f"Comparison: {report.baseline_env} -> {report.candidate_env}\n"
        f"Counts: {json.dumps(report.summary.model_dump())}\n"
        f"Notable changes (pre-classified deterministically): {json.dumps(compact_entries)}\n"
        "Summarize the authorization posture and suggest prioritized checks."
    )

    if not await client.available():
        advisory = DriftAdvisorySummary(
            model=client._model,
            seed=client._seed,
            status="unavailable",
            summary="Advisory AI explanation unavailable (local Ollama unreachable or model not installed).",
            error="Ollama model unavailable",
        )
        return report.model_copy(update={"advisory": advisory})

    res = await client.structured(
        DriftAdvisoryOutput,
        system=_ADVISORY_SYSTEM,
        prompt=prompt,
        temperature=0.0,
        label="drift-advisory",
    )
    if not res.ok or res.value is None:
        advisory = DriftAdvisorySummary(
            model=res.model,
            seed=res.seed,
            status=res.status if res.status != "ok" else "error",
            summary=f"Advisory AI explanation unavailable ({res.status}).",
            error=res.error,
        )
        return report.model_copy(update={"advisory": advisory})

    out: DriftAdvisoryOutput = res.value  # type: ignore[assignment]
    advisory = DriftAdvisorySummary(
        model=res.model,
        seed=res.seed,
        status="ok",
        summary=out.summary,
        risk_highlights=list(out.risk_highlights),
        recommended_actions=list(out.recommended_actions),
    )
    return report.model_copy(update={"advisory": advisory})
