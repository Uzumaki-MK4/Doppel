"""Authorization Drift Monitor package for Doppel v1.2.0.

Provides strict policy/manifest schemas, local snapshot collection,
deterministic drift comparison across authorized local environments or saved
snapshots, privacy-safe JSON/HTML reporting, and optional advisory AI summaries.
"""

from doppel.drift.collector import (
    classify_response_evidence,
    evaluate_identity_validity_response,
    load_manifest,
    load_snapshot,
    probe_manifest_environment,
    write_snapshot,
)
from doppel.drift.comparator import (
    attach_advisory_summary,
    attest_sanitized_snapshot,
    compare_snapshots,
    compute_evidence_sha256,
    redact_drift_report,
    redact_drift_snapshot,
    validate_snapshot_compatibility,
    verify_snapshot_attestation,
)
from doppel.drift.models import (
    AccessDecision,
    ApprovedPolicyChange,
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
    IdentityValidity,
    IdentityValidityStatus,
    ObservedAccess,
    SnapshotAttestation,
)
from doppel.drift.report import render_drift_report, write_drift_json, write_drift_report

__all__ = [
    "AccessDecision",
    "ApprovedPolicyChange",
    "DriftAdvisorySummary",
    "DriftCategory",
    "DriftEntry",
    "DriftFindingStatus",
    "DriftIdentity",
    "DriftManifest",
    "DriftReport",
    "DriftResource",
    "DriftSnapshot",
    "DriftSummary",
    "ExpectedDecision",
    "IdentityValidity",
    "IdentityValidityStatus",
    "ObservedAccess",
    "SnapshotAttestation",
    "attach_advisory_summary",
    "attest_sanitized_snapshot",
    "classify_response_evidence",
    "compare_snapshots",
    "compute_evidence_sha256",
    "evaluate_identity_validity_response",
    "load_manifest",
    "load_snapshot",
    "probe_manifest_environment",
    "redact_drift_report",
    "redact_drift_snapshot",
    "render_drift_report",
    "validate_snapshot_compatibility",
    "verify_snapshot_attestation",
    "write_drift_json",
    "write_drift_report",
    "write_snapshot",
]
