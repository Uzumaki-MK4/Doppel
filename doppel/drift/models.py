"""Strict Pydantic v2 data contracts for the Authorization Drift Monitor (v1.2.0)."""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field, model_validator

from doppel.core.models import Evidence, Severity

_STRICT = ConfigDict(extra="forbid")

AccessDecision = Literal["allow", "deny", "inconclusive", "missing"]
PolicyDecision = Literal["allow", "deny"]
DriftCategory = Literal[
    "unexpected_access_gain",
    "broken_expected_access",
    "approved_change",
    "unmodeled_change",
    "unchanged_allow",
    "unchanged_deny",
    "unchanged_unmodeled",
    "remediated_access",
    "restored_expected_access",
    "inconclusive",
]


class DriftIdentity(BaseModel):
    """A synthetic test principal belonging to a role and tenant."""

    model_config = _STRICT

    id: str = Field(min_length=1)
    role: str = Field(min_length=1)
    tenant: str = Field(min_length=1)
    username: str = ""
    description: str = ""
    anonymous: bool = False
    mandatory: bool = True
    whoami_path: str = ""
    expected_subject: str = ""
    validity_fields: dict[str, str | int | float | bool] = Field(default_factory=dict)


class DriftResource(BaseModel):
    """An API resource operation tracked by the drift manifest."""

    model_config = _STRICT

    id: str = Field(min_length=1)
    method: str = "GET"
    path: str = Field(min_length=1)
    tenant: str = ""
    owner_identity: str = ""
    classification: Literal["tenant_private", "admin", "shared", "public"] = "tenant_private"
    response_kind: Literal["json_object", "collection", "empty_ok", "login", "any"] = "json_object"
    mandatory: bool = True
    expected_resource_ids: list[str] = Field(default_factory=list)
    resource_id_fields: list[str] = Field(default_factory=list)
    required_fields: list[str] = Field(default_factory=list)
    expected_fields: dict[str, str | int | float | bool] = Field(default_factory=dict)


class ExpectedDecision(BaseModel):
    """Explicit expected access policy for one (identity, resource) pair."""

    model_config = _STRICT

    identity_id: str = Field(min_length=1)
    resource_id: str = Field(min_length=1)
    expected_decision: PolicyDecision
    expected_status_codes: list[int] = Field(default_factory=list)
    policy_note: str = ""


class ApprovedPolicyChange(BaseModel):
    """Documented, approved policy transition scoped cleanly to one policy version."""

    model_config = _STRICT

    id: str = Field(min_length=1)
    policy_version: str = Field(min_length=1)
    identity_id: str = Field(min_length=1)
    resource_id: str = Field(min_length=1)
    from_decision: AccessDecision
    to_decision: PolicyDecision
    approved_by: str = Field(min_length=1)
    ticket: str = ""
    reason: str = Field(min_length=1)


class DriftManifest(BaseModel):
    """Versioned authorization policy manifest using synthetic identities/resources."""

    model_config = _STRICT

    manifest_version: Literal["1.0"] = "1.0"
    policy_version: str = Field(min_length=1)
    name: str = Field(min_length=1)
    description: str = ""
    policy_coverage: Literal["mandatory_resources", "all_cells"] = "mandatory_resources"
    identity_validity_path: str = ""
    require_identity_validity: bool = False
    identities: list[DriftIdentity] = Field(min_length=1)
    resources: list[DriftResource] = Field(min_length=1)
    expected_policies: list[ExpectedDecision] = Field(default_factory=list)
    approved_changes: list[ApprovedPolicyChange] = Field(default_factory=list)

    @model_validator(mode="after")
    def _validate_references(self) -> DriftManifest:
        id_set = [i.id for i in self.identities]
        if len(id_set) != len(set(id_set)):
            raise ValueError("Duplicate identity id in DriftManifest.")
        res_set = [r.id for r in self.resources]
        if len(res_set) != len(set(res_set)):
            raise ValueError("Duplicate resource id in DriftManifest.")

        valid_ids = set(id_set)
        valid_res = set(res_set)

        expected_map: dict[tuple[str, str], ExpectedDecision] = {}
        for pol in self.expected_policies:
            if pol.identity_id not in valid_ids:
                raise ValueError(f"Unknown identity_id in expected_policies: {pol.identity_id!r}")
            if pol.resource_id not in valid_res:
                raise ValueError(f"Unknown resource_id in expected_policies: {pol.resource_id!r}")
            pair = (pol.identity_id, pol.resource_id)
            if pair in expected_map:
                raise ValueError(f"Duplicate expected_policies entry for {pair!r}")
            expected_map[pair] = pol

        seen_app_ids: set[str] = set()
        seen_app_transitions: set[tuple[str, str, str, str]] = set()
        seen_app_targets: dict[tuple[str, str, str], PolicyDecision] = {}
        for app in self.approved_changes:
            if app.id in seen_app_ids:
                raise ValueError(f"Duplicate approved_changes id: {app.id!r}")
            seen_app_ids.add(app.id)
            if app.identity_id not in valid_ids:
                raise ValueError(f"Unknown identity_id in approved_changes: {app.identity_id!r}")
            if app.resource_id not in valid_res:
                raise ValueError(f"Unknown resource_id in approved_changes: {app.resource_id!r}")
            if app.policy_version != self.policy_version:
                raise ValueError(
                    f"Approved change {app.id!r} targets policy_version {app.policy_version!r}, "
                    f"expected {self.policy_version!r}."
                )
            transition_key = (app.identity_id, app.resource_id, app.policy_version, app.from_decision)
            if transition_key in seen_app_transitions:
                raise ValueError(f"Duplicate approved_changes transition for {transition_key!r}")
            seen_app_transitions.add(transition_key)
            pair_ver_key = (app.identity_id, app.resource_id, app.policy_version)
            prev_target = seen_app_targets.get(pair_ver_key)
            if prev_target is not None and prev_target != app.to_decision:
                raise ValueError(
                    f"Conflicting approved_changes targets for {pair_ver_key!r}: "
                    f"{prev_target!r} vs {app.to_decision!r}."
                )
            seen_app_targets[pair_ver_key] = app.to_decision

            pol = expected_map.get((app.identity_id, app.resource_id))
            if pol is None:
                raise ValueError(
                    f"Approved change {app.id!r} for {(app.identity_id, app.resource_id)!r} "
                    "requires a matching expected_policies rule."
                )
            if pol.expected_decision != app.to_decision:
                raise ValueError(
                    f"Approved change {app.id!r} ({app.to_decision!r}) conflicts with expected_policies "
                    f"({pol.expected_decision!r}) for {(app.identity_id, app.resource_id)!r}."
                )

        return self


class ObservedAccess(BaseModel):
    """Observed access outcome for one (identity, resource) pair in one environment."""

    model_config = _STRICT

    identity_id: str = Field(min_length=1)
    resource_id: str = Field(min_length=1)
    method: str = "GET"
    path: str = ""
    decision: AccessDecision
    http_status: int | None = None
    latency_ms: float | None = None
    reason: str = ""
    evidence_verified: bool | None = None
    evidence_sha256: str = ""
    evidence: Evidence | None = None


IdentityValidityStatus = Literal[
    "valid", "anonymous", "expired", "invalid_subject", "error", "unverified"
]


class IdentityValidity(BaseModel):
    """Authentication validity outcome captured for one identity in a snapshot."""

    model_config = _STRICT

    identity_id: str = Field(min_length=1)
    authenticated: bool = True
    status: IdentityValidityStatus = "unverified"
    check_path: str = ""
    http_status: int | None = None
    observed_subject: str = ""
    reason: str = ""
    evidence_sha256: str = ""
    evidence: Evidence | None = None


class SnapshotAttestation(BaseModel):
    """Keyed HMAC-SHA256 attestation enabling trust when raw Evidence is stripped."""

    model_config = _STRICT

    scheme: Literal["hmac-sha256"] = "hmac-sha256"
    key_id: str = Field(min_length=1)
    stripped_evidence: bool = True
    created_at: datetime = Field(default_factory=lambda: datetime.now(UTC))
    signature: str = Field(pattern=r"^[0-9a-f]{64}$")


class DriftSnapshot(BaseModel):
    """Authorization snapshot from a single local environment or saved assessment."""

    model_config = _STRICT

    snapshot_version: Literal["1.0"] = "1.0"
    environment: str = Field(min_length=1)
    target: str = Field(min_length=1)
    policy_version: str = ""
    provenance: str = "saved-snapshot"
    captured_at: datetime = Field(default_factory=lambda: datetime.now(UTC))
    identity_validity: dict[str, IdentityValidity] = Field(default_factory=dict)
    observations: list[ObservedAccess] = Field(default_factory=list)
    attestation: SnapshotAttestation | None = None


DriftFindingStatus = Literal["confirmed", "suspected", "inconclusive"]


class DriftEntry(BaseModel):
    """Evaluated comparison cell for one (identity, resource) matrix coordinate."""

    model_config = _STRICT

    identity_id: str
    role: str
    tenant: str
    resource_id: str
    resource_path: str
    method: str
    resource_tenant: str = ""
    expected_decision: PolicyDecision | None = None
    baseline_decision: AccessDecision
    candidate_decision: AccessDecision
    baseline_status: int | None = None
    candidate_status: int | None = None
    category: DriftCategory
    status: DriftFindingStatus = "confirmed"
    severity: Severity
    mandatory: bool = True
    is_violation: bool = False
    requires_policy: bool = False
    baseline_evidence_verified: bool = False
    candidate_evidence_verified: bool = False
    reason: str
    approved_change_ref: ApprovedPolicyChange | None = None
    baseline_evidence: Evidence | None = None
    candidate_evidence: Evidence | None = None


class DriftAdvisoryOutput(BaseModel):
    """Strict schema requested from an optional local Ollama advisory explainer."""

    model_config = _STRICT

    summary: str = Field(min_length=1, max_length=1200)
    risk_highlights: list[str] = Field(default_factory=list, max_length=10)
    recommended_actions: list[str] = Field(default_factory=list, max_length=10)


class DriftAdvisorySummary(BaseModel):
    """Non-authoritative AI explanation metadata attached only when opted in."""

    model_config = _STRICT

    model: str = ""
    seed: int = 42
    status: Literal[
        "ok", "disabled", "unavailable", "missing_model", "timeout", "invalid_output", "error"
    ] = "disabled"
    advisory_only: bool = True
    summary: str = ""
    risk_highlights: list[str] = Field(default_factory=list)
    recommended_actions: list[str] = Field(default_factory=list)
    error: str | None = None


class DriftSummary(BaseModel):
    """Deterministic aggregate counts and performance telemetry for one comparison."""

    model_config = _STRICT

    total_cells: int
    identities_count: int
    resources_count: int
    mandatory_cells: int = 0
    mandatory_missing_policy: int = 0
    mandatory_missing_observation: int = 0
    mandatory_insufficient_evidence: int = 0
    mandatory_invalid_identity: int = 0
    mandatory_incomplete: int = 0
    violations: int
    confirmed_violations: int = 0
    suspected_findings: int = 0
    unexpected_access_gain: int
    broken_expected_access: int
    approved_change: int
    unmodeled_change: int
    unchanged_allow: int
    unchanged_deny: int
    unchanged_unmodeled: int
    remediated_access: int
    restored_expected_access: int
    inconclusive: int
    comparison_duration_ms: float = 0.0


class DriftReport(BaseModel):
    """Top-level self-describing Authorization Drift comparison artifact."""

    model_config = _STRICT

    doppel_version: str
    manifest_name: str
    policy_version: str
    baseline_env: str
    candidate_env: str
    baseline_target: str
    candidate_target: str
    provenance: str = "snapshot-compare"
    generated_at: datetime = Field(default_factory=lambda: datetime.now(UTC))
    summary: DriftSummary
    compatibility_issues: list[str] = Field(default_factory=list)
    invalid_identities: list[str] = Field(default_factory=list)
    attestation_status: dict[str, str] = Field(default_factory=dict)
    entries: list[DriftEntry] = Field(default_factory=list)
    advisory: DriftAdvisorySummary | None = None
