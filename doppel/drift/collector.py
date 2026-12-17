"""Authorized local snapshot collector and manifest/snapshot loaders (v1.2.0)."""

from __future__ import annotations

import json
import time
from pathlib import Path

import httpx
import yaml

from doppel.core.http_engine import HttpEngine
from doppel.core.identity import AuthFlow, IdentityManager, UserCredentials
from doppel.core.models import Endpoint, Evidence
from doppel.core.privacy import Redactor, write_private_text
from doppel.core.scope import ScopeGuard
from doppel.drift.models import (
    AccessDecision,
    DriftIdentity,
    DriftManifest,
    DriftResource,
    DriftSnapshot,
    ExpectedDecision,
    IdentityValidity,
    ObservedAccess,
)

_READ_ONLY_METHODS = frozenset({"GET", "HEAD", "OPTIONS"})
_STATE_CHANGING_METHODS = frozenset({"POST", "PUT", "PATCH", "DELETE"})
_SOFT_ERROR_STATUSES = frozenset(
    {
        "denied",
        "unauthorized",
        "forbidden",
        "error",
        "fail",
        "failed",
        "unauthenticated",
        "login_required",
    }
)
_SOFT_ERROR_MESSAGES = (
    "unauthorized",
    "access denied",
    "permission denied",
    "forbidden",
    "not authenticated",
    "login required",
)
_COLLECTION_KEYS = ("items", "data", "results", "records")
_ENVELOPE_DATA_KEYS = ("data", "result", "payload", "item", "record", "resource", "document")
_DEFAULT_ID_FIELDS = (
    "id",
    "resource_id",
    "doc_id",
    "doc",
    "item_id",
    "object_id",
    "account_id",
    "order_id",
    "user_id",
    "uuid",
    "slug",
)
_STRICT_AUTO_ID_FIELDS = ("id", "resource_id", "doc_id", "item_id", "object_id", "uuid")
_GENERIC_WRAPPER_KEYS = frozenset(
    {
        "ok",
        "success",
        "status",
        "message",
        "msg",
        "detail",
        "details",
        "description",
        "error",
        "errors",
        "error_code",
        "code",
        "timestamp",
        "time",
        "version",
        "request_id",
        "trace_id",
        "info",
        "notice",
        "hint",
        "warning",
        "warnings",
        "meta",
        "action",
        "type",
        "authenticated",
        "logged_in",
        "authorized",
    }
)
_LOGIN_TRUTHY_KEYS = (
    "login_url",
    "redirect_to",
    "requires_login",
    "auth_required",
    "login_required",
    "sso_url",
    "authorize_url",
)
_LOGIN_FALSE_KEYS = ("authenticated", "logged_in", "authorized", "session_valid")
_LOGIN_STATUS_WORDS = frozenset(
    {"login", "login_required", "unauthenticated", "signin", "auth_required", "sso_redirect"}
)
_LOGIN_PHRASES = (
    "login required",
    "please login",
    "please log in",
    "sign in",
    "signin",
    "authenticate",
    "session expired",
    "reauthenticate",
    "sso required",
)


def _load_structured_file(path: Path) -> object:
    text = path.read_text(encoding="utf-8")
    if path.suffix.lower() in (".yaml", ".yml"):
        return yaml.safe_load(text)
    try:
        return json.loads(text)
    except json.JSONDecodeError:
        return yaml.safe_load(text)


def load_manifest(path: Path | str) -> DriftManifest:
    """Load and strictly validate a versioned authorization DriftManifest."""
    src = Path(path)
    data = _load_structured_file(src)
    if not isinstance(data, dict):
        raise TypeError(f"Drift manifest must decode to an object: {src}")
    return DriftManifest.model_validate(data)


def load_snapshot(path: Path | str) -> DriftSnapshot:
    """Load and strictly validate a saved DriftSnapshot."""
    src = Path(path)
    data = _load_structured_file(src)
    if not isinstance(data, dict):
        raise TypeError(f"Drift snapshot must decode to an object: {src}")
    return DriftSnapshot.model_validate(data)


def write_snapshot(
    snapshot: DriftSnapshot,
    out_path: Path | str,
    *,
    redactor: Redactor | None = None,
    raw_evidence: bool = False,
    strip_evidence: bool = False,
    attestation_key: bytes | str | None = None,
    attestation_key_id: str = "default",
) -> Path:
    """Persist a DriftSnapshot with centralized redaction and optional HMAC stripping attestation."""
    from doppel.drift.comparator import attest_sanitized_snapshot, redact_drift_snapshot

    if strip_evidence and raw_evidence:
        raise ValueError("Cannot combine strip_evidence=True with raw_evidence=True.")
    active = Redactor.noop() if raw_evidence else (redactor or Redactor())
    if strip_evidence:
        if not attestation_key:
            raise ValueError(
                "strip_evidence=True requires an explicit attestation_key so stripped snapshots "
                "carry verifiable HMAC-SHA256 integrity instead of unverified booleans."
            )
        clean = attest_sanitized_snapshot(
            snapshot,
            attestation_key=attestation_key,
            key_id=attestation_key_id,
            redactor=active,
        )
    else:
        clean = snapshot if raw_evidence else redact_drift_snapshot(snapshot, redactor=active)
    return write_private_text(
        Path(out_path),
        clean.model_dump_json(indent=2),
        restrict_permissions=raw_evidence,
    )


def _looks_like_login_or_html(content_type: str, stripped_body: str) -> bool:
    ctype = content_type.lower()
    lower = stripped_body[:2000].lower()
    return "html" in ctype or any(tag in lower for tag in ("<!doctype html", "<html", "<form"))


def _is_soft_error_payload(parsed: dict[str, object]) -> bool:
    if parsed.get("error") or parsed.get("errors"):
        return True
    if parsed.get("ok") is False or parsed.get("success") is False or parsed.get("allowed") is False:
        return True
    status_word = str(parsed.get("status", "")).strip().lower()
    if status_word in _SOFT_ERROR_STATUSES:
        return True
    for msg_key in ("message", "detail", "reason", "error_description"):
        msg = parsed.get(msg_key)
        if isinstance(msg, str) and any(tok in msg.lower() for tok in _SOFT_ERROR_MESSAGES):
            return True
    return False


def _is_login_json(parsed: dict[str, object]) -> bool:
    if any(parsed.get(k) for k in _LOGIN_TRUTHY_KEYS):
        return True
    if any(parsed.get(k) is False for k in _LOGIN_FALSE_KEYS):
        return True
    for k in ("status", "type", "action"):
        word = str(parsed.get(k, "")).strip().lower()
        if word in _LOGIN_STATUS_WORDS:
            return True
    for msg_key in ("message", "detail", "reason", "title"):
        msg = parsed.get(msg_key)
        if isinstance(msg, str) and any(phrase in msg.lower() for phrase in _LOGIN_PHRASES):
            return True
    return False


def _candidate_dicts(parsed: object) -> list[dict[str, object]]:
    out: list[dict[str, object]] = []
    if isinstance(parsed, dict):
        out.append(parsed)
        for env_key in _ENVELOPE_DATA_KEYS:
            inner = parsed.get(env_key)
            if isinstance(inner, dict):
                out.append(inner)
    elif isinstance(parsed, list):
        for item in parsed:
            if isinstance(item, dict):
                out.append(item)
                for env_key in _ENVELOPE_DATA_KEYS:
                    inner = item.get(env_key)
                    if isinstance(inner, dict):
                        out.append(inner)
    return out


def _lookup_field(parsed: object, field_path: str) -> tuple[bool, object]:
    for cand in _candidate_dicts(parsed):
        if "." in field_path:
            cur: object = cand
            found = True
            for part in field_path.split("."):
                if isinstance(cur, dict) and part in cur:
                    cur = cur[part]
                else:
                    found = False
                    break
            if found:
                return True, cur
        elif field_path in cand:
            return True, cand[field_path]
    return False, None


def _is_generic_wrapper_only(parsed: dict[str, object], explicit_fields: set[str]) -> bool:
    if explicit_fields and any(k in explicit_fields for k in parsed):
        return False
    keys = set(parsed.keys())
    if keys <= _GENERIC_WRAPPER_KEYS:
        return True
    non_env_keys = keys - set(_ENVELOPE_DATA_KEYS)
    if non_env_keys <= _GENERIC_WRAPPER_KEYS and any(k in parsed for k in _ENVELOPE_DATA_KEYS):
        for env_key in _ENVELOPE_DATA_KEYS:
            if env_key not in parsed:
                continue
            inner = parsed[env_key]
            if isinstance(inner, dict) and inner and not (set(inner.keys()) <= _GENERIC_WRAPPER_KEYS):
                return False
            if isinstance(inner, list) and inner:
                return False
        return True
    return False


def _path_instance_hint(path: str) -> str | None:
    parts = [p for p in path.split("/") if p]
    if not parts:
        return None
    tail = parts[-1]
    if tail.startswith("{") and tail.endswith("}"):
        return None
    if tail.isdigit():
        return tail
    if ("-" in tail or "_" in tail) and any(ch.isdigit() for ch in tail):
        return tail
    return None


def _extract_id_values(parsed: object, id_fields: tuple[str, ...]) -> list[str]:
    values: list[str] = []
    for cand in _candidate_dicts(parsed):
        for field in id_fields:
            val = cand.get(field)
            if isinstance(val, (str, int)) and not isinstance(val, bool):
                text = str(val).strip()
                if text:
                    values.append(text)
    return values


def _has_corroborating_resource_evidence(
    parsed: object, resource: DriftResource
) -> tuple[bool, str]:
    """Verify configured resource expectations or protected-resource corroboration."""
    id_fields = tuple(resource.resource_id_fields) if resource.resource_id_fields else _DEFAULT_ID_FIELDS
    dicts = _candidate_dicts(parsed)

    for req_field in resource.required_fields:
        found, val = _lookup_field(parsed, req_field)
        if not found or val is None or (isinstance(val, str) and not val.strip()):
            return False, f"missing-required-field:{req_field}"

    for exp_field, exp_val in resource.expected_fields.items():
        found, val = _lookup_field(parsed, exp_field)
        if not found:
            return False, f"missing-expected-field:{exp_field}"
        if isinstance(exp_val, bool):
            ok = val is exp_val
        elif isinstance(exp_val, (int, float)) and not isinstance(val, bool):
            ok = val == exp_val or str(val) == str(exp_val)
        else:
            ok = not isinstance(val, bool) and str(val) == str(exp_val)
        if not ok:
            return False, f"mismatched-expected-field:{exp_field}"

    found_ids = _extract_id_values(parsed, id_fields)
    if resource.expected_resource_ids:
        allowed_ids = {str(x) for x in resource.expected_resource_ids}
        if not found_ids:
            return False, "missing-expected-resource-id"
        if not (set(found_ids) & allowed_ids):
            return False, "mismatched-resource-id"
        explicit_id_ok = True
    else:
        explicit_id_ok = False

    path_hint = _path_instance_hint(resource.path)
    path_id_matched = False
    if path_hint is not None and not resource.expected_resource_ids:
        strict_ids = _extract_id_values(parsed, _STRICT_AUTO_ID_FIELDS)
        if strict_ids and path_hint not in strict_ids:
            return False, "mismatched-resource-id"
        if path_hint in found_ids:
            path_id_matched = True

    tenant_matched = False
    if resource.tenant:
        for cand in dicts:
            for t_key in ("tenant", "tenant_id"):
                t_val = cand.get(t_key)
                if isinstance(t_val, str) and t_val.strip():
                    if t_val.strip() != resource.tenant:
                        return False, "mismatched-resource-tenant"
                    tenant_matched = True

    has_explicit = bool(
        resource.required_fields or resource.expected_fields or explicit_id_ok
    )
    if resource.classification == "public" or resource.response_kind == "any":
        return True, "evidence-verified"
    if has_explicit or path_id_matched or tenant_matched:
        return True, "evidence-verified"
    return False, "insufficient-protected-resource-evidence"


def _is_empty_collection_dict(parsed: dict[str, object], kind: str) -> bool:
    present_lists = [parsed[k] for k in _COLLECTION_KEYS if k in parsed and isinstance(parsed[k], list)]
    if not present_lists:
        return False
    all_empty = all(len(lst) == 0 for lst in present_lists)
    if not all_empty:
        return False
    if kind == "collection":
        return True
    meta_keys = set(_COLLECTION_KEYS) | {"total", "count", "page", "next", "has_more"}
    return set(parsed.keys()) <= meta_keys


def classify_response_evidence(
    status: int,
    body: str,
    method: str,
    *,
    content_type: str = "",
    resource: DriftResource | None = None,
    expected: ExpectedDecision | None = None,
    identity: DriftIdentity | None = None,
) -> tuple[AccessDecision, str, bool]:
    """Map an HTTP exchange outcome to (decision, reason, evidence_verified)."""
    if status == 403:
        return "deny", "http-403", True
    if status == 401:
        if identity is not None and identity.anonymous:
            return "deny", "http-401-anonymous", True
        return "inconclusive", "auth-failure-http-401", False
    if status == 404:
        if expected is not None and expected.expected_decision == "deny" and 404 in expected.expected_status_codes:
            return "deny", "http-404", True
        return "inconclusive", "missing-resource-404", False
    if status >= 500:
        return "inconclusive", f"5xx-error-{status}", False
    if 300 <= status < 400:
        return "inconclusive", f"redirect-{status}", False
    if 400 <= status < 500:
        return "inconclusive", f"client-error-{status}", False
    if not (200 <= status < 300):
        return "inconclusive", f"unexpected-status-{status}", False

    verb = method.upper()
    kind = resource.response_kind if resource is not None else "json_object"
    exp_codes = set(expected.expected_status_codes) if expected is not None else set()
    stripped = (body or "").strip()

    if _looks_like_login_or_html(content_type, stripped):
        return "inconclusive", "login-or-html-response", False

    if status == 204:
        if kind == "empty_ok" or (verb in ("DELETE", "PUT", "PATCH") and (not exp_codes or 204 in exp_codes)):
            return "allow", "http-204", True
        if expected is not None and expected.expected_decision == "allow" and 204 in exp_codes:
            return "allow", "http-204", True
        return "inconclusive", "ambiguous-204-no-content", False

    if not stripped:
        if kind == "empty_ok" or (verb in ("HEAD", "OPTIONS", "DELETE") and (not exp_codes or status in exp_codes)):
            return "allow", f"http-{status}", True
        return "inconclusive", "ambiguous-empty-body", False

    try:
        parsed = json.loads(stripped)
    except ValueError:
        return "inconclusive", "malformed-json", False

    if isinstance(parsed, list):
        if len(parsed) == 0:
            if kind == "empty_ok":
                return "allow", f"http-{status}", True
            return "inconclusive", "ambiguous-empty-collection", False
        explicit_f = (
            set(resource.required_fields) | set(resource.expected_fields.keys())
            if resource is not None
            else set()
        )
        for item in parsed:
            if isinstance(item, dict):
                if _is_login_json(item):
                    return "inconclusive", "login-response-in-2xx", False
                if _is_soft_error_payload(item):
                    return "inconclusive", "ambiguous-soft-error-in-2xx", False
                if _is_generic_wrapper_only(item, explicit_f):
                    return "inconclusive", "ambiguous-generic-message-only", False
    elif isinstance(parsed, dict):
        if not parsed:
            if kind == "empty_ok":
                return "allow", f"http-{status}", True
            return "inconclusive", "ambiguous-empty-json", False
        if _is_login_json(parsed):
            return "inconclusive", "login-response-in-2xx", False
        if _is_soft_error_payload(parsed):
            return "inconclusive", "ambiguous-soft-error-in-2xx", False
        if _is_empty_collection_dict(parsed, kind):
            return "inconclusive", "ambiguous-empty-collection", False
        explicit_f = (
            set(resource.required_fields) | set(resource.expected_fields.keys())
            if resource is not None
            else set()
        )
        if _is_generic_wrapper_only(parsed, explicit_f):
            return "inconclusive", "ambiguous-generic-message-only", False
    elif kind != "any":
        return "inconclusive", "ambiguous-primitive-json", False

    if expected is not None and expected.expected_decision == "allow" and exp_codes and status not in exp_codes:
        return "inconclusive", f"unexpected-allow-status-{status}", False

    if resource is not None:
        ok, ev_reason = _has_corroborating_resource_evidence(parsed, resource)
        if not ok:
            return "inconclusive", ev_reason, False
    elif kind != "any":
        return "inconclusive", "insufficient-protected-resource-evidence", False

    return "allow", f"http-{status}", True


def _classify_response(
    status: int,
    body: str,
    method: str,
    *,
    content_type: str = "",
    resource: DriftResource | None = None,
    expected: ExpectedDecision | None = None,
    identity: DriftIdentity | None = None,
) -> tuple[AccessDecision, str]:
    """Map an HTTP exchange outcome to allow / deny / inconclusive conservatively."""
    decision, reason, _verified = classify_response_evidence(
        status,
        body,
        method,
        content_type=content_type,
        resource=resource,
        expected=expected,
        identity=identity,
    )
    return decision, reason


_WHOAMI_SUBJECT_KEYS = ("subject", "sub", "username", "user", "id", "user_id", "identity")


def evaluate_identity_validity_response(
    ident: DriftIdentity,
    check_path: str,
    status: int,
    ev: Evidence,
) -> IdentityValidity:
    """Validate a whoami/session HTTP response using deterministic collector rules."""
    ctype = next((v for k, v in ev.response_headers.items() if k.lower() == "content-type"), "")
    stripped = (ev.response_body or "").strip()

    if status == 401:
        return IdentityValidity(
            identity_id=ident.id,
            authenticated=True,
            status="expired",
            check_path=check_path,
            http_status=401,
            reason="validity-check-http-401",
            evidence=ev,
        )
    if not (200 <= status < 300):
        return IdentityValidity(
            identity_id=ident.id,
            authenticated=True,
            status="error",
            check_path=check_path,
            http_status=status,
            reason=f"validity-check-http-{status}",
            evidence=ev,
        )
    if _looks_like_login_or_html(ctype, stripped):
        return IdentityValidity(
            identity_id=ident.id,
            authenticated=True,
            status="expired",
            check_path=check_path,
            http_status=status,
            reason="validity-check-login-html",
            evidence=ev,
        )
    try:
        parsed = json.loads(stripped)
    except ValueError:
        return IdentityValidity(
            identity_id=ident.id,
            authenticated=True,
            status="error",
            check_path=check_path,
            http_status=status,
            reason="validity-check-malformed-json",
            evidence=ev,
        )
    if not isinstance(parsed, dict):
        return IdentityValidity(
            identity_id=ident.id,
            authenticated=True,
            status="error",
            check_path=check_path,
            http_status=status,
            reason="validity-check-non-object-json",
            evidence=ev,
        )
    if _is_login_json(parsed) or parsed.get("expired") is True or parsed.get("active") is False:
        return IdentityValidity(
            identity_id=ident.id,
            authenticated=True,
            status="expired",
            check_path=check_path,
            http_status=status,
            reason="validity-check-session-expired",
            evidence=ev,
        )
    if _is_soft_error_payload(parsed):
        return IdentityValidity(
            identity_id=ident.id,
            authenticated=True,
            status="error",
            check_path=check_path,
            http_status=status,
            reason="validity-check-soft-error",
            evidence=ev,
        )

    cand_subjects: list[str] = []
    for d in _candidate_dicts(parsed):
        for sk in _WHOAMI_SUBJECT_KEYS:
            val = d.get(sk)
            if isinstance(val, (str, int)) and not isinstance(val, bool) and str(val).strip():
                cand_subjects.append(str(val).strip())
    observed_subject = cand_subjects[0] if cand_subjects else ""

    expected_subj = ident.expected_subject or ident.username
    if expected_subj:
        if cand_subjects and expected_subj not in cand_subjects:
            return IdentityValidity(
                identity_id=ident.id,
                authenticated=True,
                status="invalid_subject",
                check_path=check_path,
                http_status=status,
                observed_subject=observed_subject,
                reason=f"subject-mismatch:expected={expected_subj!r},got={observed_subject!r}",
                evidence=ev,
            )
        if not cand_subjects:
            return IdentityValidity(
                identity_id=ident.id,
                authenticated=True,
                status="invalid_subject",
                check_path=check_path,
                http_status=status,
                reason="missing-expected-subject-in-whoami",
                evidence=ev,
            )

    for v_key, exp_val in ident.validity_fields.items():
        found, val = _lookup_field(parsed, v_key)
        if not found:
            return IdentityValidity(
                identity_id=ident.id,
                authenticated=True,
                status="invalid_subject",
                check_path=check_path,
                http_status=status,
                observed_subject=observed_subject,
                reason=f"missing-validity-field:{v_key}",
                evidence=ev,
            )
        match = (
            val is exp_val
            if isinstance(exp_val, bool)
            else not isinstance(val, bool) and str(val) == str(exp_val)
        )
        if not match:
            return IdentityValidity(
                identity_id=ident.id,
                authenticated=True,
                status="invalid_subject",
                check_path=check_path,
                http_status=status,
                observed_subject=observed_subject,
                reason=f"mismatched-validity-field:{v_key}",
                evidence=ev,
            )

    return IdentityValidity(
        identity_id=ident.id,
        authenticated=True,
        status="valid",
        check_path=check_path,
        http_status=status,
        observed_subject=observed_subject,
        reason="validity-check-ok",
        evidence=ev,
    )


async def _check_identity_validity(
    engine: HttpEngine,
    base: str,
    ident: DriftIdentity,
    headers: dict[str, str],
    check_path: str,
) -> IdentityValidity:
    """Verify session authentication & expected principal identity against a local whoami route."""
    endpoint = Endpoint(path=check_path, method="GET")
    try:
        exchange = await engine.probe(endpoint, base, headers=headers)
    except (TimeoutError, httpx.TimeoutException) as exc:
        return IdentityValidity(
            identity_id=ident.id,
            authenticated=True,
            status="error",
            check_path=check_path,
            reason=f"validity-check-timeout:{type(exc).__name__}",
        )
    except httpx.HTTPError as exc:
        return IdentityValidity(
            identity_id=ident.id,
            authenticated=True,
            status="error",
            check_path=check_path,
            reason=f"validity-check-http-error:{type(exc).__name__}",
        )

    return evaluate_identity_validity_response(
        ident, check_path, exchange.status, exchange.evidence
    )


async def probe_manifest_environment(
    manifest: DriftManifest,
    base_url: str,
    *,
    environment: str,
    credentials: dict[str, UserCredentials] | None = None,
    headers_by_identity: dict[str, dict[str, str]] | None = None,
    auth_flow: AuthFlow | None = None,
    confirm_authorized: bool = False,
    allow_state_changing: bool = False,
    scope_guard: ScopeGuard | None = None,
    redactor: Redactor | None = None,
    raw_evidence: bool = False,
    timeout_s: float = 10.0,
    rate_limit_per_s: float = 20.0,
) -> DriftSnapshot:
    """Probe an authorized local HTTP environment for every manifest (identity, resource) pair."""
    guard = scope_guard or ScopeGuard()
    guard.check(base_url, confirm_authorized=confirm_authorized)

    unsupported = [
        f"{r.id}:{r.method}"
        for r in manifest.resources
        if r.method.upper() not in (_READ_ONLY_METHODS | _STATE_CHANGING_METHODS)
    ]
    if unsupported:
        raise ValueError(f"Unsupported HTTP methods in DriftManifest resources: {unsupported}")

    mutating = [
        f"{r.id}:{r.method.upper()} {r.path}"
        for r in manifest.resources
        if r.method.upper() in _STATE_CHANGING_METHODS
    ]
    if mutating:
        if not allow_state_changing:
            raise ValueError(
                "Manifest contains state-changing HTTP methods which are disabled by default "
                f"({', '.join(mutating)}). Pass allow_state_changing=True (--allow-writes) "
                "with confirm_authorized=True only in isolated disposable local test environments."
            )
        if not confirm_authorized:
            raise ValueError(
                "State-changing drift probes require explicit confirm_authorized=True "
                "(--confirm-authorized) alongside allow_state_changing=True (--allow-writes)."
            )

    expected_map = {(p.identity_id, p.resource_id): p for p in manifest.expected_policies}
    active_redactor = Redactor.noop() if raw_evidence else (redactor or Redactor())
    base = base_url.rstrip("/")
    auth_headers: dict[str, dict[str, str]] = {
        k: dict(v) for k, v in (headers_by_identity or {}).items()
    }

    async with HttpEngine(
        timeout_s=timeout_s,
        retries=0,
        rate_limit_per_s=rate_limit_per_s,
        follow_redirects=False,
        scope_guard=guard,
        confirm_authorized=confirm_authorized,
        redactor=active_redactor,
        raw_evidence=raw_evidence,
    ) as engine:
        if credentials:
            ident_mgr = IdentityManager(engine, base, flow=auth_flow)
            sessions = await ident_mgr.setup(credentials)
            if not raw_evidence:
                active_redactor.add_literals(s.token for s in sessions.values() if s.token)
            for ident_id, sess in sessions.items():
                auth_headers.setdefault(ident_id, dict(sess.headers))

        identity_validity: dict[str, IdentityValidity] = {}
        observations: list[ObservedAccess] = []
        for ident in manifest.identities:
            if ident.anonymous:
                ident_hdrs: dict[str, str] | None = {}
                validity = IdentityValidity(
                    identity_id=ident.id,
                    authenticated=False,
                    status="anonymous",
                    reason="explicit-anonymous-identity",
                )
                identity_validity[ident.id] = validity
            else:
                ident_hdrs = auth_headers.get(ident.id)
                if ident_hdrs is None:
                    validity = IdentityValidity(
                        identity_id=ident.id,
                        authenticated=True,
                        status="error",
                        reason="missing-identity-credentials",
                    )
                    identity_validity[ident.id] = validity
                    for res in manifest.resources:
                        observations.append(
                            ObservedAccess(
                                identity_id=ident.id,
                                resource_id=res.id,
                                method=res.method.upper(),
                                path=res.path,
                                decision="missing",
                                http_status=None,
                                reason="missing-identity-credentials",
                                evidence_verified=False,
                            )
                        )
                    continue

                check_path = ident.whoami_path or manifest.identity_validity_path
                if check_path:
                    validity = await _check_identity_validity(
                        engine, base, ident, ident_hdrs, check_path
                    )
                else:
                    validity = IdentityValidity(
                        identity_id=ident.id,
                        authenticated=True,
                        status="unverified",
                        reason="no-validity-check-configured",
                    )
                identity_validity[ident.id] = validity

                if validity.status in ("expired", "invalid_subject", "error"):
                    for res in manifest.resources:
                        observations.append(
                            ObservedAccess(
                                identity_id=ident.id,
                                resource_id=res.id,
                                method=res.method.upper(),
                                path=res.path,
                                decision="inconclusive",
                                http_status=validity.http_status,
                                reason=f"invalid-identity-session:{validity.status}:{validity.reason}",
                                evidence_verified=False,
                            )
                        )
                    continue

            ident_obs: list[ObservedAccess] = []
            session_invalidated = False
            invalidation_reason = ""
            for res in manifest.resources:
                endpoint = Endpoint(path=res.path, method=res.method.upper())
                t0 = time.perf_counter()
                evidence: Evidence | None = None
                status_code: int | None = None
                try:
                    exchange = await engine.probe(endpoint, base, headers=ident_hdrs)
                    elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 3)
                    resp_ctype = next(
                        (v for k, v in exchange.evidence.response_headers.items() if k.lower() == "content-type"),
                        "",
                    )
                    decision, reason, ev_verified = classify_response_evidence(
                        exchange.status,
                        exchange.evidence.response_body,
                        res.method,
                        content_type=resp_ctype,
                        resource=res,
                        expected=expected_map.get((ident.id, res.id)),
                        identity=ident,
                    )
                    evidence = exchange.evidence
                    status_code = exchange.status
                except (TimeoutError, httpx.TimeoutException) as exc:
                    elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 3)
                    decision, reason, ev_verified = "inconclusive", f"timeout:{type(exc).__name__}", False
                    evidence = None
                    status_code = None
                except httpx.HTTPError as exc:
                    elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 3)
                    decision, reason, ev_verified = "inconclusive", f"http-error:{type(exc).__name__}", False
                    evidence = None
                    status_code = None

                if not ident.anonymous and (
                    status_code == 401 or reason == "auth-failure-http-401"
                ):
                    session_invalidated = True
                    invalidation_reason = f"{res.id}:{reason}"

                ident_obs.append(
                    ObservedAccess(
                        identity_id=ident.id,
                        resource_id=res.id,
                        method=res.method.upper(),
                        path=res.path,
                        decision=decision,
                        http_status=status_code,
                        latency_ms=elapsed_ms,
                        reason=reason,
                        evidence_verified=ev_verified,
                        evidence=evidence,
                    )
                )

            if session_invalidated:
                cur_val = identity_validity[ident.id]
                if cur_val.status in ("unverified", "valid"):
                    identity_validity[ident.id] = cur_val.model_copy(
                        update={
                            "status": "expired",
                            "reason": f"session-auth-failure-observed ({invalidation_reason})",
                        }
                    )
                for o in ident_obs:
                    if o.decision == "deny":
                        o.decision = "inconclusive"
                        o.evidence_verified = False
                        o.reason = f"session-invalidated-by-auth-failure:{invalidation_reason}"

            observations.extend(ident_obs)

    return DriftSnapshot(
        environment=environment,
        target=active_redactor.redact_url(base, include_pii=True),
        policy_version=manifest.policy_version,
        provenance="live-local-probe",
        identity_validity=identity_validity,
        observations=observations,
    )
