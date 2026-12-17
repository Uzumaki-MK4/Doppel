"""Centralized privacy & secret redaction (Phase 1).

By default, Doppel redacts credentials, cookies, tokens, sensitive query
parameters, and configurable personal data across HTTP evidence, exports (JSON/HTML),
new cassette recordings, AI traces, and logs. Raw unredacted persistence is
strictly opt-in (`raw_evidence=True` / `--raw-evidence`) and uses restrictive
filesystem permissions (`0700` directories, `0600` files).
"""

from __future__ import annotations

import json
import logging
import os
import re
import stat
from collections.abc import Iterable
from contextlib import suppress
from pathlib import Path
from typing import TYPE_CHECKING, Any
from urllib.parse import parse_qsl, quote, urlsplit, urlunsplit

if TYPE_CHECKING:
    from doppel.core.models import AITrace, Evidence, Finding, InconclusiveCheck, ScanResult
    from doppel.settings import PrivacyConfig, Settings

REDACTED = "[REDACTED]"

_SENSITIVE_HEADERS: frozenset[str] = frozenset(
    {
        "authorization",
        "proxy-authorization",
        "cookie",
        "set-cookie",
        "cookie2",
        "set-cookie2",
        "x-api-key",
        "api-key",
        "x-auth-token",
        "x-access-token",
        "x-refresh-token",
        "x-csrf-token",
        "x-xsrf-token",
        "x-session-token",
        "x-amz-security-token",
        "www-authenticate",
        "proxy-authenticate",
    }
)

_SENSITIVE_QUERY_KEYS: frozenset[str] = frozenset(
    {
        "token",
        "auth",
        "auth_token",
        "access_token",
        "refresh_token",
        "id_token",
        "api_key",
        "apikey",
        "key",
        "secret",
        "client_secret",
        "api_secret",
        "secret_key",
        "password",
        "passwd",
        "pass",
        "pwd",
        "session",
        "session_id",
        "sid",
        "jwt",
        "code",
        "otp",
        "pin",
        "sig",
        "signature",
        "private_key",
        "credential",
    }
)

_CREDENTIAL_JSON_KEYS: frozenset[str] = frozenset(
    {
        "password",
        "passwd",
        "pass",
        "pwd",
        "auth_token",
        "access_token",
        "refresh_token",
        "id_token",
        "token",
        "jwt",
        "api_key",
        "apikey",
        "client_secret",
        "api_secret",
        "secret_key",
        "private_key",
        "credential",
        "credentials",
        "session",
        "session_id",
        "sid",
        "cookie",
        "cookies",
        "authorization",
        "otp",
        "pin",
    }
)

_SECRET_JSON_KEYS: frozenset[str] = frozenset({"secret"})

_COOKIE_META_ATTRS: frozenset[str] = frozenset(
    {"path", "domain", "expires", "max-age", "samesite", "priority"}
)

_AUTH_SCHEME_RE = re.compile(r"^\s*(Bearer|Basic|Token|Digest|ApiKey)\s+\S+.*$", re.IGNORECASE)
_BEARER_TEXT_RE = re.compile(
    r"\b(Bearer|Basic|Token|Digest)\s+([A-Za-z0-9._~+/=-]{6,})", re.IGNORECASE
)
_JWT_RE = re.compile(r"\beyJ[A-Za-z0-9_-]{4,}\.eyJ[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]*")
_PEM_RE = re.compile(
    r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----"
)
_API_TOKEN_RE = re.compile(
    r"\b(?:sk-[A-Za-z0-9_-]{16,}|gh[pousr]_[A-Za-z0-9]{20,}|AKIA[0-9A-Z]{16}|"
    r"AIza[0-9A-Za-z_-]{30,}|xox[baprs]-[A-Za-z0-9-]{10,})"
)
_EMAIL_RE = re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")
_INLINE_URL_RE = re.compile(r"https?://[^\s'\"<>]+")
_KV_ASSIGN_RE = re.compile(
    r"\b(token|auth_token|access_token|refresh_token|id_token|api_key|apikey|"
    r"password|passwd|secret|client_secret|session|session_id|sid|jwt|cookie)="
    r"([^\s&'\"\r\n;]+)",
    re.IGNORECASE,
)
_HEADER_LINE_RE = re.compile(
    r"\b(Authorization|Proxy-Authorization|Cookie|Set-Cookie|X-API-Key|API-Key|"
    r"X-Auth-Token|X-Access-Token|X-Refresh-Token|X-CSRF-Token)\s*:\s*([^\r\n'\"]+)",
    re.IGNORECASE,
)
_JSON_STRING_PAIR_RE = re.compile(
    r'("([A-Za-z0-9_.-]+)"\s*:\s*)"([^"\\]*(?:\\.[^"\\]*)*)"'
)

DEFAULT_PERSONAL_DATA_FIELDS: tuple[str, ...] = (
    "email",
    "e_mail",
    "phone",
    "phone_number",
    "mobile",
    "ssn",
    "national_id",
    "address",
    "street",
    "dob",
    "date_of_birth",
    "full_name",
    "fullname",
    "first_name",
    "last_name",
    "credit_card",
    "card_number",
    "iban",
    "passport",
)


def normalize_key(key: str) -> str:
    """Normalize camelCase / kebab-case field names to lower snake_case."""
    s1 = re.sub(r"([a-z0-9])([A-Z])", r"\1_\2", key.strip())
    return re.sub(r"[^a-z0-9]+", "_", s1.lower()).strip("_")


def write_private_text(path: Path, content: str, *, restrict_permissions: bool = True) -> Path:
    """Write text to disk, applying 0700/0600 permissions when restricted."""
    if path.parent != Path(""):
        path.parent.mkdir(parents=True, exist_ok=True)
        if restrict_permissions:
            with suppress(OSError):
                os.chmod(path.parent, stat.S_IRWXU)
    path.write_text(content, encoding="utf-8")
    if restrict_permissions:
        with suppress(OSError):
            os.chmod(path, stat.S_IRUSR | stat.S_IWUSR)
    return path


def _redact_cookie_header_value(raw: str) -> str:
    parts = [p.strip() for p in raw.split(";")]
    out: list[str] = []
    for idx, part in enumerate(parts):
        if "=" not in part:
            out.append(part if idx > 0 else REDACTED)
            continue
        k, _v = part.split("=", 1)
        if idx > 0 and k.strip().lower() in _COOKIE_META_ATTRS:
            out.append(part)
        else:
            out.append(f"{k.strip()}={REDACTED}")
    return "; ".join(out)


class Redactor:
    """Centralized secret and personal-data redactor."""

    def __init__(
        self,
        *,
        enabled: bool = True,
        redact_emails: bool = True,
        personal_data_fields: Iterable[str] = DEFAULT_PERSONAL_DATA_FIELDS,
        personal_data_patterns: Iterable[str] = (),
        literal_secrets: Iterable[str] = (),
    ) -> None:
        self.enabled = enabled
        self.redact_emails = redact_emails
        self.personal_data_fields: frozenset[str] = frozenset(
            normalize_key(f) for f in personal_data_fields if f and f.strip()
        )
        compiled: list[re.Pattern[str]] = []
        for pattern in personal_data_patterns:
            if pattern and pattern.strip():
                compiled.append(re.compile(pattern))
        self._custom_patterns = tuple(compiled)
        self._literals: list[str] = []
        self.add_literals(literal_secrets)

    @classmethod
    def noop(cls) -> Redactor:
        """Return a disabled redactor for explicit opt-in `--raw-evidence` mode."""
        return cls(enabled=False, redact_emails=False, personal_data_fields=())

    @classmethod
    def from_config(
        cls,
        privacy: PrivacyConfig,
        *,
        raw_evidence: bool = False,
        extra_secrets: Iterable[str] = (),
    ) -> Redactor:
        if raw_evidence or privacy.raw_evidence or not privacy.redact_by_default:
            return cls.noop()
        return cls(
            enabled=True,
            redact_emails=privacy.redact_emails,
            personal_data_fields=privacy.personal_data_fields,
            personal_data_patterns=privacy.personal_data_patterns,
            literal_secrets=[*privacy.custom_redact_values, *extra_secrets],
        )

    @classmethod
    def from_settings(
        cls,
        settings: Settings,
        *,
        raw_evidence: bool = False,
        extra_secrets: Iterable[str] = (),
    ) -> Redactor:
        user_passwords = [u.password for u in settings.users.values() if u.password]
        return cls.from_config(
            settings.privacy,
            raw_evidence=raw_evidence,
            extra_secrets=[*user_passwords, *extra_secrets],
        )

    def add_literals(self, values: Iterable[str]) -> None:
        """Register exact secret values (e.g. session tokens or passwords) to redact."""
        if not self.enabled:
            return
        seen = set(self._literals)
        for val in values:
            if isinstance(val, str) and len(val) >= 4 and val not in seen and val != REDACTED:
                seen.add(val)
                self._literals.append(val)
        self._literals.sort(key=len, reverse=True)

    def redact_headers(self, headers: dict[str, str]) -> dict[str, str]:
        if not self.enabled:
            return dict(headers)
        out: dict[str, str] = {}
        for k, v in headers.items():
            kl = k.lower()
            if kl in _SENSITIVE_HEADERS:
                if kl in ("authorization", "proxy-authorization"):
                    m = _AUTH_SCHEME_RE.match(v)
                    out[k] = f"{m.group(1)} {REDACTED}" if m else REDACTED
                elif kl in ("cookie", "set-cookie", "cookie2", "set-cookie2"):
                    out[k] = _redact_cookie_header_value(v)
                else:
                    out[k] = REDACTED
            else:
                out[k] = self._redact_string_patterns(v, include_pii=True)
        return out

    def redact_url(self, url: str, *, include_pii: bool = True) -> str:
        if not self.enabled or not url:
            return url
        try:
            parts = urlsplit(url)
        except ValueError:
            return self._redact_string_patterns(url, include_pii=include_pii)

        netloc = parts.netloc
        if "@" in netloc:
            _, hostpart = netloc.rsplit("@", 1)
            netloc = f"{REDACTED}@{hostpart}"

        path = self._redact_literals_and_tokens(parts.path)
        query = parts.query
        if query:
            pairs = parse_qsl(query, keep_blank_values=True)
            rebuilt: list[str] = []
            for k, v in pairs:
                nk = normalize_key(k)
                is_sensitive = nk in _SENSITIVE_QUERY_KEYS or (
                    include_pii and nk in self.personal_data_fields
                )
                if is_sensitive:
                    rebuilt.append(f"{quote(k, safe='')}={REDACTED}")
                else:
                    clean_v = self._redact_string_patterns(v, include_pii=include_pii)
                    rebuilt.append(
                        f"{quote(k, safe='')}={REDACTED if clean_v == REDACTED else quote(clean_v, safe='[]')}"
                    )
            query = "&".join(rebuilt)

        fragment = self._redact_string_patterns(parts.fragment, include_pii=include_pii)
        return urlunsplit((parts.scheme, netloc, path, query, fragment))

    def _is_sensitive_key(
        self, key: str, *, include_pii: bool, include_secret_key: bool
    ) -> bool:
        nk = normalize_key(key)
        if nk in _CREDENTIAL_JSON_KEYS:
            return True
        if include_secret_key and nk in _SECRET_JSON_KEYS:
            return True
        return bool(include_pii and nk in self.personal_data_fields)

    def _redact_json_value(
        self, obj: Any, *, include_pii: bool, include_secret_key: bool
    ) -> Any:
        if isinstance(obj, dict):
            out: dict[str, Any] = {}
            for k, v in obj.items():
                if self._is_sensitive_key(
                    str(k), include_pii=include_pii, include_secret_key=include_secret_key
                ):
                    if isinstance(v, (dict, list)):
                        out[k] = self._redact_json_collection_leaves(v)
                    elif v is None or v == "":
                        out[k] = v
                    else:
                        out[k] = REDACTED
                else:
                    out[k] = self._redact_json_value(
                        v, include_pii=include_pii, include_secret_key=include_secret_key
                    )
            return out
        if isinstance(obj, list):
            return [
                self._redact_json_value(
                    item, include_pii=include_pii, include_secret_key=include_secret_key
                )
                for item in obj
            ]
        if isinstance(obj, str):
            return self._redact_string_patterns(obj, include_pii=include_pii)
        return obj

    def _redact_json_collection_leaves(self, obj: Any) -> Any:
        if isinstance(obj, dict):
            return {k: self._redact_json_collection_leaves(v) for k, v in obj.items()}
        if isinstance(obj, list):
            return [self._redact_json_collection_leaves(item) for item in obj]
        if obj is None or obj == "":
            return obj
        return REDACTED

    def _redact_literals_and_tokens(self, text: str) -> str:
        out = _PEM_RE.sub(REDACTED, text)
        out = _JWT_RE.sub(REDACTED, out)
        out = _API_TOKEN_RE.sub(REDACTED, out)
        out = _BEARER_TEXT_RE.sub(lambda m: f"{m.group(1)} {REDACTED}", out)
        for lit in self._literals:
            if lit in out:
                out = out.replace(lit, REDACTED)
        return out

    def _redact_string_patterns(self, text: str, *, include_pii: bool) -> str:
        if not text:
            return text
        out = self._redact_literals_and_tokens(text)
        out = _INLINE_URL_RE.sub(lambda m: self.redact_url(m.group(0), include_pii=include_pii), out)
        out = _HEADER_LINE_RE.sub(
            lambda m: (
                f"{m.group(1)}: {_AUTH_SCHEME_RE.match(m.group(2)).group(1)} {REDACTED}"
                if m.group(1).lower() in ("authorization", "proxy-authorization")
                and _AUTH_SCHEME_RE.match(m.group(2))
                else f"{m.group(1)}: {REDACTED}"
            ),
            out,
        )
        out = _KV_ASSIGN_RE.sub(lambda m: f"{m.group(1)}={REDACTED}", out)
        if include_pii:
            if self.redact_emails:
                out = _EMAIL_RE.sub(REDACTED, out)
            for pattern in self._custom_patterns:
                out = pattern.sub(REDACTED, out)
        return out

    def redact_text(
        self,
        text: str,
        *,
        include_pii: bool = True,
        include_secret_key: bool = True,
    ) -> str:
        if not self.enabled or not text:
            return text

        stripped = text.strip()
        if stripped.startswith(("{", "[")):
            try:
                parsed = json.loads(text)
            except ValueError:
                pass
            else:
                redacted = self._redact_json_value(
                    parsed, include_pii=include_pii, include_secret_key=include_secret_key
                )
                return json.dumps(redacted, ensure_ascii=False)

        # Embedded JSON string pairs (e.g. inside prompts, logs, or HTML debug pages).
        def _replace_json_pair(m: re.Match[str]) -> str:
            prefix, key, val = m.group(1), m.group(2), m.group(3)
            if val and self._is_sensitive_key(
                key, include_pii=include_pii, include_secret_key=include_secret_key
            ):
                return f'{prefix}"{REDACTED}"'
            return f'{prefix}"{self._redact_string_patterns(val, include_pii=include_pii)}"'

        out = _JSON_STRING_PAIR_RE.sub(_replace_json_pair, text)
        return self._redact_string_patterns(out, include_pii=include_pii)

    def redact_evidence(
        self,
        evidence: Evidence,
        *,
        include_pii: bool = True,
        include_secret_key: bool = True,
    ) -> Evidence:
        if not self.enabled:
            return evidence

        url = self.redact_url(evidence.request_url, include_pii=include_pii)
        req_headers = self.redact_headers(evidence.request_headers)
        req_body = (
            self.redact_text(
                evidence.request_body,
                include_pii=include_pii,
                include_secret_key=include_secret_key,
            )
            if evidence.request_body is not None
            else None
        )
        resp_headers = self.redact_headers(evidence.response_headers)
        resp_body = self.redact_text(
            evidence.response_body,
            include_pii=include_pii,
            include_secret_key=include_secret_key,
        )
        curl = self.redact_text(
            evidence.curl_repro,
            include_pii=include_pii,
            include_secret_key=include_secret_key,
        )
        # Ensure any sensitive header values from the original evidence are redacted in curl_repro too.
        for hk, hv in evidence.request_headers.items():
            if hk.lower() in _SENSITIVE_HEADERS and hv and hv != REDACTED:
                redacted_hv = req_headers.get(hk, REDACTED)
                curl = curl.replace(f"{hk}: {hv}", f"{hk}: {redacted_hv}")
        return evidence.model_copy(
            update={
                "request_url": url,
                "request_headers": req_headers,
                "request_body": req_body,
                "response_headers": resp_headers,
                "response_body": resp_body,
                "curl_repro": curl,
            }
        )

    def redact_ai_trace(self, trace: AITrace) -> AITrace:
        if not self.enabled:
            return trace
        return trace.model_copy(
            update={
                "prompt": self.redact_text(trace.prompt, include_pii=True, include_secret_key=True),
                "raw_response": self.redact_text(
                    trace.raw_response, include_pii=True, include_secret_key=True
                ),
            }
        )

    def redact_finding(self, finding: Finding) -> Finding:
        if not self.enabled:
            return finding
        return finding.model_copy(
            update={
                "description": self.redact_text(
                    finding.description, include_pii=True, include_secret_key=True
                ),
                "evidence": self.redact_evidence(
                    finding.evidence, include_pii=True, include_secret_key=True
                ),
                "ai_trace": (
                    self.redact_ai_trace(finding.ai_trace)
                    if finding.ai_trace is not None
                    else None
                ),
            }
        )

    def redact_inconclusive(self, check: InconclusiveCheck) -> InconclusiveCheck:
        if not self.enabled:
            return check
        return check.model_copy(
            update={
                "detail": self.redact_text(check.detail, include_pii=True, include_secret_key=True),
                "evidence": self.redact_evidence(
                    check.evidence, include_pii=True, include_secret_key=True
                ),
                "ai_trace": (
                    self.redact_ai_trace(check.ai_trace)
                    if check.ai_trace is not None
                    else None
                ),
            }
        )

    def redact_scan_result(self, result: ScanResult) -> ScanResult:
        if not self.enabled:
            return result
        return result.model_copy(
            update={
                "target": self.redact_url(result.target, include_pii=True),
                "spec_url": self.redact_url(result.spec_url, include_pii=True),
                "findings": [self.redact_finding(f) for f in result.findings],
                "inconclusive_checks": [
                    self.redact_inconclusive(c) for c in result.inconclusive_checks
                ],
            }
        )


class RedactingFilter(logging.Filter):
    """Logging filter that redacts secrets/tokens/PII in log records."""

    def __init__(self, redactor: Redactor | None = None) -> None:
        super().__init__()
        self._redactor = redactor or Redactor()

    def filter(self, record: logging.LogRecord) -> bool:
        if not self._redactor.enabled:
            return True
        if isinstance(record.msg, str):
            rendered = record.getMessage()
            record.msg = self._redactor.redact_text(rendered)
            record.args = ()
        return True


def install_log_redaction(
    redactor: Redactor | None = None, *, logger_name: str = "doppel"
) -> RedactingFilter:
    """Attach (or replace) a centralized RedactingFilter on the doppel logger."""
    logger = logging.getLogger(logger_name)
    for existing in list(logger.filters):
        if isinstance(existing, RedactingFilter):
            logger.removeFilter(existing)
    flt = RedactingFilter(redactor)
    logger.addFilter(flt)
    return flt
