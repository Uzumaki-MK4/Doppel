"""Public release privacy & secret scanner for Doppel (Phase 3 / Phase 9).

Scans a directory tree (e.g., an exported public release) for leaked secrets,
credentials, cookies, personal data, private OS paths, PNG metadata, and forbidden
files/artifacts. Distinguishes confirmed critical findings from reviewed
ambiguous/synthetic fixture findings without ever printing raw secret values.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import struct
import sys
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Literal

FORBIDDEN_DIR_NAMES = frozenset(
    {
        ".git",
        ".venv",
        "venv",
        "build",
        "dist",
        "logs",
        ".claude",
        ".pytest_cache",
        ".ruff_cache",
        ".mypy_cache",
        "__pycache__",
        "doppel.egg-info",
        "node_modules",
    }
)

FORBIDDEN_FILE_NAMES = frozenset(
    {
        ".env",
        "config.yaml",
        "config.local.yaml",
        "out.html",
        "CLAUDE.md",
        "Doppel_Execution_Plan.md",
        "Doppel_Completion_Report.docx",
    }
)

FORBIDDEN_SUFFIXES = frozenset({".pem", ".key", ".p12", ".pfx", ".sqlite", ".db"})
PNG_SAFE_CHUNKS = frozenset(
    {
        b"IHDR",
        b"PLTE",
        b"IDAT",
        b"IEND",
        b"tRNS",
        b"gAMA",
        b"pHYs",
        b"sRGB",
        b"cHRM",
        b"bKGD",
        b"hIST",
        b"tIME",
    }
)
SYNTHETIC_EMAIL_DOMAINS = frozenset(
    {
        "example.com",
        "example.org",
        "example.test",
        "apiguard.test",
        "domain.tld",
        "mail.com",
        "tempmail.com",
        "evil.example",
        "b.com",
    }
)

# Audited synthetic fixture literals intentionally kept as ambiguous (reviewable) entries:
# - cassettes/vampi/cassette.json: 3 dummy HS256 login response JWTs signed with
#   VAmPI's public secret 'random' so offline `JwtScanner` replay still verifies.
# - tests/test_privacy.py: explicit synthetic `SYNTH_*` / `sk-synthetic*` test fixtures.
# - tests/test_dashboard.py: synthetic HS256 test literal verifying upload redaction.
_REVIEWED_JWT_FILES = frozenset(
    {
        "cassettes/vampi/cassette.json",
        "tests/test_privacy.py",
        "tests/test_dashboard.py",
    }
)

_BINARY_SUFFIXES = frozenset({".png", ".jpg", ".jpeg", ".gif", ".ico", ".woff", ".woff2", ".pdf"})

_PRIVATE_KEY_RX = re.compile(r"-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----")
_API_KEY_RX = re.compile(
    r"\b(?:"
    r"sk-[A-Za-z0-9_-]{16,}"
    r"|(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{12,}"
    r"|AKIA[0-9A-Z]{16}"
    r"|AIza[0-9A-Za-z_-]{35}"
    r"|xox[bpars]-[A-Za-z0-9-]{10,}"
    r")\b"
)
_WERKZEUG_SECRET_RX = re.compile(r"""\bSECRET\s*=\s*["'][A-Za-z0-9_-]{12,}["']""")
_BEARER_RX = re.compile(
    r"""Authorization["']?\s*:\s*["']?Bearer\s+(?!\[REDACTED\])([A-Za-z0-9._~+/-]{12,})""",
    re.IGNORECASE,
)
_COOKIE_RX = re.compile(
    r"""(?:Cookie|Set-Cookie)["']?\s*:\s*["']?[^"\r\n;]{1,40}=(?!\[REDACTED\])([A-Za-z0-9._~+/-]{8,})""",
    re.IGNORECASE,
)
_JSON_PASSWORD_RX = re.compile(
    r"""["']password["']\s*:\s*["'](?!\[REDACTED\])([^"'\r\n]{4,})["']""",
    re.IGNORECASE,
)
_YAML_PASSWORD_RX = re.compile(
    r"""^\s*password\s*:\s*["']?(?!\[REDACTED\]|<)([^\s#"']{4,})["']?""",
    re.IGNORECASE,
)
_OS_PATH_RX = re.compile(r"(?:/home/[A-Za-z0-9._-]+/|/Users/[A-Za-z0-9._-]+/|C:\\\\Users\\\\[A-Za-z0-9._-]+)")
_JWT_RX = re.compile(r"eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]*")
_EMAIL_RX = re.compile(r"\b[A-Za-z0-9._%+-]+@([A-Za-z0-9.-]+\.[A-Za-z]{2,})\b")

_ALLOWED_PLACEHOLDER_PASSWORDS = frozenset(
    {
        "changeme-local-lab-only",
        "pass1",
        "newpass123",
        "synthpassword!987",
        "testpass",
        "secret",
    }
)


@dataclass(frozen=True)
class PrivacyIssue:
    """Single privacy/secret finding without exposing raw sensitive values."""

    file: str
    line: int
    category: str
    severity: Literal["critical", "ambiguous"]
    message: str
    fingerprint: str


@dataclass
class PrivacyReport:
    """Aggregated outcome of scanning a directory tree."""

    root: str
    files_scanned: int
    issues: list[PrivacyIssue] = field(default_factory=list)

    @property
    def critical_issues(self) -> list[PrivacyIssue]:
        return [i for i in self.issues if i.severity == "critical"]

    @property
    def ambiguous_issues(self) -> list[PrivacyIssue]:
        return [i for i in self.issues if i.severity == "ambiguous"]

    @property
    def passed(self) -> bool:
        return len(self.critical_issues) == 0

    def to_dict(self) -> dict[str, object]:
        return {
            "root": self.root,
            "files_scanned": self.files_scanned,
            "passed": self.passed,
            "critical_count": len(self.critical_issues),
            "ambiguous_count": len(self.ambiguous_issues),
            "issues": [asdict(i) for i in self.issues],
        }


def _fingerprint(secret_value: str, label: str = "val") -> str:
    digest = hashlib.sha256(secret_value.encode("utf-8", "replace")).hexdigest()[:10]
    return f"{label}:sha256:{digest}(len={len(secret_value)})"


def _is_forbidden_filename(name: str) -> bool:
    if name in FORBIDDEN_FILE_NAMES or name.startswith(".env."):
        return True
    return Path(name).suffix.lower() in FORBIDDEN_SUFFIXES


def _check_png_chunks(path: Path, rel: str) -> list[PrivacyIssue]:
    raw = path.read_bytes()
    if not raw.startswith(b"\x89PNG\r\n\x1a\n"):
        return [
            PrivacyIssue(
                file=rel,
                line=0,
                category="image_format",
                severity="critical",
                message="Invalid PNG signature in asset file.",
                fingerprint=_fingerprint(rel, "png"),
            )
        ]
    issues: list[PrivacyIssue] = []
    pos = 8
    while pos + 8 <= len(raw):
        length = struct.unpack(">I", raw[pos : pos + 4])[0]
        chunk_type = raw[pos + 4 : pos + 8]
        if chunk_type not in PNG_SAFE_CHUNKS:
            issues.append(
                PrivacyIssue(
                    file=rel,
                    line=0,
                    category="image_metadata",
                    severity="critical",
                    message=f"Unexpected PNG metadata chunk {chunk_type.decode('ascii', 'replace')!r}.",
                    fingerprint=_fingerprint(chunk_type.decode("ascii", "replace"), "chunk"),
                )
            )
        pos += 12 + length
        if chunk_type == b"IEND":
            break
    return issues


def _scan_text_lines(rel: str, text: str) -> list[PrivacyIssue]:
    issues: list[PrivacyIssue] = []
    for line_no, line in enumerate(text.splitlines(), 1):
        if m := _PRIVATE_KEY_RX.search(line):
            issues.append(
                PrivacyIssue(
                    file=rel,
                    line=line_no,
                    category="private_key",
                    severity="ambiguous" if rel == "tests/test_privacy.py" else "critical",
                    message="PEM private key header detected.",
                    fingerprint=_fingerprint(m.group(0), "key"),
                )
            )

        for m in _API_KEY_RX.finditer(line):
            val = m.group(0)
            sev: Literal["critical", "ambiguous"] = (
                "ambiguous"
                if (rel == "tests/test_privacy.py" and val.startswith("sk-synthetic"))
                else "critical"
            )
            issues.append(
                PrivacyIssue(
                    file=rel,
                    line=line_no,
                    category="api_token",
                    severity=sev,
                    message="API token / key pattern detected.",
                    fingerprint=_fingerprint(val, "tok"),
                )
            )

        for m in _WERKZEUG_SECRET_RX.finditer(line):
            issues.append(
                PrivacyIssue(
                    file=rel,
                    line=line_no,
                    category="werkzeug_secret",
                    severity="critical",
                    message="Unredacted framework debug SECRET detected.",
                    fingerprint=_fingerprint(m.group(0), "secret"),
                )
            )

        for m in _BEARER_RX.finditer(line):
            tok = m.group(1)
            sev = (
                "ambiguous"
                if (rel == "tests/test_privacy.py" or tok == "YOUR_TOKEN")
                else "critical"
            )
            issues.append(
                PrivacyIssue(
                    file=rel,
                    line=line_no,
                    category="auth_header",
                    severity=sev,
                    message="Unredacted Bearer authorization credential detected.",
                    fingerprint=_fingerprint(tok, "bearer"),
                )
            )

        for m in _COOKIE_RX.finditer(line):
            val = m.group(1)
            issues.append(
                PrivacyIssue(
                    file=rel,
                    line=line_no,
                    category="cookie_secret",
                    severity="ambiguous" if rel == "tests/test_privacy.py" else "critical",
                    message="Unredacted Cookie credential value detected.",
                    fingerprint=_fingerprint(val, "cookie"),
                )
            )

        for m in _JSON_PASSWORD_RX.finditer(line):
            pw = m.group(1)
            if pw.lower() in _ALLOWED_PLACEHOLDER_PASSWORDS:
                continue
            issues.append(
                PrivacyIssue(
                    file=rel,
                    line=line_no,
                    category="plaintext_password",
                    severity="critical",
                    message="Plaintext password field value detected.",
                    fingerprint=_fingerprint(pw, "pw"),
                )
            )

        if rel.endswith((".yaml", ".yml")):
            ym = _YAML_PASSWORD_RX.search(line)
            if ym and ym.group(1).lower() not in _ALLOWED_PLACEHOLDER_PASSWORDS:
                issues.append(
                    PrivacyIssue(
                        file=rel,
                        line=line_no,
                        category="plaintext_password",
                        severity="critical",
                        message="Plaintext YAML password configuration detected.",
                        fingerprint=_fingerprint(ym.group(1), "pw"),
                    )
                )

        for m in _OS_PATH_RX.finditer(line):
            issues.append(
                PrivacyIssue(
                    file=rel,
                    line=line_no,
                    category="os_user_path",
                    severity="critical",
                    message="User-specific OS filesystem path detected.",
                    fingerprint=_fingerprint(m.group(0), "path"),
                )
            )

        for m in _JWT_RX.finditer(line):
            tok = m.group(0)
            sev = "ambiguous" if rel in _REVIEWED_JWT_FILES else "critical"
            issues.append(
                PrivacyIssue(
                    file=rel,
                    line=line_no,
                    category="jwt_token",
                    severity=sev,
                    message="JWT token literal detected (review synthetic vs sensitive).",
                    fingerprint=_fingerprint(tok, "jwt"),
                )
            )

        for m in _EMAIL_RX.finditer(line):
            domain = m.group(1).lower()
            if domain not in SYNTHETIC_EMAIL_DOMAINS:
                issues.append(
                    PrivacyIssue(
                        file=rel,
                        line=line_no,
                        category="email",
                        severity="critical",
                        message=f"Non-synthetic email domain @{domain} detected.",
                        fingerprint=_fingerprint(m.group(0), "email"),
                    )
                )

    return issues


def scan_directory(root: Path, *, allow_dev_artifacts: bool = False) -> PrivacyReport:
    """Scan all files under `root` for privacy issues without printing secret values."""
    base = Path(root).resolve()
    if not base.is_dir():
        raise FileNotFoundError(f"Directory not found for privacy scan: {root}")

    issues: list[PrivacyIssue] = []
    files_scanned = 0

    for current, dirnames, filenames in os.walk(base, followlinks=False):
        current_path = Path(current)
        kept_dirs: list[str] = []
        for dname in sorted(dirnames):
            dpath = current_path / dname
            rel_dir = dpath.relative_to(base).as_posix()
            if dpath.is_symlink():
                issues.append(
                    PrivacyIssue(
                        file=rel_dir,
                        line=0,
                        category="symlink",
                        severity="critical",
                        message="Symlink directory found in scanned tree.",
                        fingerprint=_fingerprint(rel_dir, "symlink"),
                    )
                )
                continue
            if dname in FORBIDDEN_DIR_NAMES:
                if not allow_dev_artifacts:
                    issues.append(
                        PrivacyIssue(
                            file=rel_dir,
                            line=0,
                            category="forbidden_dir",
                            severity="critical",
                            message=f"Forbidden directory {dname!r} present in exported tree.",
                            fingerprint=_fingerprint(rel_dir, "dir"),
                        )
                    )
                continue
            kept_dirs.append(dname)
        dirnames[:] = kept_dirs

        for fname in sorted(filenames):
            fpath = current_path / fname
            rel_file = fpath.relative_to(base).as_posix()
            if fpath.is_symlink():
                issues.append(
                    PrivacyIssue(
                        file=rel_file,
                        line=0,
                        category="symlink",
                        severity="critical",
                        message="Symlink file found in scanned tree.",
                        fingerprint=_fingerprint(rel_file, "symlink"),
                    )
                )
                continue

            if _is_forbidden_filename(fname):
                issues.append(
                    PrivacyIssue(
                        file=rel_file,
                        line=0,
                        category="forbidden_file",
                        severity="critical",
                        message=f"Forbidden secret/artifact file {fname!r} present.",
                        fingerprint=_fingerprint(rel_file, "file"),
                    )
                )
                continue

            files_scanned += 1
            suffix = fpath.suffix.lower()
            if suffix == ".png":
                issues.extend(_check_png_chunks(fpath, rel_file))
                continue
            if suffix in _BINARY_SUFFIXES:
                continue

            try:
                content = fpath.read_text(encoding="utf-8")
            except UnicodeDecodeError:
                continue
            issues.extend(_scan_text_lines(rel_file, content))

    return PrivacyReport(root=str(base), files_scanned=files_scanned, issues=issues)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Scan exported directory for secrets/PII.")
    parser.add_argument("target", nargs="?", default=".", help="Directory to scan (default: .)")
    parser.add_argument(
        "--allow-dev-artifacts",
        action="store_true",
        help="Skip .git/.venv/dist/build dirs (for scanning workspace source before export)",
    )
    parser.add_argument(
        "--fail-on-ambiguous",
        action="store_true",
        help="Exit non-zero if ambiguous findings are also present",
    )
    parser.add_argument("--json", action="store_true", help="Emit machine-readable JSON summary")
    ns = parser.parse_args(argv)

    report = scan_directory(Path(ns.target), allow_dev_artifacts=ns.allow_dev_artifacts)
    if ns.json:
        print(json.dumps(report.to_dict(), indent=2))
    else:
        print(
            f"Privacy scan of {report.root}: files={report.files_scanned} "
            f"critical={len(report.critical_issues)} ambiguous={len(report.ambiguous_issues)}"
        )
        for item in report.issues:
            print(
                f"  [{item.severity.upper()}] {item.file}:{item.line} "
                f"({item.category}) {item.message} [{item.fingerprint}]"
            )

    if not report.passed:
        return 1
    if ns.fail_on_ambiguous and report.ambiguous_issues:
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
