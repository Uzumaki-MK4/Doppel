"""Hardened allowlist-driven release exporter for Doppel (Phase 2 / Phase 9).

Reads `release_allowlist.txt`, strictly validates every entry against the project
root (rejecting absolute paths, traversal, symlink escapes, and forbidden artifacts),
stages into a fresh temporary directory, verifies completeness and privacy safety
via `scripts/privacy_check.py`, and atomically promotes to the final destination
without overwriting any pre-existing directory.
"""

from __future__ import annotations

import argparse
import importlib.util
import os
import shutil
import stat
import sys
import tempfile
import tomllib
from pathlib import Path, PurePosixPath

_SCRIPT_DIR = Path(__file__).resolve().parent
ROOT = _SCRIPT_DIR.parent
_DEFAULT_ALLOWLIST = ROOT / "release_allowlist.txt"


def _load_privacy_check():
    spec = importlib.util.spec_from_file_location("privacy_check", _SCRIPT_DIR / "privacy_check.py")
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules["privacy_check"] = mod
    spec.loader.exec_module(mod)
    return mod


_privacy = _load_privacy_check()
FORBIDDEN_DIR_NAMES = _privacy.FORBIDDEN_DIR_NAMES
FORBIDDEN_SUFFIXES = _privacy.FORBIDDEN_SUFFIXES
_is_forbidden_filename = _privacy._is_forbidden_filename
scan_directory = _privacy.scan_directory


def parse_allowlist(path: Path) -> list[str]:
    """Read non-empty, non-comment relative paths from the allowlist file."""
    entries: list[str] = []
    seen: set[str] = set()
    for raw in path.read_text(encoding="utf-8").splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if line not in seen:
            seen.add(line)
            entries.append(line)
    return entries


def validate_allowlist_entry(rel: str, root: Path) -> Path:
    """Validate that `rel` stays safely inside `root` without symlinks or forbidden files."""
    if not rel or "\x00" in rel or "\\" in rel or rel.startswith("~"):
        raise ValueError(f"Invalid allowlist path {rel!r}")
    if ":" in rel.split("/", 1)[0]:
        raise ValueError(f"Drive or scheme prefix rejected in allowlist path {rel!r}")

    posix = PurePosixPath(rel)
    if posix.is_absolute():
        raise ValueError(f"Absolute path rejected in allowlist: {rel!r}")
    if not posix.parts or any(part in ("", ".", "..") for part in posix.parts):
        raise ValueError(f"Path traversal rejected in allowlist: {rel!r}")
    if any(part in FORBIDDEN_DIR_NAMES for part in posix.parts):
        raise ValueError(f"Forbidden directory component in allowlist: {rel!r}")
    if _is_forbidden_filename(posix.name) or posix.suffix.lower() in FORBIDDEN_SUFFIXES:
        raise ValueError(f"Forbidden artifact in allowlist: {rel!r}")

    root_resolved = root.resolve()
    cursor = root
    for part in posix.parts:
        cursor = cursor / part
        if cursor.is_symlink():
            raise ValueError(f"Symlink escape or symlinked component rejected: {rel!r}")

    resolved_src = cursor.resolve()
    if not resolved_src.is_relative_to(root_resolved):
        raise ValueError(f"Path escapes project root: {rel!r}")
    if not cursor.is_file():
        raise FileNotFoundError(f"Allowlisted file missing: {rel}")
    return cursor


def export_release(
    dest_root: Path,
    *,
    root: Path = ROOT,
    allowlist_path: Path | None = None,
    run_privacy_check: bool = True,
) -> Path:
    """Stage and atomically promote a validated, allowlisted release directory."""
    source_root = root.resolve()
    pyproject_path = source_root / "pyproject.toml"
    meta = tomllib.loads(pyproject_path.read_text(encoding="utf-8"))
    version = meta["project"]["version"]

    dest_parent = Path(dest_root).resolve()
    dest_parent.mkdir(parents=True, exist_ok=True)
    release_dir = dest_parent / f"doppel-{version}"

    if release_dir.exists() or release_dir.is_symlink():
        raise FileExistsError(
            f"Destination already exists and will not be overwritten: {release_dir}"
        )

    entries = parse_allowlist(allowlist_path or (source_root / "release_allowlist.txt"))
    validated: list[tuple[str, Path]] = [
        (rel, validate_allowlist_entry(rel, source_root)) for rel in entries
    ]

    with tempfile.TemporaryDirectory(
        prefix=f".staging-doppel-{version}-", dir=str(dest_parent)
    ) as tmp_dir:
        staged = Path(tmp_dir) / f"doppel-{version}"
        staged.mkdir(mode=0o755, parents=False, exist_ok=False)

        for rel, src in validated:
            dst = staged / rel
            dst.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(src, dst)
            os.chmod(dst, stat.S_IRUSR | stat.S_IWUSR | stat.S_IRGRP | stat.S_IROTH)

        exported_rel = sorted(
            p.relative_to(staged).as_posix() for p in staged.rglob("*") if p.is_file()
        )
        expected_rel = sorted(rel for rel, _ in validated)
        if exported_rel != expected_rel:
            raise RuntimeError("Staged file set does not match validated allowlist.")

        if run_privacy_check:
            privacy_report = scan_directory(staged, allow_dev_artifacts=False)
            if not privacy_report.passed:
                summary = "; ".join(
                    f"{issue.file}:{issue.line} ({issue.category})"
                    for issue in privacy_report.critical_issues
                )
                raise ValueError(f"Release failed privacy verification: {summary}")

        if release_dir.exists() or release_dir.is_symlink():
            raise FileExistsError(
                f"Destination appeared concurrently and will not be overwritten: {release_dir}"
            )
        staged.rename(release_dir)

    return release_dir


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Prepare clean allowlisted public release directory.")
    parser.add_argument(
        "--out",
        default=str(ROOT / "dist" / "release"),
        help="Destination parent directory (default: dist/release)",
    )
    ns = parser.parse_args(argv)
    release_dir = export_release(Path(ns.out))
    report = scan_directory(release_dir, allow_dev_artifacts=False)
    print(f"Prepared clean release at: {release_dir}")
    print(
        f"Allowlisted files copied: {report.files_scanned} "
        f"(critical={len(report.critical_issues)}, ambiguous={len(report.ambiguous_issues)})"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
