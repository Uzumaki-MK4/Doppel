"""Regression tests for hardened release export and privacy verification (Phases 2 & 3)."""

from __future__ import annotations

import os
import sys
from pathlib import Path

import pytest

_SCRIPTS_DIR = Path(__file__).resolve().parent.parent / "scripts"
if str(_SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(_SCRIPTS_DIR))

import prepare_release  # noqa: E402
import privacy_check  # noqa: E402


def _make_mini_project(tmp_path: Path, *, allowlist: list[str] | None = None) -> tuple[Path, Path]:
    src = tmp_path / "src"
    src.mkdir()
    (src / "pyproject.toml").write_text(
        '[project]\nname = "doppel"\nversion = "1.1.0"\n', encoding="utf-8"
    )
    (src / "README.md").write_text("# Clean Readme\n", encoding="utf-8")
    (src / "doppel").mkdir()
    (src / "doppel" / "__init__.py").write_text('__version__ = "1.1.0"\n', encoding="utf-8")
    entries = allowlist if allowlist is not None else ["README.md", "pyproject.toml", "doppel/__init__.py"]
    (src / "release_allowlist.txt").write_text("\n".join(entries) + "\n", encoding="utf-8")
    dest = tmp_path / "out"
    return src, dest


@pytest.mark.parametrize(
    "bad_entry",
    [
        "/etc/passwd",
        "../outside.txt",
        "doppel/../../outside.txt",
        "~user/.bashrc",
        "logs/scan.log",
        ".venv/bin/python",
        "config.yaml",
        "config.local.yaml",
        ".env",
        "keys/server.pem",
        "doppel\\__init__.py",
        "C:/secret.txt",
    ],
)
def test_release_rejects_malicious_or_forbidden_allowlist_entries(tmp_path: Path, bad_entry: str):
    src, dest = _make_mini_project(tmp_path, allowlist=["README.md", bad_entry])
    with pytest.raises(ValueError):
        prepare_release.export_release(dest, root=src)
    # Staging directory must be cleaned up and no destination folder left behind.
    if dest.exists():
        assert list(dest.iterdir()) == []


def test_release_rejects_symlink_escape(tmp_path: Path):
    src, dest = _make_mini_project(tmp_path, allowlist=["README.md", "leak.txt"])
    outside = tmp_path / "outside_secret.txt"
    outside.write_text("top-secret-outside", encoding="utf-8")
    os.symlink(outside, src / "leak.txt")

    with pytest.raises(ValueError, match="Symlink"):
        prepare_release.export_release(dest, root=src)
    assert not (dest / "doppel-1.1.0").exists()


def test_release_refuses_existing_destination_without_modifying_contents(tmp_path: Path):
    src, dest = _make_mini_project(tmp_path)
    existing = dest / "doppel-1.1.0"
    existing.mkdir(parents=True)
    sentinel = existing / "keep_me.txt"
    sentinel.write_text("preserve-this-content", encoding="utf-8")

    with pytest.raises(FileExistsError):
        prepare_release.export_release(dest, root=src)

    assert sentinel.read_text(encoding="utf-8") == "preserve-this-content"


def test_interrupted_export_leaves_clean_destination_intact(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    src, dest = _make_mini_project(tmp_path, allowlist=["README.md", "pyproject.toml"])
    dest.mkdir()
    unrelated = dest / "existing-artifact.txt"
    unrelated.write_text("stay-untouched", encoding="utf-8")

    orig_copy = prepare_release.shutil.copyfile
    calls = 0

    def flaky_copy(src_p, dst_p):
        nonlocal calls
        calls += 1
        if calls == 2:
            raise OSError("simulated disk interruption")
        return orig_copy(src_p, dst_p)

    monkeypatch.setattr(prepare_release.shutil, "copyfile", flaky_copy)

    with pytest.raises(OSError, match="simulated disk interruption"):
        prepare_release.export_release(dest, root=src)

    assert not (dest / "doppel-1.1.0").exists()
    assert [p.name for p in dest.iterdir()] == ["existing-artifact.txt"]
    assert unrelated.read_text(encoding="utf-8") == "stay-untouched"


def test_release_blocks_export_when_privacy_check_finds_synthetic_secret(tmp_path: Path):
    src, dest = _make_mini_project(tmp_path, allowlist=["README.md", "pyproject.toml"])
    synth_api_key = "sk-" + "syntheticReleaseCheckKey0011223344"
    (src / "README.md").write_text(f"Leaked key: {synth_api_key}\n", encoding="utf-8")

    with pytest.raises(ValueError, match="privacy"):
        prepare_release.export_release(dest, root=src, run_privacy_check=True)
    assert not (dest / "doppel-1.1.0").exists()


def test_privacy_checker_detects_synthetic_secrets_and_never_prints_values(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
):
    tree = tmp_path / "pkg"
    tree.mkdir()
    synth_api_key = "sk-" + "secretDetectorTestValue99887766"
    synth_gh = "ghp_" + "AbCdEf0123456789Zz"
    synth_pem = "-----BEGIN RSA " + "PRIVATE KEY-----"
    synth_user = "/home/" + "alice_private/secrets.txt"
    synth_mail = "alice" + "@personal-domain.example"

    (tree / "leaks.txt").write_text(
        f"k={synth_api_key}\ng={synth_gh}\n{synth_pem}\np={synth_user}\nm={synth_mail}\n",
        encoding="utf-8",
    )
    (tree / ".env").write_text("TOKEN=x\n", encoding="utf-8")

    report = privacy_check.scan_directory(tree)
    assert not report.passed
    categories = {issue.category for issue in report.critical_issues}
    assert {"api_token", "private_key", "os_user_path", "email", "forbidden_file"} <= categories

    rc = privacy_check.main([str(tree)])
    assert rc == 1
    captured = capsys.readouterr().out
    assert synth_api_key not in captured
    assert synth_gh not in captured
    assert synth_mail not in captured
    assert "alice_private" not in captured
    assert "sha256:" in captured


def test_critical_findings_even_in_unreviewed_test_files_fail_validation(tmp_path: Path):
    tree = tmp_path / "pkg"
    (tree / "tests").mkdir(parents=True)
    # An unreviewed test file containing a JWT, OS user path, or password must still fail critically.
    unreviewed_jwt = "eyJhbGciOiJIUzI1NiJ9." + "eyJzdWIiOiJ1bmF1ZGl0ZWQifQ.sig123456"
    (tree / "tests" / "test_unreviewed.py").write_text(
        f'TOK = "{unreviewed_jwt}"\nPATH = "/home/' + 'bob/secret"\n',
        encoding="utf-8",
    )
    report = privacy_check.scan_directory(tree)
    assert not report.passed
    assert {issue.category for issue in report.critical_issues} == {"jwt_token", "os_user_path"}
    assert privacy_check.main([str(tree)]) == 1


def test_ci_workflow_enforces_privacy_gate_without_suppression():
    ci_yml = (Path(__file__).resolve().parent.parent / ".github" / "workflows" / "ci.yml").read_text(
        encoding="utf-8"
    )
    assert "privacy_check.py" in ci_yml
    for line in ci_yml.splitlines():
        if "privacy_check.py" in line:
            assert "|| true" not in line
