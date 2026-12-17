"""Packaging & resource loading tests (Phase 5 & Phase 6)."""

import tomllib
from importlib import resources
from pathlib import Path

import doppel
from doppel.core.models import ScanResult
from doppel.report.generator import render_report
from doppel.scanners.injection import _load_wordlist
from doppel.scanners.jwt_attacks import _load_secrets

ROOT = Path(__file__).resolve().parent.parent


def test_version_matches_pyproject():
    data = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    assert doppel.__version__ == data["project"]["version"]


def test_package_data_declared_and_resources_present():
    data = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))
    pkg_data = data["tool"]["setuptools"]["package-data"]
    assert "template.html" in pkg_data["doppel.report"]
    assert "wordlists/*.txt" in pkg_data["doppel"]

    assert (resources.files("doppel.report") / "template.html").is_file()
    for wl in ("jwt_secrets.txt", "sqli.txt", "xss.txt"):
        assert (resources.files("doppel") / "wordlists" / wl).is_file()


def test_packaged_wordlists_and_report_load():
    assert "secretkey" in _load_secrets()
    assert len(_load_wordlist("sqli.txt", [])) >= 10
    assert len(_load_wordlist("xss.txt", [])) >= 4

    html = render_report(
        ScanResult(
            target="http://localhost:5000",
            spec_url="http://localhost:5000/openapi.json",
            model="qwen3:8b",
            seed=42,
            doppel_version=doppel.__version__,
        )
    )
    assert "<!DOCTYPE html>" in html
    assert doppel.__version__ in html
