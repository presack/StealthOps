"""pip / pipx packaging: pyproject matches requirements.txt; update hints per install kind."""

from __future__ import annotations

import tomllib
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def test_pyproject_dependencies_match_requirements() -> None:
    project = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))["project"]
    reqs = [line.strip() for line in (ROOT / "requirements.txt").read_text(encoding="utf-8").splitlines()
            if line.strip() and not line.startswith("#")]
    assert sorted(project["dependencies"]) == sorted(reqs)
    assert project["scripts"]["stealthops"] == "stealthops.cli:main"


def test_package_data_covers_resources() -> None:
    data = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))["tool"]["setuptools"]
    patterns = data["package-data"]["stealthops"]
    resources = ROOT / "stealthops" / "resources"
    for path in resources.rglob("*"):
        if path.is_file() and "__pycache__" not in path.parts:
            rel = path.relative_to(ROOT / "stealthops").as_posix()
            folder = rel.rsplit("/", 1)[0]
            assert f"{folder}/*" in patterns, f"{rel} would be missing from the wheel"


def test_update_hint_per_install_kind(monkeypatch, capsys) -> None:  # noqa: ANN001
    from stealthops import updater
    assert updater.install_kind() == "source"                       # this checkout has main.py
    monkeypatch.setattr(updater, "install_kind", lambda: "package")
    updater.do_update(use_color=False)
    assert "pipx upgrade stealthops" in capsys.readouterr().out


def test_readme_provider_table_matches_intel_types() -> None:
    """The README provider table is grouped by each provider's intel_type, in the same order."""
    import re

    from stealthops.enrichment.manager import PROVIDER_ALIASES, providers_by_intel_type
    text = (ROOT / "README.md").read_text(encoding="utf-8")
    rows = re.findall(r"^\| (\*\*[^|]*\*\*|) \| [^|]+ \| `([^`]+)`", text, re.M)
    listed: list[tuple[str, str]] = []
    current = ""
    for label, alias in rows:
        current = label.strip("*") or current
        listed.append((current, PROVIDER_ALIASES[alias]))
    expected = [(label, name) for label, names in providers_by_intel_type() for name in names]
    assert listed == expected


def test_every_provider_has_an_intel_type() -> None:
    from stealthops.enrichment.manager import INTEL_TYPES, PROVIDER_SPECS
    assert all(spec.intel_type in INTEL_TYPES for spec in PROVIDER_SPECS.values())


def test_providers_table_grouped(monkeypatch) -> None:  # noqa: ANN001
    from stealthops.enrichment.manager import EnrichmentManager, providers_by_intel_type
    lines = EnrichmentManager().format_provider_status_lines(use_color=False)
    text = "\n".join(lines)
    labels = [label for label, _ in providers_by_intel_type()]
    positions = [text.index(f"\n  {label}\n") for label in labels]
    assert positions == sorted(positions)
    assert positions[0] < text.index("  DNSDB ") < positions[1]
    otx = next(line for line in lines if "AlienVault OTX" in line)
    assert " otx " in otx
    assert any(line.startswith("  abuse.ch  ") for line in lines)
