"""README graphic (assets/integrations.svg) stays in step with the providers and logo sources."""

from __future__ import annotations

import importlib.util
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def _script():  # noqa: ANN202
    spec = importlib.util.spec_from_file_location("integrations_graphic", ROOT / "scripts" / "integrations_graphic.py")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_committed_graphic_is_current() -> None:
    gen = _script()
    committed = (ROOT / "assets" / "integrations.svg").read_text(encoding="utf-8").replace("\r\n", "\n")
    assert committed == gen.build(), "run: python scripts/integrations_graphic.py"


def test_every_keyed_provider_has_a_logo_or_a_reason() -> None:
    gen = _script()
    logos = ROOT / "assets" / "logos"
    for name in gen.keyed_providers():
        assert (logos / f"{name}.png").is_file() or name in gen.NAME_ONLY, name


def test_every_logo_has_a_source_row() -> None:
    sources = (ROOT / "assets" / "logos" / "SOURCES.md").read_text(encoding="utf-8")
    for png in (ROOT / "assets" / "logos").glob("*.png"):
        assert f"`{png.name}`" in sources, png.name
