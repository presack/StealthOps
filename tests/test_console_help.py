"""Console help split (2026-12-23 review): core `help`, `help advanced`, `help <command>`."""
from __future__ import annotations

from stealthops import console_help as h
from stealthops.console import ConsoleSession


def _text(arg: str = "") -> str:
    return "\n".join(h.render(arg))


class TestHelpSplit:
    def test_core_is_short_and_points_to_advanced(self) -> None:
        core = _text()
        assert "comove" not in core and "censys search" not in core and "vtsweep" not in core
        assert "help advanced" in core and "pdns" in core and "case open" in core
        assert len(h.render()) < len(h.render("all")) * 0.75

    def test_advanced_and_all(self) -> None:
        adv = _text("advanced")
        assert "comove" in adv and "fp <kind>" in adv and "run lookup" not in adv
        everything = _text("all")
        assert "comove" in everything and "<target>" in everything

    def test_one_command_and_aliases(self) -> None:
        assert "comove <n1,n2..>" in _text("comove")
        assert "whois history" in _text("wh")
        assert "shodan scan status" in _text("shodan")
        assert "every malware source" in _text("file")
        assert "no help for 'nope'" in _text("nope")

    def test_every_console_command_has_help(self) -> None:
        everything = _text("all")
        hidden = {"help", "banner", "query", "keys", "quota", "quit", "vtrel", "vtdl", "vtfile"}   # Easter egg / aliases
        for cmd in ConsoleSession._EXACT_COMMANDS:
            if cmd not in hidden:
                assert f"    {cmd}" in everything or f" {cmd} " in everything or f"/ {cmd}" in everything, cmd
