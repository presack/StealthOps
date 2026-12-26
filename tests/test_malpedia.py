"""Malpedia: family / actor reference (shapes from the live public API, synthetic names)."""

from __future__ import annotations

from typing import Any

import pytest

from stealthops.enrichment.providers import malpedia
from stealthops.service import malpedia_tools

FAMILY = {"common_name": "ExampleBot", "alt_names": ["Samplebot"], "attribution": ["EXAMPLE SPIDER"],
          "description": "Example family text.", "updated": "2026-01-02", "uuid": "u",
          "urls": [f"https://reports.example.com/{i}" for i in range(20)], "notes": [], "sources": [],
          "library_entries": []}
ACTOR = {"value": "EXAMPLE-1", "description": "Actor text.", "uuid": "a", "related": [],
         "families": {"win.examplebot": {}, "elf.examplebot": {}},
         "meta": {"synonyms": ["Example Panda"], "country": "ZZ", "refs": ["https://reports.example.com/a"],
                  "attribution-confidence": "50"}}


def fake_get(routes: dict[str, tuple[Any, str | None]], calls: list[str]):
    def _get(path: str, key: str | None = None):
        calls.append(path)
        for prefix, answer in routes.items():
            if path.startswith(prefix):
                return answer
        return None, "not_found"
    return _get


@pytest.fixture
def routes(monkeypatch):
    calls: list[str] = []
    table: dict[str, tuple[Any, str | None]] = {
        "find/family/examplebot": ([{"name": "win.examplebot", "alt_names": ["Samplebot"]},
                                    {"name": "win.examplebot_loader", "alt_names": []}], None),
        "find/family/samplebot": ([{"name": "win.examplebot", "alt_names": ["Samplebot"]}], None),
        "get/family/win.examplebot": (FAMILY, None),
        "get/yara/win.examplebot": ({"tlp_white": {"win.examplebot_auto.yar": "rule x {}"}}, None),
        "find/actor/example%20panda": ([{"name": "example-1", "common_name": "EXAMPLE-1",
                                       "synonyms": ["Example Panda"]}], None),
        "get/actor/example-1": (ACTOR, None),
    }
    monkeypatch.setattr(malpedia, "_get", fake_get(table, calls))
    return table, calls


class TestProvider:
    def test_family_shape(self, routes) -> None:
        rec = malpedia.family("win.examplebot")
        assert rec["common_name"] == "ExampleBot" and rec["reference_count"] == 20
        assert len(rec["references"]) == malpedia.MAX_REFERENCES
        assert rec["references"][0].endswith("/19")   # newest (last listed) first
        assert rec["yara_rules"] == {"tlp_white": ["win.examplebot_auto.yar"]}
        assert rec["link"].endswith("/details/win.examplebot")

    def test_exact_match_ignores_substrings(self) -> None:
        rows = [{"name": "win.examplebot", "alt_names": ["Samplebot"]}, {"name": "win.examplebot_loader"}]
        assert malpedia.exact_families("ExampleBot", rows) == ["win.examplebot"]
        assert malpedia.exact_families("sample-bot", rows) == ["win.examplebot"]
        assert malpedia.exact_families("win.examplebot", rows) == ["win.examplebot"]

    def test_never_runs_on_indicators(self) -> None:
        assert malpedia.run("evil-target.example")["error"] == "unsupported_target_type"


class TestService:
    def test_family_by_alias(self, svc, routes) -> None:
        out = svc.malware_family("Samplebot")
        data = out["results"]["malpedia"]["data"]
        assert data["matches"][0]["id"] == "win.examplebot"
        assert "description" not in data["matches"][0]
        assert data["untrusted_text"]["win.examplebot"] == "Example family text."

    def test_partial_matches_are_candidates(self, svc, routes) -> None:
        out = svc.malware_family("examplebot")
        assert out["results"]["malpedia"]["data"]["candidates"] == ["win.examplebot_loader"]

    def test_not_found(self, svc, routes) -> None:
        out = svc.malware_family("nothing-here")
        assert out["error"] == "not_found"

    def test_actor_by_synonym(self, svc, routes) -> None:
        m = svc.threat_actor("Example Panda")["results"]["malpedia"]["data"]["matches"][0]
        assert m["common_name"] == "EXAMPLE-1" and m["family_count"] == 2 and m["country"] == "ZZ"

    def test_sample_needs_key(self, svc, monkeypatch) -> None:
        monkeypatch.delenv("MALPEDIA_API_KEY", raising=False)
        assert svc.malpedia_sample("a" * 64)["error"] == "missing_api_key"

    def test_family_context_from_labels(self, svc, routes) -> None:
        ctx, warnings = svc.family_context(["Trojan:Win32/ExampleBot!ml", "generic"])
        assert [c["malpedia_id"] for c in ctx] == ["win.examplebot"] and not warnings

    def test_label_tokens_drop_categories(self) -> None:
        assert malpedia_tools.label_tokens("Trojan.Win32.ExampleBot.a1b2c3d4e5") == ["examplebot"]


def test_console_parse() -> None:
    from stealthops.console_parse import parse_pivot_command
    assert parse_pivot_command("mp family ExampleBot".split()) == ("malware_family", {"name": "ExampleBot"})
    assert parse_pivot_command("mp actor Example Panda".split()) == ("threat_actor", {"name": "Example Panda"})
    assert parse_pivot_command(["mp", "a" * 32]) == ("malpedia_sample", {"file_hash": "a" * 32})
