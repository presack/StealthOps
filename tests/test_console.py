"""Console: Tor/headers flow, pivot and case command parsing, end-to-end sessions."""

from __future__ import annotations

import argparse
import shlex
import time

import pytest

from conftest import FakeTor
from stealthops import console


def _console(monkeypatch, capsys, tor, lines):  # noqa: ANN001
    from stealthops import console
    feed = iter(lines)
    monkeypatch.setattr("builtins.input", lambda prompt="": next(feed))
    monkeypatch.setattr(console.os, "system", lambda cmd: 0)
    args = argparse.Namespace(mode="stealth", json=False, block_non_tor=False, headers=False, enrich="off",
                              no_color=True, install_tor=False)
    assert console.run_console(args, tor) == 0
    return capsys.readouterr().out


ENVELOPE = {
    "schema_version": 1, "tool": "reverse_lookup", "target": "ns1.host.example", "kind": "ns", "complete": False,
    "results": {"dnsdb": {"ok": True, "cached_at": 1, "data": {"queries": [{"value": "ns1.host.example",
                                                                             "domains_returned": 2}]}},
                "viewdns": {"ok": False, "error": "budget_exhausted"}},
    "entities": [{"type": "domain", "value": "a.example", "relation": "shares nameserver ns1.host.example",
                  "first_seen": "2026-01-02T00:00:00", "last_seen": "2026-02-03T00:00:00"},
                 {"type": "domain", "value": "b.example", "relation": "shares nameserver", "noise": "known_junk_domain"}],
    "entity_count": 120, "next_offset": 50, "warnings": ["INCOMPLETE: row limit"],
    "quota": {"dnsdb": {"used": {"day": 3}, "limits": {"day": 100}, "remaining": {"day": 97}}},
}


@pytest.fixture
def case_env(isolated_env, monkeypatch, tmp_path):  # noqa: ANN001
    monkeypatch.setenv("STEALTHOPS_CASES_DB", str(tmp_path / "cases.db"))
    monkeypatch.setenv("STEALTHOPS_EXPORT_DIR", str(tmp_path / "exports"))
    return tmp_path


LOOKUP = {"dns": {"a": ["198.51.100.7"], "ns": ["ns1.host.example."]},
          "mx": {"mx": [{"host": "mx.host.example", "priority": 10}, {"host": ".", "priority": 0}]},
          "enrichment": {"providers": {"virustotal": {"error": "budget_exhausted: day limit"}}}}


class TestConsoleFlow:
    def test_banner_without_waiting_and_headers_on(self, netjail, isolated_env, monkeypatch, capsys) -> None:  # noqa: ANN001
        tor = FakeTor(up=False)
        out = _console(monkeypatch, capsys, tor, ["headers on", "headers", "exit"])
        assert tor.warm_calls[0] == (True, False)  # background warm-up with install, at startup
        assert "http headers: on, via Tor in the background (Tor unavailable" in out
        assert "never sent direct" in out
        assert "usage: headers" in out  # no query yet: nothing to fetch
        assert not [c for c in netjail.calls if "evil-target" in (c.url + c.host)]

    def test_headers_fetches_last_target(self, netjail, isolated_env, monkeypatch, capsys) -> None:  # noqa: ANN001
        from stealthops import console
        tor = FakeTor(up=True)
        monkeypatch.setattr(console, "execute_query", lambda *a, **k: (0, {"target": "evil-target.example"}))
        fetched: list[str] = []
        from stealthops.core_ops import StealthQueryEngine
        monkeypatch.setattr(StealthQueryEngine, "header_inspect",
                            lambda self, url: fetched.append(url) or {"url": url, "status_code": 200, "headers": {}})
        out = _console(monkeypatch, capsys, tor, ["evil-target.example", "headers on", "headers", "exit"])
        assert "'headers' fetches them for evil-target.example now" in out
        assert "fetching via Tor in the background (Tor available)" in out
        for _ in range(100):
            if fetched:
                break
            time.sleep(0.01)
        assert fetched == ["evil-target.example"]


class TestParsePivot:
    @pytest.mark.parametrize("line, expected", [
        ("reverse ns ns1.host.example", ("reverse_lookup", {"kind": "ns", "query": "ns1.host.example"})),
        ("reverse ns ns1.host[.]example ns2.host.example since=2026-01-01",
         ("reverse_lookup", {"kind": "ns", "query": ["ns1.host.example", "ns2.host.example"],
                             "seen_after": "2026-01-01"})),
        ("reverse whois abuse@evil-target.example first=2026-06-01",
         ("reverse_lookup", {"kind": "whois", "query": "abuse@evil-target.example", "first_seen_after": "2026-06-01"})),
        ('record txt "v=spf1 include:mail.example ~all"',
         ("record_search", {"rtype": "txt", "value": "v=spf1 include:mail.example ~all"})),
        ("ct evil-target[.]example expired", ("ct_search", {"domain": "evil-target.example", "include_expired": True})),
        ("shodan history 149.112.112.112", ("shodan_history", {"ip": "149.112.112.112"})),
        ("sh count http.title:panel", ("shodan_search", {"query": "http.title:panel", "count_only": True})),
        ("shodan search ssl.jarm:abc page=2", ("shodan_search", {"query": "ssl.jarm:abc", "count_only": False, "page": 2})),
        ('urlscan search "page.domain:evil-target.example" distinct=ip',
         ("urlscan_search", {"query": "page.domain:evil-target.example", "distinct": "ip"})),
        ("us result 01a23493-69dc-7349-8ef7-67d05ebf7081",
         ("urlscan_result", {"uuid": "01a23493-69dc-7349-8ef7-67d05ebf7081"})),
    ])
    def test_commands(self, line: str, expected: tuple) -> None:
        import shlex
        assert console.parse_pivot_command(shlex.split(line)) == expected

    def test_provider_shortcuts_unchanged(self) -> None:
        assert console.parse_pivot_command(["shodan", "149.112.112.112"]) is None
        assert console.parse_pivot_command(["us", "evil-target.example"]) is None
        assert console.parse_pivot_command(["evil-target.example"]) is None

    def test_usage_and_last_target(self) -> None:
        assert console.parse_pivot_command(["reverse", "a"]).startswith("usage: reverse")
        assert console.parse_pivot_command(["ct"], "evil-target.example") == (
            "ct_search", {"domain": "evil-target.example", "include_expired": False})
        assert console.parse_pivot_command(["shodan", "history"]).startswith("usage: shodan")

    def test_next_page(self) -> None:
        last = {"method": "reverse_lookup", "kwargs": {"kind": "ns", "query": "a"}, "result": {"next_offset": 50}}
        assert console.next_page(last) == ("reverse_lookup", {"kind": "ns", "query": "a", "offset": 50})
        last = {"method": "urlscan_search", "kwargs": {"query": "q"}, "result": {"next_cursor": "c1", "next_offset": 10}}
        assert console.next_page(last) == ("urlscan_search", {"query": "q", "cursor": "c1"})
        last = {"method": "shodan_search", "kwargs": {"query": "q"}, "result": {"next_page": 2, "next_offset": 10}}
        assert console.next_page(last) == ("shodan_search", {"query": "q", "page": 2})
        assert console.next_page({"method": "shodan_history", "kwargs": {}, "result": {"next_offset": 10}}) is None


class TestConsolePivots:
    def test_pivot_command_and_more(self, isolated_env, monkeypatch, capsys) -> None:  # noqa: ANN001
        from stealthops import service
        seen: list[dict] = []

        def fake_reverse(self, **kwargs):  # noqa: ANN001
            seen.append(kwargs)
            return dict(ENVELOPE, next_offset=None if kwargs.get("offset") else 50)
        monkeypatch.setattr(service.StealthService, "reverse_lookup", fake_reverse)
        lines = iter(["reverse ns ns1.host.example", "more", "more", "exit"])
        monkeypatch.setattr("builtins.input", lambda prompt="": next(lines))
        monkeypatch.setattr(console.os, "system", lambda cmd: 0)
        args = argparse.Namespace(mode="public", json=False, block_non_tor=False, headers=False, enrich="off",
                                  no_color=True, install_tor=False)
        assert console.run_console(args, FakeTor(up=False)) == 0
        out = capsys.readouterr().out
        assert seen == [{"kind": "ns", "query": "ns1.host.example"},
                        {"kind": "ns", "query": "ns1.host.example", "offset": 50}]
        assert out.count("=== REVERSE LOOKUP ===") == 2 and "more: no further results" in out


class TestParseCaseCommands:
    @pytest.mark.parametrize("line, expected", [
        ("case open op-falcon phishing kit wave", ("case_open", {"name": "op-falcon", "description": "phishing kit wave"})),
        ("case", ("case_show", {"include_noise": True})),
        ("case show tier=pivot,detect type=domain nonoise",
         ("case_show", {"include_noise": False, "tiers": ["pivot", "detect"], "type": "domain"})),
        ("case tag 198.51.100[.]7 detect C2 panel", ("case_tag", {"value": "198.51.100.7", "tier": "detect", "note": "C2 panel"})),
        ("case add evil-target[.]example,198.51.100.9 tier=pivot",
         ("case_add", {"values": ["evil-target.example", "198.51.100.9"], "tier": "pivot"})),
        ("cases", ("case_list", {})),
        ("case close", ("case_close", {})),
        ("export csv tier=pivot raw", ("export", {"format": "csv", "include_noise": False, "defang": False,
                                                   "tiers": ["pivot"]})),
        ("export", ("export", {"format": "json", "include_noise": False, "defang": True})),
        ("baseline *.panel.example asn=AS64500 n=30 since=2026-01-01",
         ("baseline_check", {"name_pattern": "*.panel.example", "asn": "64500", "n": 30, "seen_after": "2026-01-01"})),
    ])
    def test_commands(self, line: str, expected: tuple) -> None:
        assert console.parse_pivot_command(shlex.split(line)) == expected

    def test_usage(self) -> None:
        for line in ("case open", "case tag x notatier", "case add", "export pdf", "baseline", "case frobnicate"):
            assert console.parse_pivot_command(shlex.split(line)).startswith("usage:")


class TestConsoleCase:
    def test_prompt_capture_and_export(self, case_env, monkeypatch, capsys) -> None:  # noqa: ANN001
        monkeypatch.setattr(console, "execute_query", lambda *a, **k: (0, dict(LOOKUP)))
        prompts: list[str] = []
        lines = iter(["case open op-console", "evil-target.example", "case", "export csv", "case close",
                      "198.51.100.200", "exit"])

        def fake_input(prompt: str = "") -> str:
            prompts.append(prompt)
            return next(lines)
        monkeypatch.setattr("builtins.input", fake_input)
        monkeypatch.setattr(console.os, "system", lambda cmd: 0)
        args = argparse.Namespace(mode="public", json=False, block_non_tor=False, headers=False, enrich="off",
                                  no_color=True, install_tor=False)
        assert console.run_console(args, FakeTor(up=False)) == 0
        out = capsys.readouterr().out
        assert "stealthops[op-console]> " in prompts and prompts[-1] == "stealthops> "
        assert "[case op-console] +4 entities" in out
        assert "=== CASE SHOW ===" in out and "saved: " in out
        assert out.count("+4 entities") == 1  # nothing recorded after `case close`
