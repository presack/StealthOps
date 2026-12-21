"""Console: Tor/headers flow, pivot and case command parsing, end-to-end sessions."""

from __future__ import annotations

import argparse
import shlex
import time

import pytest

from conftest import FakeTor
from stealthops import console
from stealthops import console_ui
from stealthops import console_parse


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
        for _ in range(3000):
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
        assert console_parse.parse_pivot_command(shlex.split(line)) == expected

    def test_provider_shortcuts_unchanged(self) -> None:
        assert console_parse.parse_pivot_command(["shodan", "149.112.112.112"]) is None
        assert console_parse.parse_pivot_command(["us", "evil-target.example"]) is None
        assert console_parse.parse_pivot_command(["evil-target.example"]) is None

    def test_usage_and_last_target(self) -> None:
        assert console_parse.parse_pivot_command(["reverse", "a"]).startswith("usage: reverse")
        assert console_parse.parse_pivot_command(["ct"], "evil-target.example") == (
            "ct_search", {"domain": "evil-target.example", "include_expired": False})
        assert console_parse.parse_pivot_command(["shodan", "history"]).startswith("usage: shodan")

    def test_next_page(self) -> None:
        last = {"method": "reverse_lookup", "kwargs": {"kind": "ns", "query": "a"}, "result": {"next_offset": 50}}
        assert console_parse.next_page(last) == ("reverse_lookup", {"kind": "ns", "query": "a", "offset": 50})
        last = {"method": "urlscan_search", "kwargs": {"query": "q"}, "result": {"next_cursor": "c1", "next_offset": 10}}
        assert console_parse.next_page(last) == ("urlscan_search", {"query": "q", "cursor": "c1"})
        last = {"method": "shodan_search", "kwargs": {"query": "q"}, "result": {"next_page": 2, "next_offset": 10}}
        assert console_parse.next_page(last) == ("shodan_search", {"query": "q", "page": 2})
        assert console_parse.next_page({"method": "shodan_history", "kwargs": {}, "result": {"next_offset": 10}}) is None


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
        assert console_parse.parse_pivot_command(shlex.split(line)) == expected

    def test_usage(self) -> None:
        for line in ("case open", "case tag x notatier", "case add", "export pdf", "baseline", "case frobnicate"):
            assert console_parse.parse_pivot_command(shlex.split(line)).startswith("usage:")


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
        assert "stealthops[public|op-console]> " in prompts and prompts[-1] == "stealthops[public]> "
        assert "[case op-console] +4 entities" in out
        assert "=== CASE SHOW ===" in out and "saved: " in out
        assert out.count("+4 entities") == 1  # nothing recorded after `case close`


class TestPromptAndBanner:
    def test_prompt_shows_mode_passive_and_case(self) -> None:
        assert console.console_prompt("strict") == "stealthops[strict]> "
        assert console.console_prompt("stealth", passive=True) == "stealthops[stealth+passive]> "
        assert console.console_prompt("public", case="op-1") == "stealthops[public|op-1]> "
        colored = console.console_prompt("strict", use_color=True)
        assert colored == "stealthops[\033[95mstrict\033[0m]> "
        # GNU readline must not count escape codes as prompt width
        assert console.console_prompt("stealth", use_color=True, readline_active=True) == \
            "stealthops[\001\033[96m\002stealth\001\033[0m\002]> "

    def test_prompt_follows_mode_command(self, netjail, isolated_env, monkeypatch, capsys) -> None:  # noqa: ANN001
        prompts: list[str] = []
        feed = iter(["mode strict", "passive on", "mode public", "exit"])
        monkeypatch.setattr("builtins.input", lambda prompt="": prompts.append(prompt) or next(feed))
        monkeypatch.setattr(console.os, "system", lambda cmd: 0)
        args = argparse.Namespace(mode="stealth", json=False, block_non_tor=False, headers=False, enrich="off",
                                  no_color=True, install_tor=False)
        assert console.run_console(args, FakeTor(up=True)) == 0
        assert prompts == ["stealthops[stealth]> ", "stealthops[strict]> ", "stealthops[strict+passive]> ",
                           "stealthops[public+passive]> "]

    def test_banner_explains_tor_failure_per_mode(self) -> None:
        from stealthops.core_ops import QueryConfig, StealthQueryEngine

        def line(mode: str, block: bool) -> str:
            eng = StealthQueryEngine(FakeTor(up=True), QueryConfig(route_mode=mode, block_non_tor=block))
            text = console_ui.render_status_lines(eng, FakeTor(up=True), True, False, False)
            assert "Block Non-TOR" not in text
            return next(x for x in text.splitlines() if "If Tor Fails" in x)

        assert "n/a - public mode" in line("public", False)
        assert "never direct" in line("stealth", False)
        assert "go direct with a warning" in line("strict", False)
        assert "Blocked" in line("strict", True) and "Blocked" in line("stealth", True)


class TestFingerprintCommand:
    @pytest.mark.parametrize("line,expected", [
        ("fp favicon -123456", ("fingerprint_search", {"kind": "favicon", "count_only": False, "value": "-123456"})),
        ("fp title 98765 count", ("fingerprint_search", {"kind": "title_hash", "count_only": True, "value": "98765"})),
        ("fingerprint jarm 2ad2ad00 page=2",
         ("fingerprint_search", {"kind": "jarm", "count_only": False, "value": "2ad2ad00", "page": 2})),
        ("fp html file=ABCDEF", ("fingerprint_search", {"kind": "html_hash", "count_only": False,
                                                        "evidence_sha256": "abcdef"})),
    ])
    def test_parse(self, line: str, expected: tuple) -> None:
        assert console_parse.parse_pivot_command(shlex.split(line)) == expected

    def test_usage_and_paging(self) -> None:
        for line in ("fp", "fp favicon", "fp bogus 1", "fp favicon 1 file=ab"):
            assert console_parse.parse_pivot_command(shlex.split(line)).startswith("usage: fp")
        last = {"method": "fingerprint_search", "kwargs": {"kind": "favicon", "value": "1"},
                "result": {"next_page": 2}}
        assert console_parse.next_page(last) == ("fingerprint_search", {"kind": "favicon", "value": "1", "page": 2})


class TestConsoleCache:
    """The console's own core cache never holds enrichment: that comes from the per-provider
    cache (errors never stored) and follows the current 'enrich' setting."""

    def _session(self, monkeypatch, capsys, lines, calls):  # noqa: ANN001
        def fake_query(*a, **k):  # noqa: ANN002, ANN003
            calls.append(k)
            return 0, dict(LOOKUP)
        monkeypatch.setattr(console, "execute_query", fake_query)
        monkeypatch.setattr(console, "internet_available", lambda timeout=1.0: True)
        feed = iter(lines)
        monkeypatch.setattr("builtins.input", lambda prompt="": next(feed))
        monkeypatch.setattr(console.os, "system", lambda cmd: 0)
        args = argparse.Namespace(mode="public", json=False, block_non_tor=False, headers=False, enrich="off",
                                  no_color=True, install_tor=False)
        assert console.run_console(args, FakeTor(up=True)) == 0
        return capsys.readouterr().out

    def test_enrichment_errors_not_cached_and_reload_is_fresh(self, netjail, case_env, monkeypatch, capsys) -> None:  # noqa: ANN001
        from stealthops import cache
        calls: list[dict] = []
        out = self._session(monkeypatch, capsys, ["evil-target.example", "reload", "exit"], calls)
        assert calls[0]["cache_enrichment"] is True and calls[0]["fresh"] is False
        assert calls[1]["fresh"] is True
        stored, _ = cache.get("evil-target.example", "full")
        assert "enrichment" not in stored and stored["dns"]["a"] == ["198.51.100.7"]
        # a later session serves the core result from cache and re-runs nothing
        calls.clear()
        out = self._session(monkeypatch, capsys, ["evil-target.example", "exit"], calls)
        assert calls == [] and "core cached" in out and "type 'reload' to refresh" in out
        assert "budget_exhausted" not in out


class TestStrictBlocks:
    """Strict means nothing direct: it turns Block Non-Tor on; leaving strict restores the setting."""

    def test_default_rule(self) -> None:
        from stealthops.core_ops import default_block_non_tor
        assert default_block_non_tor("strict") is True and default_block_non_tor("stealth-all") is True
        assert default_block_non_tor("stealth") is False and default_block_non_tor("public") is False
        assert default_block_non_tor("strict", False) is False  # --no-block-non-tor
        assert default_block_non_tor("stealth", True) is True

    def _blocks(self, monkeypatch, start_mode, lines):  # noqa: ANN001
        from stealthops.core_ops import StealthQueryEngine
        seen: list[tuple[str, bool]] = []
        real_init = StealthQueryEngine.__init__

        def spy_init(self, *a, **k):  # noqa: ANN001, ANN002, ANN003
            real_init(self, *a, **k)
            engines.append(self)
        engines: list = []
        monkeypatch.setattr(StealthQueryEngine, "__init__", spy_init)
        feed = iter(lines)

        def fake_input(prompt: str = "") -> str:
            cfg = engines[0].config
            seen.append((cfg.route_mode, cfg.block_non_tor))
            return next(feed)
        monkeypatch.setattr("builtins.input", fake_input)
        monkeypatch.setattr(console.os, "system", lambda cmd: 0)
        args = argparse.Namespace(mode=start_mode, json=False, block_non_tor=None, headers=False, enrich="off",
                                  no_color=True, install_tor=False)
        assert console.run_console(args, FakeTor(up=True)) == 0
        return seen

    def test_mode_switching(self, netjail, isolated_env, monkeypatch) -> None:  # noqa: ANN001
        seen = self._blocks(monkeypatch, "stealth", ["mode strict", "block off", "mode stealth", "block on",
                                                     "mode strict", "mode public", "exit"])
        assert seen == [("stealth", False), ("strict", True), ("strict", False), ("stealth", False),
                        ("stealth", True), ("strict", True), ("public", True), ]

    def test_console_started_in_strict_blocks(self, netjail, isolated_env, monkeypatch) -> None:  # noqa: ANN001
        assert self._blocks(monkeypatch, "strict", ["mode stealth", "exit"]) == [("strict", True), ("stealth", False)]


class TestTargetContactLine:
    @pytest.mark.parametrize("mode,passive,headers,expected", [
        ("stealth", False, False, "Live DNS only - headers off"),
        ("stealth", False, True, "header fetch via Tor"),
        ("public", False, True, "header fetch DIRECT"),
        ("stealth", True, False, "None - passive only"),
        ("strict", True, True, "(headers on, suppressed)"),
    ])
    def test_line(self, mode, passive, headers, expected) -> None:  # noqa: ANN001
        from stealthops.core_ops import QueryConfig, StealthQueryEngine
        eng = StealthQueryEngine(FakeTor(up=True), QueryConfig(route_mode=mode, passive_only=passive))
        text = console_ui.render_status_lines(eng, FakeTor(up=True), True, False, False, headers=headers)
        assert "PASSIVE ONLY" not in text
        assert expected in next(x for x in text.splitlines() if "Target Contact" in x)


class TestStatusShortcuts:
    def test_empty_enter_shows_status(self, monkeypatch, capsys, isolated_env) -> None:  # noqa: ANN001
        out = _console(monkeypatch, capsys, FakeTor(up=True), ["", "exit"])
        after_banner = out.split("Type 'help' for commands.", 1)[1]
        assert "> Route Mode" in after_banner and "> Enrichment" in after_banner

    def test_exit_ip_and_readiness(self, isolated_env) -> None:  # noqa: ANN001
        from stealthops.core_ops import QueryConfig, StealthQueryEngine
        from stealthops.enrichment import EnrichmentManager
        tor = FakeTor(up=True)
        tor.last_exit_ip = "203.0.113.9"
        eng = StealthQueryEngine(tor, QueryConfig(route_mode="stealth"))
        text = console_ui.render_status_lines(eng, tor, True, False, False, enrichment=EnrichmentManager())
        assert "exit 203.0.113.9" in next(x for x in text.splitlines() if "TOR Routing" in x)
        line = next(x for x in text.splitlines() if "Enrichment" in x)
        ready, total = EnrichmentManager().readiness()
        assert f"{ready}/{total} providers ready" in line and ready >= 5  # the free providers
        public = StealthQueryEngine(tor, QueryConfig(route_mode="public"))
        assert "exit" not in console_ui.render_status_lines(public, tor, True, False, False)


class TestCtrlL:
    def test_clears_and_keeps_typed_text(self) -> None:
        import io
        from stealthops.winconsole import read_line
        reads = iter(["exam\x0c", "example.com\r\n"])
        seen: list[str] = []
        cleared: list[int] = []
        out = io.StringIO()
        line = read_line("p> ", reader=lambda initial: seen.append(initial) or next(reads),
                         clear=lambda: cleared.append(1), out=out)
        assert line == "example.com" and seen == ["", "exam"] and cleared == [1]
        assert out.getvalue() == "p> p> exam"  # prompt and typed text redrawn after the clear

    def test_eof_and_interrupt(self, monkeypatch) -> None:  # noqa: ANN001
        import io
        from stealthops import winconsole
        monkeypatch.setattr(winconsole.time, "sleep", lambda s: None)
        with pytest.raises(EOFError):
            winconsole.read_line("> ", reader=lambda i: "\x1a\r\n", out=io.StringIO())
        with pytest.raises(KeyboardInterrupt):
            winconsole.read_line("> ", reader=lambda i: None, out=io.StringIO())

    def test_falls_back_to_input_without_console(self, monkeypatch) -> None:  # noqa: ANN001
        from stealthops import winconsole
        monkeypatch.setattr(winconsole, "_console_reader", lambda: None)
        monkeypatch.setattr("builtins.input", lambda prompt="": "typed")
        assert winconsole.read_line("> ") == "typed"


def test_providers_lists_key_help(isolated_env) -> None:  # noqa: ANN001
    from stealthops.enrichment import EnrichmentManager
    text = "\n".join(EnrichmentManager().format_provider_status_lines(use_color=False))
    assert "set-key <provider> <key>" in text and "VIRUSTOTAL_API_KEY" in text and "keys.env" in text
    assert "IP · Domain · URL · ASN" in text  # Censys label no longer cut
