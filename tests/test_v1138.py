"""v1.1.38: console pivot commands, generic envelope formatter, CONTEXT section, core popularity."""

from __future__ import annotations

import argparse

import pytest

from conftest import FakeTor
import console
from formatter import format_cli_report, format_envelope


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


class TestFormatEnvelope:
    def test_sections(self) -> None:
        text = format_envelope(ENVELOPE)
        assert text.startswith("=== REVERSE LOOKUP ===  [ns1.host.example]")
        assert "kind: ns" in text and "complete: False" in text
        assert "[dnsdb] ok (cached)" in text and "[viewdns] error: budget_exhausted" in text
        assert "=== ENTITIES ===  [2 of 120]" in text
        assert "[2026-01-02 .. 2026-02-03]" in text and "(noise: known_junk_domain)" in text
        assert "[!] INCOMPLETE: row limit" in text and "type 'more' (offset 50)" in text
        assert "budget: dnsdb day 97 left" in text

    def test_error_envelope(self) -> None:
        text = format_envelope({"tool": "shodan_history", "target": "x", "error": "missing_api_key", "results": {}})
        assert "error: missing_api_key" in text


class TestContext:
    def test_popular_domain_and_cdn(self) -> None:
        result = {"address": {"query": "www.popular.example"}, "dns": {"a": ["104.16.0.1"]},
                  "popularity": {"source": "tranco", "domain": "popular.example", "ranked": True, "rank": 120,
                                 "best_rank_30d": 98, "days_ranked_30d": 30}}
        text = format_cli_report(result)
        assert "=== CONTEXT ===" in text
        assert "Tranco rank 120 for popular.example (best 98 in 30 days, listed 30 of 30 days): popular site" in text
        assert "Resolves to shared platform space: Cloudflare" in text

    def test_unranked_and_cdn_ip(self) -> None:
        text = format_cli_report({"address": {"query": "evil-target.example"},
                                  "popularity": {"domain": "evil-target.example", "ranked": False}})
        assert "Not in the Tranco top 1M (evil-target.example)" in text
        ip = format_cli_report({"address": {"query": "104.16.0.1"}, "network_whois": {"ip": "104.16.0.1"}})
        assert "Shared infrastructure: Cloudflare" in ip

    def test_enrichment_noise(self) -> None:
        result = {"address": {"query": "198.51.100.7"}, "network_whois": {"asn": "64500"},
                  "enrichment": {"enabled": True, "providers": {
                      "greynoise": {"classification": "benign", "name": "Research Scanner"}}}}
        assert "Known benign scanner (GreyNoise benign: Research Scanner)" in format_cli_report(result)

    def test_nothing_to_say(self) -> None:
        assert "CONTEXT" not in format_cli_report({"address": {"query": "198.51.100.7"}})


class TestCorePopularity:
    def test_rank_cached_and_routed(self, isolated_env, monkeypatch) -> None:  # noqa: ANN001
        from core_ops import QueryConfig, StealthQueryEngine
        from enrichment.providers import tranco
        calls: list = []
        monkeypatch.setattr(tranco, "rank", lambda domain, proxies=None: calls.append((domain, proxies)) or
                            {"source": "tranco", "domain": domain, "ranked": True, "rank": 5000,
                             "best_rank_30d": 4000, "days_ranked_30d": 30})
        strict = StealthQueryEngine(FakeTor(up=True), QueryConfig(route_mode="strict"))
        assert strict.popularity_lookup("a.b.evil-target.example")["rank"] == 5000
        assert calls[0][0] == "evil-target.example" and calls[0][1]  # registrable domain, via Tor
        public = StealthQueryEngine(FakeTor(up=False), QueryConfig(route_mode="public"))
        assert public.popularity_lookup("evil-target.example")["rank"] == 5000 and len(calls) == 1  # cached

    def test_blocked_tor_never_falls_back(self, isolated_env, monkeypatch) -> None:  # noqa: ANN001
        from core_ops import QueryConfig, StealthQueryEngine
        from enrichment.providers import tranco
        monkeypatch.setattr(tranco, "rank", lambda domain, proxies=None: pytest.fail("must not be called"))
        eng = StealthQueryEngine(FakeTor(up=False), QueryConfig(route_mode="strict", block_non_tor=True))
        assert "error" in eng.popularity_lookup("evil-target.example")


class TestConsole:
    def test_pivot_command_and_more(self, isolated_env, monkeypatch, capsys) -> None:  # noqa: ANN001
        import service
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
