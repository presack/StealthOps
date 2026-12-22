"""Report formatting: service envelopes, CONTEXT section, provider flags."""

from __future__ import annotations

from stealthops.formatter import format_cli_report, format_envelope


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
        assert "Kind: ns" in text and "Complete: No" in text
        assert "[DNSDB] ok (cached)" in text and "[ViewDNS] error: budget_exhausted" in text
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


def test_no_flags_says_so_without_a_rating() -> None:
    from stealthops.formatter import build_flag_lines
    lines = build_flag_lines({"providers": {"ipinfo": {"city": "Sydney", "org": "AS13335 Cloudflare"}}})
    assert lines[0].startswith("=== PROVIDER FLAGS ===") and "No provider flagged it (1 of 1 answered)" in lines
    assert not any("risk" in line.lower() and "rate" not in line.lower() for line in lines)


def test_generic_provider_summary_once() -> None:
    from stealthops.formatter import format_enrichment_report
    text = format_enrichment_report({"enabled": True, "providers": {
        "ipinfo": {"summary": "ipinfo city=Sydney", "source": "ipinfo", "target_type": "ip", "city": "Sydney"}}})
    assert "summary" not in text.lower() and "- Source" not in text and "[IPinfo] Sydney" in text
