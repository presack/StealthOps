"""Human views of provider results: one view per provider, the same items in console and web,
human labels, bookkeeping fields hidden (kept in the data)."""

from __future__ import annotations

import re

import pytest

from stealthops import views, web_render
from stealthops.enrichment.manager import PROVIDER_SPECS
from stealthops.enrichment_render import EnrichmentRenderer

IP = "192.0.2.10"
DOMAIN = "evil-target.example"

# Synthetic payloads shaped like the adapters' output, bookkeeping fields included on purpose.
PAYLOADS: dict[str, dict] = {
    "virustotal": {"source": "virustotal", "target_type": "ip", "id": IP, "calls_made": 1,
                   "key_fallback_used": False, "key_attempts": 1, "reputation": -5,
                   "last_analysis_stats": {"malicious": 3, "suspicious": 1, "harmless": 60, "undetected": 30},
                   "as_owner": "Example Hosting", "country": "US", "summary": "vt mal=3",
                   "malicious_or_suspicious_findings": [{"engine": "EngineA", "category": "malicious",
                                                         "result": "malware", "method": "blacklist"}]},
    "censys": {"source": "censys", "target_type": "domain", "domain": DOMAIN, "auth_model": "pat",
               "organization_id_used": True, "calls_made": 3,
               "hosts": {"total": 4, "query": "q", "sample": [{"ip": IP, "asn": 64500, "country": "US",
                                                              "ports": [80, 443]}]},
               "web_properties": {"total": 2, "query": "q", "sample": [{"hostname": DOMAIN, "port": 443}]},
               "certificates": {"total": 1, "query": "q", "sample": []},
               "link": "https://platform.censys.io/search?q=x"},
    "abuseipdb": {"source": "abuseipdb", "target_type": "ip", "ip_address": IP, "abuse_confidence_score": 80,
                  "total_reports": 12, "distinct_reporters": 5, "last_reported_at": "2026-12-01T10:00:00+00:00",
                  "isp": "Example ISP", "usage_type": "Data Center", "risk_level": "high",
                  "report_window_days": 90, "category_counts_basis": "newest", "reports_returned": 12,
                  "category_counts": {"Port Scan": 8, "Brute-Force": 4},
                  "report_comments": [{"comment": "SSH brute force", "times_reported": 3,
                                       "last_reported_at": "2026-12-01T10:00:00+00:00"}]},
    "otx": {"source": "otx", "target_type": "ip", "pulse_count": 2, "pulse_count_display": "2",
            "curated_pulse_count": 1, "aggregator_pulse_count": 1, "risk_level": "medium",
            "pulses": [{"name": "Campaign X", "author": "analyst", "created": "2026-11-02T00:00:00",
                        "link": "https://otx.alienvault.com/pulse/abc"}],
            "link": "https://otx.alienvault.com/indicator/ip/192.0.2.10"},
    "dnsdb": {"source": "dnsdb", "target_type": "domain", "api_mode": "v2", "calls_made": 2, "rrset_count": 1,
              "rrset_limit": 100, "rrset_limit_hit": True, "rrsets_not_returned": 5, "subdomain_count": 0,
              "rrsets": [{"rrname": DOMAIN + ".", "rrtype": "A", "rdata_text": IP, "count": 9,
                          "first_seen": "2025-01-01T00:00:00Z", "last_seen": "2026-01-01T00:00:00Z"}]},
    "ripestat": {"source": "ripestat", "target_type": "ip", "ip": IP, "calls_made": 5,
                 "announced_prefix": "192.0.2.0/24", "current_origins": [64500],
                 "current_origin_holders": ["EXAMPLE-AS"], "transfers_error": "timed out",
                 "origin_history": [{"origin": 64500, "prefix": "192.0.2.0/24", "first_seen": "2024-01-01",
                                     "current": True}]},
    "shodan": {"source": "shodan", "target_type": "domain", "search_credits_used": 1, "unique_hosts": 1,
               "non_cdn_hosts": 1, "vulnerable_hosts": 0, "shodan_hosts": [{"ip": IP, "ports": [22]}]},
    "spur": {"source": "spur", "target_type": "ip", "ip": IP, "risk_level": "medium",
             "tunnels": [{"type": "VPN", "operator": "EXAMPLE_VPN"}], "as_number": 64500,
             "as_organization": "Example Net"},
}


def _console(provider: str, payload: dict, full: bool = False) -> str:
    lines: list[str] = []
    EnrichmentRenderer(full).view_render(provider, payload, lines, False)
    return "\n".join(lines)


class TestEveryProviderHasAView:
    def test_registry_covers_specs(self) -> None:
        assert set(PROVIDER_SPECS) <= set(views._VIEWS)

    @pytest.mark.parametrize("provider", sorted(PROVIDER_SPECS))
    def test_empty_and_error_payloads_render(self, provider: str) -> None:
        for payload in ({"source": provider, "target_type": "ip"}, {"error": "http 500"},
                        {"error": "unsupported_target_type:asn"}):
            items = views.build(provider, payload)
            web_render.render_view(items)
            _console(provider, payload)
        assert views.is_not_applicable({"error": "unsupported_target_type:asn"})


class TestNoBookkeeping:
    @pytest.mark.parametrize("provider", sorted(PAYLOADS))
    def test_hidden_fields_and_snake_labels_absent(self, provider: str) -> None:
        payload = PAYLOADS[provider]
        items = views.build(provider, payload)
        page = web_render.render_view(items)
        for text in (_console(provider, payload), _console(provider, payload, full=True), page):
            for field in ("calls_made", "auth_model", "organization_id_used", "api_mode", "key_fallback_used",
                          "report_window_days", "category_counts_basis", "rrset_limit"):
                assert field not in text, (provider, field)
        for item in items:
            for name in [item.get("label") or ""] + list(item.get("headers") or []):
                assert not re.search(r"[a-z]_[a-z]", name), (provider, name)

    def test_data_untouched(self) -> None:
        payload = dict(PAYLOADS["censys"])
        views.build("censys", payload)
        assert payload == PAYLOADS["censys"]


class TestConsoleAndWebAgree:
    @pytest.mark.parametrize("provider", sorted(PAYLOADS))
    def test_same_labels(self, provider: str) -> None:
        items = views.build(provider, PAYLOADS[provider])
        console, page = _console(provider, PAYLOADS[provider]), web_render.render_view(items)
        for item in items:
            if item.get("headline"):
                assert item["text"] in console and item["text"] in page.replace("&#x27;", "'")
            elif "url" not in item:
                assert item["label"] in console, (provider, item["label"])
                assert web_render.html.escape(item["label"]) in page, (provider, item["label"])


class TestContent:
    def test_vt_headline_and_link(self) -> None:
        items = views.build("virustotal", PAYLOADS["virustotal"])
        assert items[0]["text"] == "3 of 94 engines flag it malicious, 1 suspicious · reputation -5"
        assert items[0]["tone"] == "bad" and items[-1]["url"].endswith("/gui/ip-address/192.0.2.10")

    def test_cost_line_only_for_metered(self) -> None:
        assert "Cost: 3 Censys credits" in _console("censys", PAYLOADS["censys"])
        assert "Cost: 1 Shodan search credit" in _console("shodan", PAYLOADS["shodan"])
        assert "Cost" not in _console("dnsdb", PAYLOADS["dnsdb"])
        assert "Cost" not in _console("ripestat", PAYLOADS["ripestat"])

    def test_partial_failures_and_coverage(self) -> None:
        text = _console("ripestat", PAYLOADS["ripestat"])
        assert "Failed: Transfers: timed out" in text and "AS64500 (EXAMPLE-AS)" in text
        assert "Coverage: 5 more record sets past the limit" in _console("dnsdb", PAYLOADS["dnsdb"])

    def test_dates_and_asns_formatted(self) -> None:
        text = _console("dnsdb", PAYLOADS["dnsdb"])
        assert "2025-01-01" in text and "T00:00" not in text
        assert "AS64500" in _console("ripestat", PAYLOADS["ripestat"])

    def test_full_lifts_caps(self) -> None:
        payload = {"source": "mnemonic", "target_type": "domain", "record_count": 30,
                   "records": [{"query": f"h{i}.{DOMAIN}", "rrtype": "A", "answer": IP} for i in range(30)]}
        assert "20 more (`full` shows them)" in _console("mnemonic", payload)
        assert f"h29.{DOMAIN}" in _console("mnemonic", payload, full=True)

    def test_generic_fallback_for_unknown_provider(self) -> None:
        items = views.build("newsource", {"source": "x", "calls_made": 2, "first_seen": "2026-01-02T03:04:05Z",
                                          "open_ports": [1, 2], "hits": [{"host_name": "a", "seen": 1}]})
        labels = [i["label"] for i in items]
        assert labels == ["First seen", "Open ports", "Hits"]
        assert items[0]["text"] == "2026-01-02" and items[2]["headers"] == ["Host name", "Seen"]

    def test_labels(self) -> None:
        assert views.label("abuse_confidence_score") == "Abuse confidence"
        assert views.label("ip_history_count") == "IP history count"
        assert views.label("url_discovery") == "URL discovery"


class TestWebPanel:
    def test_overview_tabs_and_all_fields(self) -> None:
        results = {"enrichment": {"enabled": True, "providers": {
            "virustotal": PAYLOADS["virustotal"], "dnsdb": PAYLOADS["dnsdb"],
            "spamhaus": {"error": "unsupported_target_type:domain"}}, "skipped": []}}
        page = web_render.render_results(results, False)
        assert "data-enrich-tab-btn='overview'" in page and ">VirusTotal</button>" in page
        assert "data-enrich-goto='virustotal'" in page and "3 of 94 engines flag it malicious" in page
        assert "Not applicable to this target type: Spamhaus DROP" in page
        # bookkeeping stays reachable in the folded raw fields
        assert "All fields</summary>" in page and "Calls made" in page
        assert page.index("data-enrich-goto='dnsdb'") < page.index("data-enrich-goto='virustotal'")


class TestCoreSectionsAgree:
    def test_cloud_hosting_grouped_with_notes(self) -> None:
        section = {"checked": ["192.0.2.1", "192.0.2.2"], "unmatched": [],
                   "matches": [{"ip": "192.0.2.1", "provider": "Example Cloud", "basis": "asn", "asn": 64500},
                               {"ip": "192.0.2.2", "provider": "Example Cloud", "basis": "asn", "asn": 64500}]}
        page = web_render.render_results({"cloud_hosting": section}, False)
        assert "192.0.2.1, 192.0.2.2" in page and "[by AS number]" in page
        from stealthops.cloud_ranges import format_lines
        assert any("192.0.2.1, 192.0.2.2" in line for line in format_lines(section))
