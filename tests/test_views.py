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


# Providers whose site has no per-indicator page to link to (form-only or API-only search).
NO_DEEP_LINK = {"dnsdumpster", "dnsdb", "validin"}

LINK_CASES: list[tuple[str, dict, str, str]] = [
    ("shodan", {"target_type": "domain", "domain": DOMAIN, "unique_hosts": 0}, DOMAIN,
     f"https://www.shodan.io/domain/{DOMAIN}"),
    ("shodan", {"target_type": "asn", "asn": "AS64500", "total_matches": 1}, "AS64500",
     "https://www.shodan.io/search?query=asn%3AAS64500"),
    ("shodan", {"target_type": "ip", "ip_str": IP, "ports": [22]}, IP, f"https://www.shodan.io/host/{IP}"),
    ("viewdns", {"target_type": "ip", "reverseip_domain_count": 1}, IP, f"https://viewdns.info/reverseip/?host={IP}&t=1"),
    ("viewdns", {"target_type": "domain", "registrar_name": "R"}, DOMAIN, f"https://viewdns.info/whois/?domain={DOMAIN}"),
    ("spamhaus", {"target_type": "ip", "ip": IP, "listed": False}, IP, f"https://check.spamhaus.org/results/?query={IP}"),
    ("urlscan", {"target_type": "domain", "query": f"domain:{DOMAIN}", "result_count": 0}, DOMAIN,
     f"https://urlscan.io/search/#domain%3A{DOMAIN}"),
    ("torproject", {"target_type": "ip", "ip": IP}, IP, f"https://metrics.torproject.org/rs.html#search/{IP}"),
    ("abusech", {"target_type": "ip", "threatfox_ioc_count": 0, "feodo_listed": False}, IP,
     f"https://threatfox.abuse.ch/browse.php?search=ioc%3A{IP}"),
    ("abusech", {"target_type": "ip", "feodo_listed": True, "feodo": {"malware": "X"}}, IP,
     f"https://feodotracker.abuse.ch/browse/host/{IP}/"),
    ("abusech", {"target_type": "domain", "urlhaus_host": {"url_count": 1, "link": "https://urlhaus.abuse.ch/host/x/"}},
     DOMAIN, "https://urlhaus.abuse.ch/host/x/"),
    ("mxtoolbox", {"target_type": "domain", "argument": DOMAIN, "passed_count": 1}, DOMAIN,
     f"https://mxtoolbox.com/SuperTool.aspx?action=mx%3A{DOMAIN}&run=toolpage"),
    ("mxtoolbox", {"target_type": "ip", "argument": IP}, IP,
     f"https://mxtoolbox.com/SuperTool.aspx?action=blacklist%3A{IP}&run=toolpage"),
    ("greynoise", {"target_type": "ip", "ip": IP}, IP, f"https://viz.greynoise.io/ip/{IP}"),
    ("ipinfo", {"target_type": "ip", "ip": IP}, IP, f"https://ipinfo.io/{IP}"),
    ("spur", {"target_type": "ip", "ip": IP}, IP, f"https://spur.us/context/{IP}"),
    ("abuseipdb", {"target_type": "ip", "ip_address": IP}, IP, f"https://www.abuseipdb.com/check/{IP}"),
    ("securitytrails", {"target_type": "domain", "domain": DOMAIN}, DOMAIN,
     f"https://securitytrails.com/domain/{DOMAIN}/dns"),
    ("wayback", {"target_type": "domain", "domain": DOMAIN}, DOMAIN, f"https://web.archive.org/web/*/{DOMAIN}/*"),
    ("ripestat", {"target_type": "ip", "ip": IP}, IP, f"https://stat.ripe.net/{IP}"),
]


class TestLinksOut:
    @pytest.mark.parametrize("provider,payload,target,url", LINK_CASES)
    def test_link(self, provider: str, payload: dict, target: str, url: str) -> None:
        items = views.build(provider, dict(payload, source=provider), target)
        links = [i["url"] for i in items if "url" in i]
        assert links and links[-1] == url, links
        assert web_render.is_provider_page(url)

    def test_every_provider_with_a_page_is_covered(self) -> None:
        covered = {c[0] for c in LINK_CASES} | {"virustotal", "censys", "otx", "crtsh", "mnemonic", "peeringdb",
                                                "hybridanalysis", "triage", "malpedia"}  # link from the payload
        assert set(PROVIDER_SPECS) - NO_DEEP_LINK <= covered

    def test_target_reaches_console_and_web(self) -> None:
        data = {"target": IP, "providers": {"abusech": {"source": "abusech", "target_type": "ip",
                                                        "threatfox_ioc_count": 0}}}
        assert f"ioc%3A{IP}" in EnrichmentRenderer(False).render(data)
        page = web_render.render_results({"address": {"query": IP}, "enrichment": dict(data, enabled=True)}, False)
        assert f"ioc%3A{IP}" in page


class TestProviderFlags:
    """StealthOps does not rate indicators: flags are each provider's own verdict, attributed and dated."""

    def test_flags_are_provider_verdicts(self) -> None:
        from stealthops import flags
        found = flags.collect({
            "virustotal": {"last_analysis_stats": {"malicious": 3, "suspicious": 1, "harmless": 60},
                           "last_analysis": "2026-11-30T10:00:00"},
            "abuseipdb": {"abuse_confidence_score": 40, "total_reports": 2},
            "greynoise": {"target_type": "ip", "classification": "benign", "name": "Example Scanner"},
            "hybridanalysis": {"sample_count": 5, "malicious_count": 5},
            "censys": {"service_count": 50},
        })
        assert [(f["provider"], f["tone"]) for f in found] == [
            ("virustotal", "bad"), ("abuseipdb", "warn"), ("greynoise", "good")]
        assert found[0]["text"] == "3 malicious and 1 suspicious of 64 engines" and found[0]["date"] == "2026-11-30"

    def test_console_section_replaces_consensus(self) -> None:
        from stealthops.formatter import format_cli_report
        text = format_cli_report({"address": {"query": IP}, "enrichment": {"enabled": True, "providers": {
            "spamhaus": {"source": "spamhaus", "target_type": "ip", "ip": IP, "listed": True, "list": "DROP (IPv4)",
                         "drop_matches": [{"cidr": "198.51.100.0/24", "sblid": "SBL000001"}]}}}})
        assert "=== PROVIDER FLAGS ===" in text and "[Spamhaus DROP] listed on DROP (IPv4) (SBL000001)" in text
        assert "CONSENSUS" not in text and "Overall Risk" not in text

    def test_web_overview_lists_flags_without_chips(self) -> None:
        page = web_render.render_results({"address": {"query": IP}, "enrichment": {"enabled": True, "providers": {
            "abuseipdb": {"source": "abuseipdb", "target_type": "ip", "ip_address": IP,
                          "abuse_confidence_score": 90, "total_reports": 4}}}}, False)
        assert "Provider flags" in page and "AbuseIPDB: abuse confidence 90% (4 reports)" in page
        assert ">high</span>" not in page

    def test_bulk_column(self) -> None:
        from stealthops import bulk
        row = bulk.flatten_result(IP, {"address": {"query": IP}, "enrichment": {"providers": {
            "virustotal": {"last_analysis_stats": {"malicious": 2, "harmless": 8}}}}})
        assert row["Provider Flags"] == "virustotal: 2 malicious of 10 engines" and "AbuseIPDB Risk" not in row
        assert len(bulk.TRIAGE_COLUMNS) == 29


class TestWebLayoutReview:
    """2026-12-23 review: provider overview first, long low-value panels folded."""

    WHOIS = ("Domain Name: EVIL-TARGET.EXAMPLE\nRegistrar:   Example Registrar\n\nRegistrant:\n"
             "\tREDACTED FOR PRIVACY\n\tREDACTED FOR PRIVACY\n\nDomain record activated:     01-Jan-2020\n"
             "Domain expires:              01-Jan-2030\n")
    NETWORK = ("Handle: NET-192-0-2-0-1\nNet Name: EXAMPLE-NET\n\nEntities:\n- Handle: EX1\nName: Example Org\n"
               "Roles: registrant\nEmail: noc@evil-target.example\n- Handle: EX2\nName: Abuse\nRoles: abuse\n")

    def _page(self, **extra):  # noqa: ANN003, ANN202
        results = {"address": {"query": "192.0.2.1", "derived_domain": "evil-target.example"},
                   "whois": {"domain_whois_record": self.WHOIS},
                   "network_whois": {"network_whois_record": self.NETWORK},
                   "headers": {"skipped": True},
                   "enrichment": {"enabled": True, "providers": {"virustotal": PAYLOADS["virustotal"]},
                                  "skipped": []}}
        results.update(extra)
        return web_render.render_results(results, False)

    def test_enrichment_overview_comes_before_core_sections(self) -> None:
        page = self._page()
        assert page.index("data-enrich-tab-btn='overview'") < page.index("Address lookup")

    def test_ip_whois_summary_and_folded_record(self) -> None:
        page = self._page()
        top, _, folded = page.partition("Whole record</summary>")
        assert "EVIL-TARGET.EXAMPLE" in top and "01-Jan-2030" in top and "REDACTED" not in top
        assert "REDACTED FOR PRIVACY" in folded and "reverse-DNS name" in top

    def test_network_contacts_folded(self) -> None:
        page = self._page()
        assert "Contacts (2): Example Org, Abuse</summary>" in page
        assert page.index("EXAMPLE-NET") < page.index("Contacts (2)") < page.index("noc@evil-target.example")

    def test_headers_not_fetched_is_one_line(self) -> None:
        page = self._page()
        assert "Not fetched: the target would see" in page and "Status Code" not in page
        fetched = self._page(headers={"url": "https://evil-target.example", "status_code": 200,
                                      "headers": {"server": "x"}})
        assert "Status Code" in fetched and "server" in fetched

    def test_console_ip_whois_summary(self) -> None:
        from stealthops.formatter import format_cli_report
        result = {"address": {"query": "192.0.2.1", "derived_domain": "evil-target.example"},
                  "whois": {"domain_whois_record": self.WHOIS}}
        short = format_cli_report(result)
        assert "EVIL-TARGET.EXAMPLE" in short and "REDACTED" not in short and "not the IP's holder" in short
        assert "REDACTED FOR PRIVACY" in format_cli_report(result, full=True)
        domain = format_cli_report({"address": {"query": "evil-target.example"},
                                    "whois": {"domain_whois_record": self.WHOIS}})
        assert "REDACTED FOR PRIVACY" in domain          # a domain target keeps its whole record
