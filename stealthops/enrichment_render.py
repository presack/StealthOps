"""Provider-by-provider text rendering of enrichment results (console, CLI, PDF).

Split out of formatter.py; formatter.format_enrichment_report is a thin wrapper around
EnrichmentRenderer(full).render(data).
"""

from __future__ import annotations

from datetime import datetime, timezone
from typing import Callable

from stealthops.formatter import _c


class EnrichmentRenderer:
    """Text rendering of enrichment results, one method per provider (was a set of closures
    inside formatter.format_enrichment_report).  `full` lifts every display cap."""

    def __init__(self, full: bool = False) -> None:
        self.full = full

    def ts_to_iso(self, value: object) -> str:
        try:
            ts = int(value)
            return datetime.fromtimestamp(ts, tz=timezone.utc).strftime("%Y-%m-%d %H:%M:%SZ")
        except Exception:
            return str(value)

    def color_severity(self, text: str, severity: str, use_color: bool) -> str:
        if not use_color:
            return text
        if severity == "high":
            return _c(True, text, "91")
        if severity == "medium":
            return _c(True, text, "93")
        if severity == "low":
            return _c(True, text, "92")
        return text

    def append_summary(self, payload: dict, lines: list[str]) -> None:
        summary = payload.get("summary")
        if summary:
            lines.append(f"- summary: {summary}")

    def is_list_of_dicts(self, value: object) -> bool:
        return isinstance(value, list) and bool(value) and all(isinstance(v, dict) for v in value)

    def select_table_columns(self, rows: list[dict], provider: str = "", label: str = "") -> list[str]:
        provider_key = provider.strip().lower()
        label_key = label.strip().lower()
        provider_specific: dict[tuple[str, str], list[str]] = {
            ("virustotal", "findings"): ["engine", "category", "result", "method"],
            ("urlscan", "recent_scans"): ["time", "url", "country", "ip", "result_url"],
            ("securitytrails", "current_ns_records"): ["nameserver", "nameserver_organization", "nameserver_count"],
            ("securitytrails", "current_mx_records"): ["priority", "hostname", "hostname_organization"],
            ("securitytrails", "current_txt_records"): ["value"],
            ("viewdns", "ip_history"): ["ip", "date", "lastseen"],
            ("viewdns", "subdomains"): ["name", "subdomain", "ip"],
            ("viewdns", "reverseip_domains"): ["domain", "last_seen"],
            ("viewdns", "reverse_mx_domains"): ["mx", "domain", "last_resolved"],
            ("viewdns", "reverse_ns_domains"): ["ns", "domain", "last_resolved"],
            ("viewdns", "reverse_whois_domains"): ["query", "domain", "last_resolved"],
            ("viewdns", "spam_db_hits"): ["name", "result"],
            ("dnsdb", "rrsets"): ["rrname", "rrtype", "rdata_text", "count", "first_seen", "last_seen"],
            ("dnsdb", "subdomain_rrsets"): ["rrname", "rrtype", "rdata_text", "count", "first_seen", "last_seen"],
            ("dnsdb", "rdata_records"): ["rrname", "rrtype", "rdata_text", "count", "first_seen", "last_seen"],
            ("dnsdumpster", "a"): ["host", "ip", "asn", "asn_name", "country"],
            ("dnsdumpster", "ns"): ["host", "ip", "asn", "asn_name", "country"],
            ("dnsdumpster", "mx"): ["host", "ip", "asn", "asn_name", "country"],
            ("ripestat", "announced_prefixes"): ["prefix", "first_seen", "last_seen", "events"],
            ("ripestat", "networks"): ["range", "name", "org", "status", "country", "created", "source"],
            ("ripestat", "route_objects"): ["route", "origin", "maintainer", "source", "created", "last_modified"],
            ("ripestat", "origin_history"): ["origin", "prefix", "first_seen", "last_seen", "periods", "current"],
            ("ripestat", "transfers"): ["transferred", "resource", "from_holder", "to_holder", "from_registry", "to_registry"],
            ("ripestat", "rpki"): ["origin", "prefix", "status"],
            ("ripestat", "upstream_neighbours"): ["asn", "power", "v4_peers", "v6_peers"],
            ("ripestat", "downstream_neighbours"): ["asn", "power", "v4_peers", "v6_peers"],
            ("spamhaus", "drop_matches"): ["cidr", "sblid", "rir"],
            ("peeringdb", "exchanges"): ["exchange", "speed_mbps", "ipaddr4", "route_server_peer", "operational"],
            ("peeringdb", "facilities"): ["facility", "city", "country"],
            ("abusech", "threatfox_iocs"): ["first_seen", "ioc", "threat_type", "malware", "confidence"],
            ("abusech", "urlhaus_urls"): ["added", "status", "threat", "url"],
            ("abusech", "urlhaus_payloads"): ["first_seen", "file_type", "signature", "sha256"],
            ("mnemonic", "records"): ["last_seen", "first_seen", "rrtype", "query", "answer", "count"],
            ("torproject", "relays"): ["nickname", "flags", "first_seen", "last_seen", "as_name", "contact"],
            ("hybridanalysis", "samples"): ["analysed", "verdict", "threat_score", "family", "name", "sha256"],
            ("triage", "samples"): ["submitted", "score", "family", "name", "id"],
            ("validin", "history"): ["type", "value", "first_seen", "last_seen"],
            ("validin", "resolved_domains"): ["type", "value", "first_seen", "last_seen"],
            ("validin", "pivots"): ["type", "value", "first_seen", "last_seen"],
            ("validin", "nameserver_for"): ["value", "first_seen", "last_seen"],
            ("censys", "services"): ["port", "protocol", "software", "title", "server", "kev"],
            ("censys", "forward_dns_names (resolve to this ip)"): ["name", "record_type", "last_seen"],
            ("censys", "top vulnerabilities"): ["id", "port", "severity", "kev", "epss", "cvss"],
            ("censys", "web_properties sample"): ["hostname", "port", "title", "status", "software"],
            ("censys", "certificates sample"): ["names", "issuer", "not_before", "not_after"],
            ("censys", "hosts sample"): ["ip", "asn", "country", "ports", "matching_names"],
            ("crtsh", "ct_names"): ["name", "first_seen", "last_seen", "certificates", "issuers"],
            ("crtsh", "ct_co_certificate_names"): ["name", "shared_cert_names", "first_seen", "last_seen", "issuers"],
        }
        curated = provider_specific.get((provider_key, label_key))
        seen: set[str] = set()
        keys: list[str] = []
        for row in rows:
            for key in row.keys():
                if isinstance(key, str) and key not in seen:
                    seen.add(key)
                    keys.append(key)
        if curated is not None:
            # Curated column lists are deliberate — don't pad with leftover
            # fields the provider happens to also return.
            return [k for k in curated if k in seen]
        preferred = [
            "engine", "category", "result", "command", "hostname", "nameserver", "priority",
            "ip", "domain", "time", "score", "value", "type", "port", "protocol", "service", "error",
        ]
        ordered = [k for k in preferred if k in seen]
        extras = sorted([k for k in keys if k not in ordered])
        cols = ordered + extras
        return cols[:6]

    def render_dict_list_table(self, lines: list[str], label: str, rows: list[dict], cap: int = 25, provider: str = "") -> None:
        if not rows:
            return
        if self.full:
            cap = 10_000
        shown = rows[:cap]
        cols = self.select_table_columns(shown, provider=provider, label=label)
        if not cols:
            return
        widths: dict[str, int] = {}
        for col in cols:
            widths[col] = min(28, max(len(col), *(len(str(r.get(col, "-"))) for r in shown)))
        lines.append(f"- {label} ({len(rows)}):")
        header = "  " + " | ".join(f"{col[:widths[col]]:<{widths[col]}}" for col in cols)
        sep = "  " + "-+-".join("-" * widths[col] for col in cols)
        lines.append(header)
        lines.append(sep)
        for row in shown:
            cells = []
            for col in cols:
                value = str(row.get(col, "-"))
                if len(value) > widths[col]:
                    value = value[: widths[col] - 3] + "..."
                cells.append(f"{value:<{widths[col]}}")
            lines.append("  " + " | ".join(cells))
        if len(rows) > cap:
            lines.append(f"  ... (+{len(rows)-cap} more)")

    def render_list_field(self, lines: list[str], label: str, value: list, cap: int = 30, provider: str = "") -> None:
        if not isinstance(value, list) or not value:
            return
        if self.full:
            cap = 10_000
        if self.is_list_of_dicts(value):
            self.render_dict_list_table(lines, label, value, cap=cap, provider=provider)
            return
        display = [str(v) for v in value[:cap]]
        tail = f" ... (+{len(value)-cap} more)" if len(value) > cap else ""
        lines.append(f"- {label}: {', '.join(display)}{tail}")

    def provider_header(self, name: str, use_color: bool) -> str:
        if not use_color:
            return f"[{name}]"
        palette = {
            "virustotal": "91", "abuseipdb": "31;103", "greynoise": "30;107", "censys": "96",
            "shodan": "94", "spur": "95", "mxtoolbox": "92", "viewdns": "93",
            "dnsdb": "96;44", "dnsdumpster": "36", "securitytrails": "34;103",
            "spamhaus": "97;41", "ripestat": "36;44", "peeringdb": "94;47", "abusech": "91;47", "hybridanalysis": "91;100", "triage": "95;100", "mnemonic": "36;100", "torproject": "35;100", "wayback": "33", "crtsh": "32", "validin": "35;107",
        }
        return _c(True, f"[{name}]", palette.get(name, "97"))

    def vt_render(self, provider: str, payload: dict, lines: list[str], use_color: bool) -> None:
        lines.append(self.provider_header(provider, use_color))
        self.append_summary(payload, lines)
        for key in ("target_type", "id", "as_owner", "country", "network"):
            value = payload.get(key)
            if value in (None, "", []):
                continue
            lines.append(f"- {key}: {value}")
        tags = payload.get("tags", [])
        if isinstance(tags, list) and tags:
            lines.append(f"- tags: {', '.join(str(v) for v in tags)}")
        reputation = payload.get("reputation")
        if reputation is not None:
            rep_sev = "high" if int(reputation) < 0 else ("low" if int(reputation) > 0 else "medium")
            rep_text = self.color_severity(str(reputation), rep_sev, use_color)
            lines.append(f"- reputation: {rep_text}")
        stats = payload.get("last_analysis_stats", {})
        if isinstance(stats, dict) and stats:
            malicious = int(stats.get("malicious", 0) or 0)
            suspicious = int(stats.get("suspicious", 0) or 0)
            harmless = int(stats.get("harmless", 0) or 0)
            undetected = int(stats.get("undetected", 0) or 0)
            timeout = int(stats.get("timeout", 0) or 0)
            lines.append("- detection summary:")
            lines.append(f"  malicious: {self.color_severity(str(malicious), 'high', use_color)}")
            lines.append(f"  suspicious: {self.color_severity(str(suspicious), 'medium', use_color)}")
            lines.append(f"  harmless: {self.color_severity(str(harmless), 'low', use_color)}")
            lines.append(f"  undetected: {undetected}")
            lines.append(f"  timeout: {timeout}")
        votes = payload.get("total_votes", {})
        if isinstance(votes, dict) and votes:
            mal_votes = int(votes.get("malicious", 0) or 0)
            harmless_votes = int(votes.get("harmless", 0) or 0)
            lines.append("- community votes:")
            lines.append(f"  malicious: {self.color_severity(str(mal_votes), 'high', use_color)}")
            lines.append(f"  harmless: {self.color_severity(str(harmless_votes), 'low', use_color)}")
        mal_count = int(stats.get("malicious", 0) or 0) if isinstance(stats, dict) else 0
        susp_count = int(stats.get("suspicious", 0) or 0) if isinstance(stats, dict) else 0
        rep_num = int(reputation) if reputation is not None else 0
        vt_risk = "high" if mal_count > 0 or rep_num < 0 else ("medium" if susp_count > 0 else "low")
        lines.append(
            f"- risk: {self.color_severity(vt_risk, 'high' if vt_risk == 'high' else ('medium' if vt_risk == 'medium' else 'low'), use_color)} "
            f"(malicious={mal_count}, suspicious={susp_count}, reputation={rep_num})"
        )
        findings = payload.get("malicious_or_suspicious_findings", [])
        if isinstance(findings, list) and findings:
            self.render_dict_list_table(lines, "findings", [v for v in findings if isinstance(v, dict)], cap=30, provider=provider)
        if payload.get("whois_date") not in (None, ""):
            lines.append(f"- whois_date: {self.ts_to_iso(payload.get('whois_date'))}")
        handled = {
            "target_type", "id", "as_owner", "country", "network", "tags", "reputation",
            "last_analysis_stats", "total_votes", "malicious_or_suspicious_findings",
            "whois_date", "finding_count", "source",
        }
        for key in sorted(payload.keys()):
            if key in handled:
                continue
            value = payload.get(key)
            if value in (None, "", []):
                continue
            if isinstance(value, dict):
                lines.append("- " + key + ": " + ", ".join(f"{k}={v}" for k, v in sorted(value.items())))
            else:
                lines.append(f"- {key}: {value}")

    def censys_render(self, provider: str, payload: dict, lines: list[str], use_color: bool) -> None:
        lines.append(self.provider_header(provider, use_color))
        self.append_summary(payload, lines)
        if payload.get("error"):
            lines.append(f"- error: {payload.get('error')}")
            if payload.get("fallback_reason"):
                lines.append(f"- fallback_reason: {payload.get('fallback_reason')}")
            for key in ("target_type", "auth_model", "asn", "query"):
                value = payload.get(key)
                if value not in (None, "", []):
                    lines.append(f"- {key}: {value}")
            return
        if str(payload.get("target_type")) == "asn":
            for key in ("target_type", "auth_model", "asn", "query", "match_count", "organization_id_used"):
                value = payload.get(key)
                if value in (None, "", []):
                    continue
                lines.append(f"- {key}: {value}")
            self.render_list_field(lines, "sample_hosts", payload.get("sample_hosts", []), cap=20, provider=provider)
            self.render_list_field(lines, "sample_orgs", payload.get("sample_orgs", []), cap=20, provider=provider)
            self.render_list_field(lines, "sample_countries", payload.get("sample_countries", []), cap=20, provider=provider)
            return
        if payload.get("domain"):
            for key in ("target_type", "domain"):
                lines.append(f"- {key}: {payload.get(key)}")
            for label in ("web_properties", "certificates", "hosts"):
                block = payload.get(label)
                if isinstance(block, dict):
                    lines.append(f"- {label}: {block.get('total')} total  ({block.get('query')})")
                    sample = [{k: (", ".join(map(str, v)) if isinstance(v, list) else v) for k, v in row.items()
                               if k not in ("kind", "link")} for row in block.get("sample") or []]
                    self.render_list_field(lines, f"{label} sample", sample, cap=10, provider=provider)
                elif payload.get(f"{label}_error"):
                    lines.append(f"- {label}: error {payload.get(label + '_error')}")
            self.render_list_field(lines, "subdomains", payload.get("subdomains", []), cap=30, provider=provider)
            self.render_list_field(lines, "other_hostnames (contain the name, not under it)",
                              payload.get("other_hostnames", []), cap=20, provider=provider)
            if payload.get("link"):
                lines.append(f"- link: {payload['link']}")
            return
        for key in ("target_type", "auth_model", "ip", "reverse_dns", "organization", "asn", "autonomous_system",
                    "bgp_prefix", "location_city", "location_country", "hosting", "operating_system"):
            value = payload.get(key)
            if value in (None, "", []):
                continue
            lines.append(f"- {key}: {value}")
        if isinstance(payload.get("services"), list) and payload["services"]:
            lines.append(f"- service_count: {payload.get('service_count')}")
            self.render_list_field(lines, "services", payload["services"], cap=20, provider=provider)
            names = payload.get("forward_dns_names") or []
            self.render_list_field(lines, "forward_dns_names (resolve to this IP)", names, cap=20, provider=provider)
            vulns = payload.get("vulnerabilities") or {}
            if vulns:
                capped = " (Censys lists at most 50 per service)" if vulns.get("per_service_cap_hit") else ""
                lines.append(f"- vulnerabilities: {vulns.get('count')} matched by version, {vulns.get('kev')} on CISA KEV{capped}")
                self.render_list_field(lines, "top vulnerabilities", vulns.get("top") or [], cap=10, provider=provider)
            if payload.get("link"):
                lines.append(f"- link: {payload['link']}")
            return
        service_count = int(payload.get("service_count", 0) or 0)
        sev = "high" if service_count >= 20 else ("medium" if service_count >= 5 else "low")
        lines.append(f"- service_count: {self.color_severity(str(service_count), sev, use_color)}")
        top_services = payload.get("top_services", [])
        if isinstance(top_services, list) and top_services:
            lines.append("- top_services:")
            for svc in (top_services if self.full else top_services[:12]):
                lines.append(f"  - {svc}")
        sample_ports = payload.get("sample_ports", [])
        if isinstance(sample_ports, list) and sample_ports:
            lines.append(f"- sample_ports: {', '.join(str(p) for p in sample_ports)}")
        result_keys = payload.get("result_keys", [])
        if isinstance(result_keys, list) and result_keys:
            lines.append(f"- result_keys: {', '.join(str(k) for k in result_keys)}")

    def shodan_render(self, provider: str, payload: dict, lines: list[str], use_color: bool) -> None:
        lines.append(self.provider_header(provider, use_color))
        self.append_summary(payload, lines)
        if payload.get("error"):
            lines.append(f"- error: {payload.get('error')}")
        if str(payload.get("target_type")) == "asn":
            for key in ("target_type", "asn", "query", "total_matches", "sample_count"):
                value = payload.get(key)
                if value in (None, "", []):
                    continue
                lines.append(f"- {key}: {value}")
            self.render_list_field(lines, "top_orgs", payload.get("top_orgs", []), cap=10, provider=provider)
            self.render_list_field(lines, "top_countries", payload.get("top_countries", []), cap=10, provider=provider)
            self.render_list_field(lines, "top_ports", payload.get("top_ports", []), cap=10, provider=provider)
            self.render_list_field(lines, "sample_hosts", payload.get("sample_hosts", []), cap=12, provider=provider)
            return
        if str(payload.get("target_type")) == "domain":
            for key in ("hostname_matches", "unique_hosts", "non_cdn_hosts", "vulnerable_hosts", "cert_cn_matches",
                        "search_skipped", "hostname_search_error", "cert_cn_search_error"):
                value = payload.get(key)
                if value not in (None, "", []):
                    lines.append(f"- {key}: {value}")
            hosts = payload.get("shodan_hosts") or []
            if hosts:
                lines.append("- hosts (origin candidates first, CDN last):")
                for h in (hosts if self.full else hosts[:12]):
                    if not isinstance(h, dict):
                        continue
                    bits = [str(h.get("ip"))]
                    if h.get("cdn"):
                        bits.append(_c(use_color, f"[CDN: {h['cdn']}]", "90"))
                    if h.get("ports"):
                        bits.append("ports " + ",".join(str(p) for p in h["ports"]))
                    elif h.get("banners"):
                        bits.append(f"{h['banners']} banners")
                    who = " ".join(str(h[k]) for k in ("org", "country") if h.get(k))
                    if who:
                        bits.append(who)
                    if h.get("hostnames"):
                        bits.append(", ".join(h["hostnames"][:3]))
                    if h.get("titles"):
                        bits.append('"' + h["titles"][0] + '"')
                    if h.get("products"):
                        bits.append("/".join(h["products"][:3]))
                    if h.get("vulns"):
                        bits.append(self.color_severity(f"{len(h['vulns'])} CVEs ({', '.join(h['vulns'][:3])})",
                                                   "high", use_color))
                    lines.append("  - " + " | ".join(bits))
                shown = len(hosts) if self.full else min(len(hosts), 12)
                hidden = len(hosts) - shown + int(payload.get("hosts_not_shown") or 0)
                if hidden > 0:
                    lines.append(f"  ... (+{hidden} more hosts{'' if self.full else ', `full` shows them'})")
            notable = payload.get("notable_services") or []
            if notable:
                lines.append("- non-web services:")
                lines.extend(f"  - {n}" for n in (notable if self.full else notable[:10]))
            self.render_list_field(lines, "subdomains", payload.get("subdomains", []), cap=15, provider=provider)
            for key in ("top_ports", "top_orgs", "top_countries"):
                facet = payload.get(key) or []
                if facet:
                    lines.append(f"- {key}: " + ", ".join(f"{v.get('value')} ({v.get('count')})"
                                                         for v in facet if isinstance(v, dict)))
            cert_hosts = payload.get("cert_hosts") or []
            if cert_hosts:
                lines.append("- serving the domain's cert, not under its hostname: "
                             + ", ".join(str(h.get("ip")) for h in cert_hosts if isinstance(h, dict)))
            pivots = payload.get("pivot_queries") or []
            if pivots:
                lines.append("- pivot_queries (1 credit/page):")
                lines.extend(f"  - {q}" for q in pivots)
            return
        for key in ("target_type", "ip_str", "org", "isp", "country_name", "os", "last_update"):
            value = payload.get(key)
            if value in (None, "", []):
                continue
            lines.append(f"- {key}: {value}")
        ports = payload.get("ports", [])
        if isinstance(ports, list) and ports:
            lines.append(f"- ports ({len(ports)}): {', '.join(str(p) for p in (ports if self.full else ports[:20]))}")
        open_count = int(payload.get("open_port_count", 0) or 0)
        lines.append(
            f"- open_port_count: {self.color_severity(str(open_count), 'high' if open_count >= 20 else ('medium' if open_count >= 5 else 'low'), use_color)}"
        )
        vuln_count = int(payload.get("vuln_count", 0) or 0)
        lines.append(f"- vuln_count: {self.color_severity(str(vuln_count), 'high' if vuln_count > 0 else 'low', use_color)}")
        hostnames = payload.get("hostnames", [])
        if isinstance(hostnames, list) and hostnames:
            lines.append(f"- hostnames: {', '.join(str(v) for v in hostnames)}")
        tags = payload.get("tags", [])
        if isinstance(tags, list) and tags:
            lines.append(f"- tags: {', '.join(str(v) for v in tags)}")
        preview = payload.get("service_preview", [])
        if isinstance(preview, list) and preview:
            lines.append("- service_preview:")
            for item in (preview if self.full else preview[:8]):
                lines.append(f"  - {item}")

    def spur_render(self, provider: str, payload: dict, lines: list[str], use_color: bool) -> None:
        lines.append(self.provider_header(provider, use_color))
        self.append_summary(payload, lines)
        risk_level = str(payload.get("risk_level", "low"))
        sev = "high" if risk_level == "high" else ("medium" if risk_level == "medium" else "low")
        lines.append(f"- risk_level: {self.color_severity(risk_level, sev, use_color)}")
        for key in (
            "target_type", "ip", "whois_organization", "as_number", "as_organization",
            "location_city", "location_state", "location_country", "infrastructure",
            "tunnel_operator", "tunnel_type", "client_count",
        ):
            value = payload.get(key)
            if value in (None, "", []):
                continue
            lines.append(f"- {key}: {value}")
        for key in ("client_types", "client_behaviors", "client_proxies", "risks"):
            value = payload.get(key)
            if isinstance(value, list) and value:
                lines.append(f"- {key}: {', '.join(str(v) for v in value)}")

    def abuseipdb_render(self, provider: str, payload: dict, lines: list[str], use_color: bool) -> None:
        lines.append(self.provider_header(provider, use_color))
        self.append_summary(payload, lines)
        score = int(payload.get("abuse_confidence_score", 0) or 0)
        risk_level = str(payload.get("risk_level", "low"))
        sev = "high" if risk_level == "high" else ("medium" if risk_level == "medium" else "low")
        lines.append(f"- risk_level: {self.color_severity(risk_level, sev, use_color)}")
        lines.append(f"- abuse_confidence_score: {self.color_severity(str(score), sev, use_color)}")
        for key in ("target_type", "ip_address", "country_code", "usage_type", "isp", "domain", "total_reports",
                    "distinct_reporters", "last_reported_at", "is_whitelisted", "is_tor"):
            value = payload.get(key)
            if value in (None, "", []):
                continue
            lines.append(f"- {key}: {value}")
        hostnames = payload.get("hostnames") or []
        if hostnames:
            lines.append(f"- hostnames: {', '.join(str(h) for h in hostnames)}")
        cats = payload.get("category_counts") or {}
        if cats:
            basis = payload.get("reports_returned")
            scope = f"newest {basis} reports" if basis else f"{payload.get('report_window_days', 90)}d"
            lines.append(f"- categories ({scope}): "
                         + ", ".join(f"{name} x{count}" for name, count in cats.items()))
        countries = payload.get("reporter_countries") or {}
        if countries:
            lines.append("- reporter_countries: " + ", ".join(f"{c} x{n}" for c, n in countries.items()))
        comments = payload.get("report_comments") or []
        if comments:
            shown = comments if self.full else comments[:5]
            lines.append(f"- report comments ({len(comments)} distinct patterns, most reported first; reporter-written, unverified):")
            for item in shown:
                when = str(item.get("last_reported_at") or "")[:10]
                times = item.get("times_reported") or 1
                suffix = f" (x{times})" if times > 1 else ""
                text = str(item.get("comment") or "")
                if not self.full and len(text) > 200:
                    text = text[:197] + "..."
                lines.append(f"  [{when}]{suffix} {text}")
            if not self.full and len(comments) > len(shown):
                lines.append(f"  ... (+{len(comments) - len(shown)} more; use 'full')")

    def otx_render(self, provider: str, payload: dict, lines: list[str], use_color: bool) -> None:
        lines.append(self.provider_header(provider, use_color))
        self.append_summary(payload, lines)
        if payload.get("error"):
            lines.append(f"- error: {payload.get('error')}")
            return
        risk_level = str(payload.get("risk_level", "low"))
        sev = "high" if risk_level == "high" else ("medium" if risk_level == "medium" else "low")
        lines.append(f"- risk_level: {self.color_severity(risk_level, sev, use_color)}")
        if payload.get("risk_note"):
            lines.append(f"- note: {payload['risk_note']}")
        count = payload.get("pulse_count_display") or payload.get("pulse_count")
        cap = " (API returns at most 50)" if payload.get("pulse_count_capped") else ""
        lines.append(f"- pulses: {count}{cap}; distinct {payload.get('distinct_pulses', 0)}, "
                     f"curated {payload.get('curated_pulse_count', 0)}, aggregators {payload.get('aggregator_pulse_count', 0)}")
        if payload.get("pulse_authors"):
            lines.append(f"- pulse authors ({payload.get('distinct_authors')}): "
                         + ", ".join(f"{a} x{n}" for a, n in payload["pulse_authors"].items()))
        if payload.get("pulse_search_hits") is not None:
            lines.append(f"- pulse search hits (approximate): {payload['pulse_search_hits']}")
        for key in ("reputation", "otx_country_name", "otx_asn", "otx_city"):
            if payload.get(key) not in (None, "", []):
                lines.append(f"- {key}: {payload[key]}")
        for key in ("related_adversaries", "related_malware_families", "validation"):
            values = payload.get(key) or []
            if values:
                shown = values if self.full else values[:6]
                more = f" (+{len(values) - len(shown)} more)" if len(values) > len(shown) else ""
                lines.append(f"- {key}: {', '.join(str(v) for v in shown)}{more}")
        if payload.get("false_positive_reports"):
            lines.append(f"- false_positive_reports: {payload['false_positive_reports']}")
        pulses = payload.get("pulses") or []
        if pulses:
            shown = pulses if self.full else pulses[:5]
            lines.append("- top pulses (curated first):")
            for p in shown:
                bits = [str(p.get("created") or "")[:10], p.get("author") or "?"]
                if p.get("malware_families"):
                    bits.append("malware: " + ", ".join(p["malware_families"][:3]))
                if p.get("adversary"):
                    bits.append(f"adversary: {p['adversary']}")
                if p.get("aggregator"):
                    bits.append("aggregator")
                copies = f" x{p['copies']}" if (p.get("copies") or 1) > 1 else ""
                lines.append(f"  {p.get('name')}{copies} [{'; '.join(bits)}] {p.get('link') or ''}")
            if not self.full and len(pulses) > len(shown):
                lines.append(f"  ... (+{len(pulses) - len(shown)} more; use 'full')")

    def greynoise_render(self, provider: str, payload: dict, lines: list[str], use_color: bool) -> None:
        lines.append(self.provider_header(provider, use_color))
        self.append_summary(payload, lines)
        if payload.get("error"):
            lines.append(f"- error: {payload.get('error')}")
            if payload.get("plan_limited"):
                lines.append("- plan_limited: true")
            for key in ("target_type", "asn", "query", "api_model", "fallback_error"):
                value = payload.get(key)
                if value in (None, "", []):
                    continue
                lines.append(f"- {key}: {value}")
            return
        risk_level = str(payload.get("risk_level", "low"))
        sev = "high" if risk_level == "high" else ("medium" if risk_level == "medium" else "low")
        lines.append(f"- risk_level: {self.color_severity(risk_level, sev, use_color)}")
        if str(payload.get("target_type")) == "asn":
            for key in ("target_type", "asn", "query", "api_model", "total"):
                value = payload.get(key)
                if value in (None, "", []):
                    continue
                lines.append(f"- {key}: {value}")
            for key in ("classifications", "actors", "tags", "countries", "organizations", "operating_systems"):
                self.render_list_field(lines, key, payload.get(key, []), cap=20, provider=provider)
            if payload.get("fallback_error"):
                lines.append(f"- fallback_error: {payload.get('fallback_error')}")
            return
        for key in ("target_type", "ip", "classification", "noise", "riot", "name", "last_seen", "message"):
            value = payload.get(key)
            if value in (None, "", []):
                continue
            lines.append(f"- {key}: {value}")

    def dnsdumpster_render(self, provider: str, payload: dict, lines: list[str], use_color: bool) -> None:
        lines.append(self.provider_header(provider, use_color))
        self.append_summary(payload, lines)
        if payload.get("error"):
            lines.append(f"- error: {payload.get('error')}")
        for key in ("target_type", "domain", "total_a_recs"):
            value = payload.get(key)
            if value in (None, "", []):
                continue
            lines.append(f"- {key}: {value}")
        for key in ("a_count", "ns_count", "mx_count", "cname_count", "txt_count"):
            value = payload.get(key)
            if value in (None, ""):
                continue
            lines.append(f"- {key}: {value}")
        if payload.get("pages_fetched") not in (None, ""):
            lines.append(f"- pages_fetched: {payload.get('pages_fetched')}")
        if payload.get("api_record_limit_hit") is True:
            lines.append(f"- api_record_limit_hit: {payload.get('api_record_limit_hit')}")
        if payload.get("limit_note"):
            lines.append(f"- limit_note: {payload.get('limit_note')}")
        for key, label in (
            ("a_hosts", "a_hosts"), ("ns_hosts", "ns_hosts"), ("mx_hosts", "mx_hosts"),
            ("resolved_ips", "resolved_ips"), ("txt_records", "txt_records"),
        ):
            value = payload.get(key)
            if isinstance(value, list) and value:
                self.render_list_field(lines, label, value, cap=40, provider=provider)
        result_keys = payload.get("result_keys", [])
        if isinstance(result_keys, list) and result_keys:
            lines.append(f"- result_keys: {', '.join(str(v) for v in result_keys)}")

    def dnsdb_render(self, provider: str, payload: dict, lines: list[str], use_color: bool) -> None:
        lines.append(self.provider_header(provider, use_color))
        self.append_summary(payload, lines)
        if payload.get("error"):
            lines.append(f"- error: {payload.get('error')}")
        for key in ("target_type", "domain", "ip", "api_mode", "rrset_count", "rrname_count", "subdomain_count", "subdomain_rrset_count"):
            value = payload.get(key)
            if value in (None, "", []):
                continue
            lines.append(f"- {key}: {value}")
        for key, label, cap in (
            ("a_records", "a_records", 20), ("aaaa_records", "aaaa_records", 20),
            ("ns_records", "ns_records", 20), ("mx_records", "mx_records", 20),
            ("txt_records", "txt_records", 20), ("rrtypes", "rrtypes", 20),
            ("subdomains", "subdomains", 40), ("rrnames", "rrnames", 40),
            ("rrsets", "rrsets", 25), ("subdomain_rrsets", "subdomain_rrsets", 25),
            ("rdata_records", "rdata_records", 25),
        ):
            value = payload.get(key)
            if isinstance(value, list) and value:
                self.render_list_field(lines, label, value, cap=cap, provider=provider)
        if payload.get("subdomain_error"):
            lines.append(f"- subdomain_error: {payload.get('subdomain_error')}")

    def urlscan_render(self, provider: str, payload: dict, lines: list[str], use_color: bool) -> None:
        def trunc(text: object, max_len: int) -> str:
            value = str(text or "")
            if len(value) <= max_len:
                return value
            return value[: max_len - 3] + "..."

        lines.append(self.provider_header(provider, use_color))
        self.append_summary(payload, lines)
        if payload.get("error"):
            lines.append(f"- error: {payload.get('error')}")
        for key in ("target_type", "query", "result_count", "total_available", "max_results_used", "truncated", "submitted_scan", "submitted_uuid", "submitted_result"):
            value = payload.get(key)
            if value in (None, "", []):
                continue
            lines.append(f"- {key}: {value}")
        scans = payload.get("recent_scans", [])
        if isinstance(scans, list) and scans:
            lines.append("- recent_scans:")
            lines.append("  time                 url                              country  ip               result")
            lines.append("  -------------------  -------------------------------  -------  ---------------  ----------------------------")
            max_rows = len(scans) if self.full else 20
            for scan in scans[:max_rows]:
                if not isinstance(scan, dict):
                    continue
                t = trunc(scan.get("time") or "-", 19)
                d = trunc(scan.get("url") or scan.get("domain") or "-", 31)
                country = trunc(scan.get("country") or "-", 7)
                ip = trunc(scan.get("ip") or "-", 15)
                result_url = trunc(scan.get("result_url") or "", 28)
                lines.append(f"  {t:<19}  {d:<31}  {country:<7}  {ip:<15}  {result_url}")
            if len(scans) > max_rows:
                lines.append(f"  ... (+{len(scans)-max_rows} more shown in API payload)")

    def securitytrails_render(self, provider: str, payload: dict, lines: list[str], use_color: bool) -> None:
        def as_list(value: object) -> list:
            return value if isinstance(value, list) else []

        def txt_val(item: object) -> str:
            if isinstance(item, dict):
                return str(item.get("value") or "").strip()
            return str(item or "").strip()

        def ns_name(item: object) -> str:
            if isinstance(item, dict):
                return str(item.get("nameserver") or item.get("hostname") or "").strip()
            return str(item or "").strip()

        def mx_name(item: object) -> str:
            if isinstance(item, dict):
                host = str(item.get("hostname") or item.get("exchange") or "").strip()
                prio = item.get("priority")
                if host and prio not in (None, ""):
                    return f"{prio} {host}"
                return host
            return str(item or "").strip()

        lines.append(self.provider_header(provider, use_color))
        self.append_summary(payload, lines)
        if payload.get("error"):
            lines.append(f"- error: {payload.get('error')}")
        for key in ("target_type", "domain", "apex_domain", "hostname", "subdomain_count", "ip_history_count"):
            value = payload.get(key)
            if value in (None, "", []):
                continue
            lines.append(f"- {key}: {value}")

        a_records = [str(v).strip() for v in as_list(payload.get("current_a_records")) if str(v).strip()]
        ns_records = [ns_name(v) for v in as_list(payload.get("current_ns_records")) if ns_name(v)]
        mx_records = [mx_name(v) for v in as_list(payload.get("current_mx_records")) if mx_name(v)]
        txt_records = [txt_val(v) for v in as_list(payload.get("current_txt_records")) if txt_val(v)]

        if a_records or ns_records or mx_records or txt_records:
            lines.append("- current_dns:")
            _a_cap, _ns_cap, _mx_cap, _txt_cap = (10_000, 10_000, 10_000, 10_000) if self.full else (12, 10, 10, 8)
            if a_records:
                lines.append(f"  A ({len(a_records)}): {', '.join(a_records[:_a_cap])}" + (f" ... (+{len(a_records)-_a_cap} more)" if len(a_records) > _a_cap else ""))
            if ns_records:
                lines.append(f"  NS ({len(ns_records)}): {', '.join(ns_records[:_ns_cap])}" + (f" ... (+{len(ns_records)-_ns_cap} more)" if len(ns_records) > _ns_cap else ""))
            if mx_records:
                lines.append(f"  MX ({len(mx_records)}): {', '.join(mx_records[:_mx_cap])}" + (f" ... (+{len(mx_records)-_mx_cap} more)" if len(mx_records) > _mx_cap else ""))
            if txt_records:
                shown_txt = txt_records if self.full else txt_records[:_txt_cap]
                preview = [v if len(v) <= 90 else v[:87] + "..." for v in shown_txt]
                lines.append(f"  TXT ({len(txt_records)}): " + " | ".join(preview) + (f" ... (+{len(txt_records)-_txt_cap} more)" if not self.full and len(txt_records) > _txt_cap else ""))

        subdomains = [str(v).strip() for v in as_list(payload.get("subdomains")) if str(v).strip()]
        if subdomains:
            high_signal_tokens = (
                "www", "api", "app", "auth", "login", "sso", "vpn", "portal", "mail", "webmail",
                "mx", "ns", "admin", "dev", "stage", "staging", "test", "prod", "cdn", "edge", "gateway",
            )
            high_signal: list[str] = []
            for host in subdomains:
                left = host.split(".", 1)[0].lower()
                left_root = left.split("-", 1)[0]
                if left in high_signal_tokens or left_root in high_signal_tokens:
                    if host not in high_signal:
                        high_signal.append(host)
            if high_signal:
                cap_hs = 10_000 if self.full else 20
                lines.append("- high_signal_subdomains:")
                for item in high_signal[:cap_hs]:
                    lines.append(f"  - {item}")
                if len(high_signal) > cap_hs:
                    lines.append(f"  ... (+{len(high_signal)-cap_hs} more)")
            cap = 10_000 if self.full else 30
            lines.append("- subdomains:")
            for item in subdomains[:cap]:
                lines.append(f"  - {item}")
            if len(subdomains) > cap:
                lines.append(f"  ... (+{len(subdomains)-cap} more)")

        ip_history = [str(v).strip() for v in as_list(payload.get("ip_history")) if str(v).strip()]
        if ip_history:
            cap = 10_000 if self.full else 20
            lines.append("- ip_history:")
            for item in ip_history[:cap]:
                lines.append(f"  - {item}")
            if len(ip_history) > cap:
                lines.append(f"  ... (+{len(ip_history)-cap} more)")
        for key in ("subdomains_error", "ip_history_error"):
            value = payload.get(key)
            if value:
                lines.append(f"- {key}: {value}")

    def viewdns_render(self, provider: str, payload: dict, lines: list[str], use_color: bool) -> None:
        lines.append(self.provider_header(provider, use_color))
        self.append_summary(payload, lines)
        if payload.get("error"):
            lines.append(f"- error: {payload.get('error')}")
        if payload.get("partial_whois_error"):
            lines.append(f"- partial_whois_error: {payload.get('partial_whois_error')}")
        for key in (
            "target_type", "domain", "domain_name", "registrar_name", "created_date", "updated_date",
            "expires_date", "abuse_email", "country_name", "region_name", "city", "latitude", "longitude",
            "record_count", "fallback_used", "subdomain_count", "ip_history_count", "reverseip_domain_count",
            "reverse_mx_domain_count", "reverse_ns_domain_count", "reverse_whois_query",
            "reverse_whois_domain_count", "registrant_name", "registrant_organization", "registrant_email",
            "abuse_contact_count", "spam_db_checked", "spam_db_hit_count", "spam_db_listed", "pivot_lookups_skipped",
            "registrar_iana_id", "domain_status", "whois_name_servers", "registrant_contact", "admin_contact",
            "tech_contact", "subdomains_more", "reverseip_more",
            "key_fallback_used", "key_attempts",
        ):
            value = payload.get(key)
            if value in (None, "", []):
                continue
            lines.append(f"- {key}: {value}")
        for key, label, cap in (
            ("a_records", "a_records", 20), ("ns_records", "ns_records", 20),
            ("mx_records", "mx_records", 20), ("txt_records", "txt_records", 20),
            ("subdomains", "subdomains", 40), ("ip_history", "ip_history", 25),
            ("reverseip_domains", "reverseip_domains", 25), ("reverse_mx_domains", "reverse_mx_domains", 25),
            ("reverse_ns_domains", "reverse_ns_domains", 25), ("reverse_whois_domains", "reverse_whois_domains", 25),
            ("reverse_dns_hostnames", "reverse_dns_hostnames", 20), ("abuse_contacts", "abuse_contacts", 15),
            ("key_errors", "key_errors", 10), ("spam_db_hits", "spam_db_hits", 20),
        ):
            value = payload.get(key)
            if isinstance(value, list) and value:
                self.render_list_field(lines, label, value, cap=cap, provider=provider)
        for key in (
            "subdomains_error", "ip_history_error", "reverseip_error", "dnsrecord_error",
            "abuse_contact_error", "spam_db_error", "reverse_whois_error",
        ):
            value = payload.get(key)
            if value:
                lines.append(f"- {key}: {value}")

    def mxtoolbox_render(self, provider: str, payload: dict, lines: list[str], use_color: bool) -> None:
        lines.append(f"[{provider}]")
        self.append_summary(payload, lines)
        for key in ("target_type", "command", "argument", "reporting_nameserver"):
            value = payload.get(key)
            if value in (None, "", []):
                continue
            lines.append(f"- {key}: {value}")
        commands_run = payload.get("commands_run", [])
        if isinstance(commands_run, list) and commands_run:
            lines.append(f"- commands_run: {', '.join(str(v) for v in commands_run)}")
        failed = int(payload.get("failed_count", 0) or 0)
        warnings = int(payload.get("warning_count", 0) or 0)
        passed = int(payload.get("passed_count", 0) or 0)
        lines.append(f"- failed_count: {self.color_severity(str(failed), 'high' if failed else 'low', use_color)}")
        lines.append(f"- warning_count: {self.color_severity(str(warnings), 'medium' if warnings else 'low', use_color)}")
        lines.append(f"- passed_count: {self.color_severity(str(passed), 'low', use_color)}")
        checks = payload.get("checks", [])
        if isinstance(checks, list) and checks:
            lines.append("- checks:")
            for check in checks:
                if not isinstance(check, dict):
                    continue
                cmd = str(check.get("command") or "-")
                if check.get("error"):
                    lines.append(f"  - {cmd}: error={check.get('error')}")
                    continue
                fc = int(check.get("failed_count", 0) or 0)
                wc = int(check.get("warning_count", 0) or 0)
                pc = int(check.get("passed_count", 0) or 0)
                lines.append(
                    "  - " + cmd
                    + f": failed={self.color_severity(str(fc), 'high' if fc else 'low', use_color)}, "
                    + f"warning={self.color_severity(str(wc), 'medium' if wc else 'low', use_color)}, "
                    + f"passed={self.color_severity(str(pc), 'low', use_color)}"
                )
        for field, label, sev in (
            ("failed_details", "failed_details", "high"),
            ("warning_details", "warning_details", "medium"),
            ("passed_details", "passed_details", "low"),
        ):
            value = payload.get(field, [])
            if isinstance(value, list) and value:
                lines.append(f"- {label}:")
                for item in value:
                    lines.append(f"  - {self.color_severity(str(item), sev, use_color)}")

    def spamhaus_render(self, provider: str, payload: dict, lines: list[str], use_color: bool) -> None:
        lines.append(self.provider_header(provider, use_color))
        self.append_summary(payload, lines)
        listed = bool(payload.get("listed"))
        listed_text = self.color_severity("yes" if listed else "no", "high" if listed else "low", use_color)
        if payload.get("error"):
            lines.append(f"- error: {payload.get('error')}")
            return
        for key in ("target_type", "list", "ip", "asn", "listed", "as_name", "domain", "country_code", "rir",
                    "entries_checked"):
            value = payload.get(key)
            if value in (None, "", []):
                continue
            if key == "asn":
                lines.append(f"- {key}: AS{value}")
            elif key == "listed":
                lines.append(f"- {key}: {listed_text}")
            else:
                lines.append(f"- {key}: {value}")
        if payload.get("match_count") not in (None, ""):
            lines.append(f"- match_count: {payload.get('match_count')}")
        self.render_list_field(lines, "drop_matches", payload.get("drop_matches", []), cap=10, provider=provider)
        if payload.get("drop_note"):
            lines.append(f"- note: {payload['drop_note']}")

    def ripestat_render(self, provider: str, payload: dict, lines: list[str], use_color: bool) -> None:
        lines.append(self.provider_header(provider, use_color))
        self.append_summary(payload, lines)
        if payload.get("error"):
            lines.append(f"- error: {payload.get('error')}")
            return
        if payload.get("target_type") == "ip":
            for key in ("ip", "announced_prefix", "current_origins", "current_origin_holders", "registrant",
                        "geolite_country", "geolite_city", "country_disagreement", "geofeed_url", "authorities"):
                value = payload.get(key)
                if value in (None, "", []):
                    continue
                if key == "current_origins":
                    value = ", ".join(f"AS{v}" for v in value)
                elif isinstance(value, list):
                    value = ", ".join(map(str, value))
                lines.append(f"- {key}: {value}")
            if payload.get("possible_leased_space"):
                lines.append(f"- {self.color_severity('possible_leased_space', 'medium', use_color)}: "
                             f"{payload.get('leasing_note')}")
            self.render_list_field(lines, "leasing_signals", payload.get("leasing_signals", []), cap=10, provider=provider)
            self.render_list_field(lines, "abuse_contacts", payload.get("abuse_contacts", []), cap=10, provider=provider)
            self.render_list_field(lines, "networks", payload.get("networks", []), cap=10, provider=provider)
            self.render_list_field(lines, "route_objects", payload.get("route_objects", []), cap=10, provider=provider)
            self.render_list_field(lines, "origin_history", payload.get("origin_history", []), cap=15, provider=provider)
            if payload.get("rpki_invalid"):
                lines.append(f"- {self.color_severity('rpki_invalid', 'medium', use_color)}: {payload.get('rpki_note')}")
            self.render_list_field(lines, "rpki", payload.get("rpki", []), cap=5, provider=provider)
            self.render_list_field(lines, "transfers", payload.get("transfers", []), cap=10, provider=provider)
            hist = payload.get("registration_history") or {}
            if hist:
                lines.append(f"- registration_history: {hist.get('object')} — {hist.get('versions_kept')} versions, "
                             f"{hist.get('first_version_at')} .. {hist.get('last_changed_at')}")
                if hist.get("changed_fields"):
                    for field in hist["changed_fields"]:
                        lines.append(f"    {field}: {hist.get('earliest', {}).get(field, '-')} -> "
                                     f"{hist.get('current', {}).get(field, '-')}")
            for key in sorted(k for k in payload if k.endswith("_error")):
                lines.append(f"- {key}: {payload.get(key)}")
            return
        risk_level = str(payload.get("risk_level", "low"))
        sev = "high" if risk_level == "high" else ("medium" if risk_level == "medium" else "low")
        lines.append(f"- risk_level: {self.color_severity(risk_level, sev, use_color)}")
        for key in ("target_type", "asn", "resource", "holder", "country", "rir", "is_announced", "is_visible", "originating", "observed_upstreams", "announced_prefix_count"):
            value = payload.get(key)
            if value in (None, "", []):
                continue
            if key == "asn":
                lines.append(f"- {key}: AS{value}")
            else:
                lines.append(f"- {key}: {value}")
        self.render_list_field(lines, "abuse_contacts", payload.get("abuse_contacts", []), cap=15, provider=provider)
        self.render_list_field(lines, "announced_prefixes", payload.get("announced_prefixes", []), cap=25, provider=provider)
        if payload.get("neighbour_counts"):
            lines.append(f"- neighbour_counts: {payload['neighbour_counts']}")
        self.render_list_field(lines, "upstream_neighbours", payload.get("upstream_neighbours", []), cap=15, provider=provider)
        self.render_list_field(lines, "downstream_neighbours", payload.get("downstream_neighbours", []), cap=10, provider=provider)
        self.render_list_field(lines, "transfers", payload.get("transfers", []), cap=10, provider=provider)
        for key in ("abuse_contacts_error", "routing_status_error", "announced_prefixes_error", "neighbours_error",
                    "transfers_error"):
            if payload.get(key):
                lines.append(f"- {key}: {payload.get(key)}")

    def wayback_render(self, provider: str, payload: dict, lines: list[str], use_color: bool) -> None:
        lines.append(self.provider_header(provider, use_color))
        self.append_summary(payload, lines)
        if payload.get("error"):
            lines.append(f"- error: {payload.get('error')}")
            for key in ("timeline_error", "url_discovery_error"):
                if payload.get(key):
                    lines.append(f"- {key}: {payload[key]}")
            return
        if payload.get("note"):
            lines.append(f"- note: {payload.get('note')}")
        for key in ("target_type", "domain"):
            value = payload.get(key)
            if value not in (None, ""):
                lines.append(f"- {key}: {value}")
        if payload.get("first_seen"):
            lines.append(f"- first_seen: {payload['first_seen']}")
        if payload.get("last_seen"):
            lines.append(f"- last_seen: {payload['last_seen']}")
        if payload.get("archive_months") is not None:
            lines.append(f"- archive_months: {payload['archive_months']}")
        status = payload.get("status_codes")
        if isinstance(status, dict) and status:
            parts = ", ".join(f"{code}={count}" for code, count in sorted(status.items()))
            lines.append(f"- status_codes: {parts}")
        urls = payload.get("unique_urls")
        if urls is not None:
            cap_note = " (limit reached — more exist)" if payload.get("url_cap_hit") else ""
            lines.append(f"- unique_urls: {urls}{cap_note}")
        self.render_list_field(lines, "subdomains", payload.get("subdomains", []), cap=50, provider=provider)
        self.render_list_field(lines, "notable_subdomains", payload.get("notable_subdomains", []), cap=20, provider=provider)
        self.render_list_field(lines, "notable_paths", payload.get("notable_paths", []), cap=20, provider=provider)
        archived = [u for u in (payload.get("urls") or []) if isinstance(u, dict) and u.get("url")]
        if archived:
            # One URL per line: a table would cut URLs at its 28-char column width.
            cap = len(archived) if self.full else 25
            lines.append(f"- urls ({len(archived)}, first capture | status | type):")
            for item in archived[:cap]:
                meta = " ".join(str(item.get(k) or "-") for k in ("first_seen", "status"))
                mime = f"  [{item['mimetype']}]" if item.get("mimetype") else ""
                lines.append(f"  {meta}  {item['url']}{mime}")
            if len(archived) > cap:
                lines.append(f"  ... (+{len(archived) - cap} more, use `full`)")
        for key in ("timeline_error", "url_discovery_error"):
            if payload.get(key):
                lines.append(f"- {key}: {payload[key]}")

    def validin_render(self, provider: str, payload: dict, lines: list[str], use_color: bool) -> None:
        lines.append(self.provider_header(provider, use_color))
        self.append_summary(payload, lines)
        if payload.get("error"):
            lines.append(f"- error: {payload.get('error')}")
            return
        for key in ("target_type", "first_seen", "last_seen", "unique_domains"):
            value = payload.get(key)
            if value not in (None, ""):
                lines.append(f"- {key}: {value}")
        if payload.get("limited"):
            lines.append("- note: results truncated by Validin result limit (VALIDIN_LIMIT, max 250 on Community)")
        if payload.get("cached_at"):
            lines.append(f"- cached_at: {payload['cached_at']} (24h adapter cache — no quota used)")
        self.render_list_field(lines, "history", payload.get("history", []), cap=25, provider=provider)
        self.render_list_field(lines, "resolved_domains", payload.get("resolved_domains", []), cap=25, provider=provider)
        self.render_list_field(lines, "nameserver_for", payload.get("nameserver_for", []), cap=15, provider=provider)
        self.render_list_field(lines, "pivots", payload.get("pivots", []), cap=25, provider=provider)
        if payload.get("pivots_error"):
            lines.append(f"- pivots_error: {payload['pivots_error']}")

    def torproject_render(self, provider: str, payload: dict, lines: list[str], use_color: bool) -> None:
        lines.append(self.provider_header(provider, use_color))
        if payload.get("error"):
            lines.append(f"- error: {payload['error']}")
            return
        if not (payload.get("tor_exit") or payload.get("tor_relay")):
            lines.append("- not a Tor exit or relay in the last week (ExoneraTor answers for older dates)")
        for relay in payload.get("relays") or []:
            role = "EXIT relay" if payload.get("tor_exit") else "relay (not an exit)"
            label = self.color_severity(f"Tor {role}", "medium", use_color)
            flags = ", ".join(relay.get("flags") or [])
            lines.append(f"- {label}: {relay.get('nickname') or '?'}" + (f"  ({flags})" if flags else ""))
            where = "  ".join(v for v in (
                f"{relay['as']} {relay.get('as_name') or ''}".strip() if relay.get("as") else relay.get("as_name"),
                str(relay.get("country") or "").upper() or None,
                (f"seen {str(relay.get('first_seen') or '?')[:10]} .. {str(relay.get('last_seen') or '?')[:10]}"
                 if relay.get("first_seen") or relay.get("last_seen") else None)) if v)
            if where:
                lines.append(f"    {where}")
            if relay.get("contact"):
                lines.append(f"    contact: {relay['contact']}")
            if relay.get("link"):
                lines.append(f"    {relay['link']}")
        if not payload.get("relays") and payload.get("tor_exit"):
            lines.append(f"- {self.color_severity('Tor EXIT', 'medium', use_color)} (on the exit list; no relay details)")
        if payload.get("tor_exit") or payload.get("tor_relay"):
            lines.append("- traffic from this IP comes from Tor users, not the relay operator")
        for key in ("exit_list_error", "relay_list_error"):
            if payload.get(key):
                lines.append(f"- {key}: {payload[key]}")

    def render(self, enrichment_data: dict) -> str:
        use_color = bool(enrichment_data.get("_use_color"))
        lines: list[str] = []
        lines.append("=== ENRICHMENT ONLY ===  [source: optional provider APIs]")
        selection = list(enrichment_data.get("selection", []))
        resolved = list(enrichment_data.get("resolved", []))
        if selection != resolved or not resolved:  # a single named provider needs neither line
            lines.append(f"Selection: {', '.join(selection) or '-'}")
            lines.append(f"Resolved: {', '.join(resolved) or '-'}")
        for skipped in enrichment_data.get("skipped", []):
            provider = skipped.get("provider", "-")
            reason = skipped.get("reason", "-")
            lines.append(f"- skipped {provider}: {reason}")
        providers = enrichment_data.get("providers", {})
        if not providers:
            lines.append("No provider results.")
            return "\n".join(lines)
        for provider in sorted(providers.keys()):
            payload = providers.get(provider, {})
            if not isinstance(payload, dict):
                lines.append(self.provider_header(provider, use_color))
                lines.append(f"- {payload}")
                continue
            renderers: dict[str, Callable[[str, dict, list[str], bool], None]] = {
                "virustotal": self.vt_render,
                "censys": self.censys_render,
                "shodan": self.shodan_render,
                "mxtoolbox": self.mxtoolbox_render,
                "spur": self.spur_render,
                "abuseipdb": self.abuseipdb_render,
                "otx": self.otx_render,
                "greynoise": self.greynoise_render,
                "dnsdumpster": self.dnsdumpster_render,
                "dnsdb": self.dnsdb_render,
                "viewdns": self.viewdns_render,
                "urlscan": self.urlscan_render,
                "securitytrails": self.securitytrails_render,
                "spamhaus": self.spamhaus_render,
                "ripestat": self.ripestat_render,
                "wayback": self.wayback_render,
                "validin": self.validin_render,
                "torproject": self.torproject_render,
            }
            renderer = renderers.get(provider)
            if renderer:
                renderer(provider, payload, lines, use_color)
                continue
            lines.append(self.provider_header(provider, use_color))
            self.append_summary(payload, lines)
            for key in sorted(payload.keys()):
                value = payload.get(key)
                if value in (None, "", []) or key in ("summary", "source", "target_type"):
                    continue
                if isinstance(value, dict):
                    lines.append("- " + key + ": " + ", ".join(f"{k}={v}" for k, v in sorted(value.items())))
                elif isinstance(value, list):
                    self.render_list_field(lines, key, value, cap=30, provider=provider)
                else:
                    lines.append(f"- {key}: {value}")
        return "\n".join(lines)
