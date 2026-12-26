"""Human views of enrichment results: what a person reviewing an indicator needs, in reading order.

One view per provider feeds every human interface (console, CLI report, PDF, web panel), so they
show the same things with the same labels.  The provider payload itself is never changed: MCP,
`--json`, `json on`, the cache, cases and bulk keep every field.

An item is one of
    {"label", "text", "tone"}                       a labelled fact (tone: bad / warn / good / muted)
    {"label", "values", "total"}                    a list of short values
    {"label", "columns", "headers", "rows", "total"} a small table (rows are dicts keyed by columns)
    {"label", "url"}                                a link to the provider's own page
and the first item may be {"headline": True, "text", "tone"}: the one-line verdict.

Zero project imports at module level (the adapters registry is imported lazily).
"""

from __future__ import annotations

import re
from datetime import datetime, timezone
from typing import Any, Callable
from urllib.parse import quote

# Bookkeeping fields: how the answer was obtained, not what it says.  Never shown as findings
# (the metered-call cost gets its own line), always kept in the data.
HIDDEN: frozenset[str] = frozenset({
    "source", "target_type", "summary", "url_list_note", "calls_made", "auth_model", "organization_id_used", "api_mode",
    "api_model", "key_fallback_used", "key_attempts", "key_errors", "result_keys", "pages_fetched",
    "max_results_used", "include_expired", "scope", "rrset_limit", "subdomain_limit", "report_window_days",
    "category_counts_basis", "transient", "partial", "risk_level", "risk", "cached_at", "fetch_limit_hit", "typed_limit_hit", "rrtype_filter",
    "records_returned", "pulse_count_display", "pulse_count", "search_credits_used", "query", "link",
    "search_link",
})

# Field label vocabulary, shared by every view and the fallback (the core sections' style:
# sentence case, acronyms in capitals).
LABELS: dict[str, str] = {
    "asn": "ASN", "as_name": "Network", "as_owner": "Network owner", "as_organization": "Network",
    "org": "Organization", "organization": "Organization", "org_name": "Network", "isp": "ISP",
    "country": "Country", "country_code": "Country", "country_name": "Country", "city": "City",
    "region": "Region", "loc": "Coordinates", "timezone": "Time zone", "hostname": "Hostname",
    "hostnames": "Hostnames", "first_seen": "First seen", "last_seen": "Last seen", "ip": "IP",
    "ip_str": "IP", "ip_address": "IP", "domain": "Domain", "url": "URL", "sha256": "SHA-256",
    "sha1": "SHA-1", "md5": "MD5", "rrtype": "Type", "rrname": "Name", "rdata_text": "Value",
    "count": "Times seen", "ports": "Ports", "port": "Port", "protocol": "Protocol",
    "usage_type": "Usage type", "total_reports": "Reports", "distinct_reporters": "Reporters",
    "last_reported_at": "Last reported", "abuse_confidence_score": "Abuse confidence",
    "reputation": "Reputation", "tags": "Tags", "network": "Network", "whois_date": "WHOIS date",
    "created": "Created", "updated": "Updated", "status": "Status", "name": "Name", "names": "Names",
    "link": "Link", "result_url": "Report", "time": "Scanned", "note": "Note", "message": "Message",
    "issuer": "Issuer", "issuers": "Issuers", "not_before": "Valid from", "not_after": "Valid until",
    "subdomains": "Subdomains", "classification": "Classification", "family": "Family",
    "families": "Families", "malware_families": "Malware families", "threat_score": "Threat score",
    "verdict": "Verdict", "score": "Score", "submitted": "Submitted", "analysed": "Analysed",
    "first_seen_at": "First seen", "answer": "Answer", "abuse_contacts": "Abuse contacts",
    "registrant": "Registrant", "prefix": "Prefix", "origin": "Origin AS", "rir": "Registry",
    "power": "Power", "v4_peers": "IPv4 peers", "v6_peers": "IPv6 peers", "cidr": "Range",
    "sblid": "SBL ID", "range": "Range", "maintainer": "Maintainer", "last_modified": "Last modified",
    "mimetype": "Type", "added": "Added", "threat": "Threat", "ioc": "Indicator",
    "threat_type": "Threat type", "malware": "Malware", "confidence": "Confidence", "file_type": "File type",
    "signature": "Signature", "certificates": "Certificates", "shared_cert_names": "Names on the certificates",
    "speed_mbps": "Speed (Mbps)", "ipaddr4": "IPv4", "ipaddr6": "IPv6", "route_server_peer": "Route server peer",
    "operational": "Operational", "facility": "Facility", "exchange": "Exchange", "role": "Role",
    "email": "E-mail", "phone": "Phone", "flags": "Flags", "contact": "Contact", "nickname": "Nickname",
    "value": "Value", "type": "Type", "environment": "Environment", "engine": "Engine",
    "category": "Category", "result": "Result", "method": "Method", "kev": "CISA KEV", "epss": "EPSS",
    "cvss": "CVSS", "severity": "Severity", "software": "Software", "title": "Title", "server": "Server",
    "record_type": "Record type", "matching_names": "Matching names", "transferred": "Transferred",
    "resource": "Resource", "from_holder": "From", "to_holder": "To", "from_registry": "From registry",
    "to_registry": "To registry", "periods": "Periods", "current": "Current", "lastseen": "Last seen",
    "date": "Date", "owner": "Owner", "mx": "Mail server", "ns": "Name server", "last_resolved": "Last resolved",
    "times_reported": "Times", "comment": "Comment", "author": "Author", "adversary": "Adversary",
    "id": "ID", "uuid": "UUID", "spam_bot": "Spam bot", "dns": "DNS", "url_count": "URLs", "blacklists": "Blocklists",
    "tlsh": "TLSH", "ssdeep": "ssdeep", "imphash": "Imphash", "telfhash": "telfhash", "gimphash": "gimphash",
    "dhash_icon": "Icon dHash", "authentihash": "Authentihash", "vhash": "vhash",
    "rich_pe_header_hash": "Rich header hash", "jarm": "JARM", "ja3": "JA3", "ja4": "JA4",
}

_ACRONYMS = {"ip": "IP", "ips": "IPs", "asn": "ASN", "as": "AS", "url": "URL", "urls": "URLs", "dns": "DNS",
             "ns": "NS", "mx": "MX", "txt": "TXT", "ttl": "TTL", "id": "ID", "tls": "TLS", "ssl": "SSL",
             "cdn": "CDN", "cve": "CVE", "rpki": "RPKI", "ix": "IX", "ixp": "IXP", "http": "HTTP",
             "https": "HTTPS", "api": "API", "otx": "OTX", "ptr": "PTR", "irr": "IRR", "sbl": "SBL",
             "whois": "WHOIS", "rdap": "RDAP", "ipv4": "IPv4", "ipv6": "IPv6", "os": "OS", "isp": "ISP",
             "ioc": "IOC", "iocs": "IOCs", "kev": "KEV", "jarm": "JARM", "pdns": "pDNS", "rir": "RIR"}


# Providers whose calls cost the user money or scarce quota: the view says what this lookup spent.
_METERED: dict[str, tuple[str, str]] = {
    "censys": ("Censys credit", "Censys credits"),
    "shodan": ("Shodan search credit", "Shodan search credits"),
    "validin": ("Validin query", "Validin queries"),
    "securitytrails": ("SecurityTrails query", "SecurityTrails queries"),
}

DEFAULT_CAP = 10  # rows / values shown before "more" (console `full` and the PDF show all)


def label(key: str) -> str:
    """A field key as a human label: the shared vocabulary, else sentence case with acronyms."""
    key = str(key)
    if key in LABELS:
        return LABELS[key]
    words = [w for w in re.split(r"[_\s]+", key) if w]
    if not words:
        return key
    out = [_ACRONYMS.get(w.lower(), w.lower()) for w in words]
    first = out[0]
    if first == first.lower():
        out[0] = first[:1].upper() + first[1:]
    return " ".join(out)


def fmt_date(value: Any, with_time: bool = False) -> str:
    """ISO strings, 'YYYY-MM-DD HH:MM:SS' and epoch seconds/ms as YYYY-MM-DD (or with HH:MM)."""
    if value in (None, ""):
        return ""
    if isinstance(value, (int, float)) and not isinstance(value, bool):
        ts = float(value) / (1000 if value > 1e11 else 1)
        try:
            dt = datetime.fromtimestamp(ts, tz=timezone.utc)
        except (OverflowError, OSError, ValueError):
            return str(value)
        return dt.strftime("%Y-%m-%d %H:%M" if with_time else "%Y-%m-%d")
    text = str(value).strip()
    m = re.match(r"^(\d{4}-\d{2}-\d{2})(?:[T ](\d{2}:\d{2}))?", text)
    if not m:
        return text
    return f"{m.group(1)} {m.group(2)}" if with_time and m.group(2) else m.group(1)


def fmt_count(value: Any) -> str:
    try:
        return f"{int(value):,}"
    except (TypeError, ValueError):
        return str(value)


def yes_no(value: Any) -> str:
    return "Yes" if value else "No"


def asn_text(number: Any, name: Any = None) -> str:
    """AS64500 (Name): the core sections' style."""
    if number in (None, ""):
        return str(name or "")
    num = str(number).strip()
    num = num if num.upper().startswith("AS") else f"AS{num}"
    return f"{num} ({name})" if name else num


def plural(n: Any, one: str, many: str | None = None) -> str:
    try:
        count = int(n)
    except (TypeError, ValueError):
        return f"{n} {many or one + 's'}"
    return f"{count:,} {one if count == 1 else (many or one + 's')}"


def counted(mapping: Any, cap: int = 8) -> str:
    """{'name': 3, ...} as 'name ×3, ...'."""
    if not isinstance(mapping, dict):
        return ""
    parts = [f"{k} ×{v}" if isinstance(v, int) and v > 1 else str(k) for k, v in list(mapping.items())[:cap]]
    more = len(mapping) - cap
    return ", ".join(parts) + (f", +{more} more" if more > 0 else "")


_ASN_KEYS = {"asn", "origin", "as_number"}
_DATE_KEYS = re.compile(r"(^|_)(seen|date|created|updated|added|submitted|analysed|not_before|not_after|"
                        r"last_modified|lastseen|last_resolved|transferred|reported_at|last_online)$")


def cell(key: str, value: Any) -> str:
    """One table cell or value as display text."""
    if value is None or value == "" or value == []:
        return ""
    if isinstance(value, bool):
        return yes_no(value)
    if isinstance(value, (list, tuple, set)):
        return ", ".join(cell(key, v) for v in value if v not in (None, ""))
    if isinstance(value, dict):
        return ", ".join(f"{label(k)} {cell(k, v)}" for k, v in value.items() if v not in (None, "", []))
    if key == "time":
        return fmt_date(value, with_time=True)
    if key in _ASN_KEYS and re.fullmatch(r"\d+", str(value).strip()):
        return f"AS{str(value).strip()}"
    if _DATE_KEYS.search(key) or key in ("first_seen", "last_seen"):
        return fmt_date(value)
    return str(value)


class View:
    """Builds a view's items; empty values are skipped so views read straight."""

    def __init__(self) -> None:
        self.items: list[dict[str, Any]] = []

    def headline(self, text: str, tone: str | None = None) -> None:
        if text:
            self.items.insert(0, {"headline": True, "label": "Summary", "text": text, "tone": tone})

    def fact(self, name: str, value: Any, tone: str | None = None) -> None:
        text = value if isinstance(value, str) else cell("", value)
        if text not in (None, ""):
            self.items.append({"label": name, "text": text, "tone": tone})

    def values(self, name: str, values: Any, total: int | None = None) -> None:
        vals = [cell("", v) for v in (values or []) if v not in (None, "")] if isinstance(values, (list, tuple)) else []
        if vals:
            self.items.append({"label": name, "values": vals, "total": total if total and total > len(vals) else None})

    def table(self, name: str, rows: Any, columns: list[tuple[str, str]] | list[str],
              total: int | None = None) -> None:
        rows = [r for r in (rows or []) if isinstance(r, dict)] if isinstance(rows, list) else []
        if not rows:
            return
        cols = [(c, label(c)) if isinstance(c, str) else c for c in columns]
        present = [(k, h) for k, h in cols if any(r.get(k) not in (None, "", []) for r in rows)]
        if not present:
            return
        shown = [{k: cell(k, r.get(k)) for k, _ in present} | {"_row": r} for r in rows]
        self.items.append({"label": name, "columns": [k for k, _ in present], "headers": [h for _, h in present],
                           "rows": shown, "total": total if total and total > len(rows) else None})

    def link(self, name: str, url: Any) -> None:
        if isinstance(url, str) and url.startswith("https://"):
            self.items.append({"label": name, "url": url})

    def note(self, name: str, text: Any, tone: str = "muted") -> None:
        self.fact(name, text, tone)


def humanize_error(error: Any) -> str:
    text = str(error or "").strip()
    low = text.lower()
    if low.startswith("unsupported_target_type") or ("_requires_" in low and low.endswith("_target")):
        return "Not applicable to this target type"
    if low.startswith("missing_api_key"):
        return "No API key set" + (text[len("missing_api_key"):].replace("_", " ") if "(" in text else "")
    if low == "organization_id_required":
        return "Needs a Censys organization ID (paid plan)"
    if low == "not_found":
        return "Not found"
    if re.fullmatch(r"[a-z0-9]+(_[a-z0-9]+)+", low):  # an error code such as wayback_unavailable
        return label(low)
    return text


# ---------------------------------------------------------------- shared footer

def _footer(provider: str, payload: dict, v: View) -> None:
    """Failures of parts of the lookup, the cost of metered calls, and the provider's page (last)."""
    own_links = [i for i in v.items if "url" in i]
    v.items[:] = [i for i in v.items if "url" not in i]
    for key in sorted(payload):
        if key.endswith("_error") and key != "error" and payload.get(key):
            part = key[: -len("_error")].replace("partial_", "")
            name = "Failed" if part == provider else f"Failed: {label(part)}"
            v.note(name, str(payload[key]), "warn")
    if provider in _METERED:
        one, many = _METERED[provider]
        spent = _cost(provider, payload)
        if spent:
            v.note("Cost", f"{spent} {one if spent == 1 else many}")
    if own_links:
        v.items.extend(own_links)
        return
    url = next((payload.get(k) for k in ("link", "search_link", "permalink") if isinstance(payload.get(k), str)), None)
    v.link(f"Open in {display_name(provider)}", url)


def _cost(provider: str, p: dict) -> int:
    if provider == "censys":
        return int(p.get("calls_made") or 0)
    if provider == "shodan":
        return int(p.get("search_credits_used") or 0)
    if provider == "validin":
        if p.get("cached_at"):
            return 0
        return int(p.get("calls_made") or (1 + ("pivots" in p or "pivots_error" in p)))
    if provider == "securitytrails":
        if p.get("calls_made"):
            return int(p["calls_made"])
        return 1 + any(k in p for k in ("subdomain_count", "subdomains_error")) \
            + any(k in p for k in ("ip_history_count", "ip_history", "ip_history_error"))
    return 0


def display_name(provider: str) -> str:
    try:
        from stealthops.enrichment.manager import PROVIDER_SPECS
        spec = PROVIDER_SPECS.get(provider)
        if spec:
            return spec.short_name or spec.display_name
    except Exception:  # noqa: BLE001 - a name is never worth an error
        pass
    return provider


# ---------------------------------------------------------------- generic fallback

_FIRST_KEYS = ("listed", "classification", "verdict", "found")


def generic_view(provider: str, payload: dict) -> list[dict]:
    """Any provider without its own view: bookkeeping hidden, keys as labels, verdict-like first."""
    v = View()
    keys = [k for k in payload if not k.startswith("_") and k not in HIDDEN and not k.endswith("_error")]
    keys.sort(key=lambda k: (0 if k in _FIRST_KEYS else 1))
    for key in keys:
        value = payload[key]
        if value in (None, "", [], {}):
            continue
        if isinstance(value, list) and all(isinstance(x, dict) for x in value):
            cols: list[str] = []
            for row in value:
                for c in row:
                    if c not in cols and not str(c).startswith("_"):
                        cols.append(c)
            v.table(label(key), value, cols[:6])
        elif isinstance(value, list):
            v.values(label(key), value)
        else:
            v.fact(label(key), cell(key, value))
    _footer(provider, payload, v)
    return v.items


# ---------------------------------------------------------------- per-provider views

def _vt(p: dict) -> View:
    v = View()
    stats = p.get("last_analysis_stats") if isinstance(p.get("last_analysis_stats"), dict) else {}
    rep = p.get("reputation")
    if stats:
        mal, susp = int(stats.get("malicious") or 0), int(stats.get("suspicious") or 0)
        total = sum(int(x or 0) for x in stats.values() if isinstance(x, (int, float)))
        if mal or susp:
            text = f"{mal} of {total} engines flag it malicious" + (f", {susp} suspicious" if susp else "")
        else:
            text = f"No engine flags it ({total} engines)"
        if rep not in (None, 0):
            text += f" · reputation {rep}"
        tone = "bad" if mal or (isinstance(rep, int) and rep < 0) else ("warn" if susp else "good")
        v.headline(text, tone)
    votes = p.get("total_votes") if isinstance(p.get("total_votes"), dict) else {}
    if votes and (votes.get("malicious") or votes.get("harmless")):
        v.fact("Community votes", f"{votes.get('malicious', 0)} malicious, {votes.get('harmless', 0)} harmless",
               "warn" if (votes.get("malicious") or 0) > (votes.get("harmless") or 0) else None)
    if rep not in (None, 0) and not stats:
        v.fact("Reputation", str(rep), "bad" if rep < 0 else None)
    v.fact("Network owner", asn_text(None, p.get("as_owner")) if p.get("as_owner") else "")
    v.fact("Network", p.get("network"))
    v.fact("Country", p.get("country"))
    v.fact("WHOIS date", fmt_date(p.get("whois_date")))
    v.values("Tags", p.get("tags"))
    v.table("Engine detections", p.get("malicious_or_suspicious_findings"),
            [("engine", "Engine"), ("category", "Verdict"), ("result", "Detection")])
    kind = {"ip": "ip-address", "domain": "domain", "url": "url"}.get(str(p.get("target_type")))
    if kind and p.get("id"):
        v.link("Open in VirusTotal", f"https://www.virustotal.com/gui/{kind}/{quote(str(p['id']), safe='')}")
    return v


def _censys(p: dict) -> View:
    v = View()
    if str(p.get("target_type")) == "asn":
        v.headline(f"{plural(p.get('match_count') or 0, 'host')} in {asn_text(p.get('asn'))}")
        v.values("Hosts (sample)", p.get("sample_hosts"))
        v.values("Organizations", p.get("sample_orgs"))
        v.values("Countries", p.get("sample_countries"))
        return v
    if p.get("domain") and str(p.get("target_type")) != "ip":
        totals = {k: (p.get(k) or {}).get("total") for k in ("hosts", "web_properties", "certificates")
                  if isinstance(p.get(k), dict)}
        if totals:
            bits = []
            if "hosts" in totals:
                bits.append(plural(totals["hosts"] or 0, "host"))
            if "web_properties" in totals:
                bits.append(plural(totals["web_properties"] or 0, "web property", "web properties"))
            if "certificates" in totals:
                bits.append(plural(totals["certificates"] or 0, "certificate"))
            v.headline(", ".join(bits) + " for this name")
        for key, name, cols in (
                ("hosts", "Hosts", [("ip", "IP"), ("asn", "ASN"), ("country", "Country"), ("ports", "Ports"),
                                    ("matching_names", "Matching names")]),
                ("web_properties", "Web properties", [("hostname", "Hostname"), ("port", "Port"),
                                                      ("title", "Title"), ("status", "Status"),
                                                      ("software", "Software")]),
                ("certificates", "Certificates", [("names", "Names"), ("issuer", "Issuer"),
                                                  ("not_before", "Valid from"), ("not_after", "Valid until")])):
            block = p.get(key)
            if isinstance(block, dict):
                v.table(name, block.get("sample"), cols, total=block.get("total"))
        v.values("Subdomains", p.get("subdomains"))
        v.values("Other hostnames containing the name", p.get("other_hostnames"))
        return v
    vulns = p.get("vulnerabilities") if isinstance(p.get("vulnerabilities"), dict) else {}
    head = plural(p.get("service_count") or len(p.get("services") or []), "service")
    tone = None
    if vulns.get("count"):
        head += f", {plural(vulns['count'], 'vulnerability', 'vulnerabilities')} by version"
        tone = "warn"
        if vulns.get("kev"):
            head += f" ({vulns['kev']} on CISA KEV)"
            tone = "bad"
    v.headline(head, tone)
    v.fact("Reverse DNS", p.get("reverse_dns"))
    v.fact("Network", asn_text(p.get("asn"), p.get("autonomous_system") or p.get("organization")))
    v.fact("Prefix", p.get("bgp_prefix"))
    v.fact("Location", ", ".join(str(x) for x in (p.get("location_city"), p.get("location_country")) if x))
    v.fact("Hosting", p.get("hosting"))
    v.fact("Operating system", p.get("operating_system"))
    v.table("Services", p.get("services"), [("port", "Port"), ("protocol", "Protocol"), ("software", "Software"),
                                            ("title", "Title"), ("server", "Server"), ("kev", "CISA KEV")])
    v.table("Names resolving to this IP", p.get("forward_dns_names"),
            [("name", "Name"), ("record_type", "Type"), ("last_seen", "Last seen")])
    v.table("Top vulnerabilities", vulns.get("top"), [("id", "CVE"), ("port", "Port"), ("severity", "Severity"),
                                                       ("kev", "CISA KEV"), ("epss", "EPSS"), ("cvss", "CVSS")])
    if vulns.get("per_service_cap_hit"):
        v.note("Coverage", "Censys lists at most 50 vulnerabilities per service")
    return v


def _shodan(p: dict) -> View:
    v = View()
    tt = str(p.get("target_type"))
    facet = (lambda key: ", ".join(f"{x.get('value')} ({fmt_count(x.get('count'))})"
                                   for x in p.get(key) or [] if isinstance(x, dict)))
    if tt == "asn":
        v.headline(f"{plural(p.get('total_matches') or 0, 'service')} seen in {p.get('asn')}")
        v.fact("Top ports", facet("top_ports"))
        v.fact("Top organizations", facet("top_orgs"))
        v.fact("Top countries", facet("top_countries"))
        v.table("Hosts (sample)", p.get("sample_hosts"), ["ip", "port", "transport", "org", "country"])
        if p.get("asn"):
            v.link("Open in Shodan", f"https://www.shodan.io/search?query={quote('asn:' + str(p['asn']))}")
        return v
    if tt == "domain":
        if p.get("unique_hosts") is not None:
            head = f"{plural(p['unique_hosts'], 'host')} ({fmt_count(p.get('non_cdn_hosts') or 0)} not behind a CDN)"
            vuln = p.get("vulnerable_hosts") or 0
            if vuln:
                head += f", {plural(vuln, 'host')} with known vulnerabilities"
            v.headline(head, "warn" if vuln else None)
        elif p.get("hostname_matches") is not None:
            v.headline(f"{plural(p['hostname_matches'], 'banner')} under this hostname")
        rows = []
        for h in p.get("shodan_hosts") or []:
            if not isinstance(h, dict):
                continue
            rows.append({"ip": h.get("ip"), "cdn": h.get("cdn") or "",
                         "ports": ", ".join(str(x) for x in h.get("ports") or []) or
                         (f"{h['banners']} banners" if h.get("banners") else ""),
                         "org": h.get("org"), "country": h.get("country"),
                         "hostnames": ", ".join((h.get("hostnames") or [])[:3]),
                         "title": (h.get("titles") or [""])[0], "products": "/".join((h.get("products") or [])[:3]),
                         "cves": (f"{len(h['vulns'])}: " + ", ".join(h["vulns"][:3])) if h.get("vulns") else ""})
        v.table("Hosts (origin candidates first, CDN last)", rows,
                [("ip", "IP"), ("cdn", "CDN"), ("ports", "Ports"), ("org", "Organization"),
                 ("hostnames", "Hostnames"), ("title", "Title"), ("cves", "CVEs")],
                total=len(rows) + int(p.get("hosts_not_shown") or 0))
        v.values("Non-web services", p.get("notable_services"))
        v.values("Subdomains", p.get("subdomains"))
        v.fact("Top ports", facet("top_ports"))
        v.fact("Top organizations", facet("top_orgs"))
        v.fact("Top countries", facet("top_countries"))
        v.values("Serving its certificate under other names",
                 [h.get("ip") for h in p.get("cert_hosts") or [] if isinstance(h, dict)])
        v.values("Pivot searches (1 credit per page)", p.get("pivot_queries"))
        v.note("Not run", p.get("search_skipped"))
        domain = p.get("domain") or p.get("_target")
        if domain:
            v.link("Open in Shodan", f"https://www.shodan.io/domain/{quote(str(domain))}")
        return v
    vulns = int(p.get("vuln_count") or 0)
    head = plural(p.get("open_port_count") or len(p.get("ports") or []), "open port")
    if vulns:
        head += f", {plural(vulns, 'known vulnerability', 'known vulnerabilities')}"
    if p.get("sslbl_matches"):
        head += " · certificate on the abuse.ch SSL blocklist"
    v.headline(head, "bad" if p.get("sslbl_matches") else ("warn" if vulns else None))
    v.fact("Organization", p.get("org"))
    if p.get("isp") and p.get("isp") != p.get("org"):
        v.fact("ISP", p.get("isp"))
    v.fact("Country", p.get("country_name"))
    v.fact("Operating system", p.get("os"))
    v.fact("Last scanned", fmt_date(p.get("last_update")))
    v.values("Ports", p.get("ports"))
    v.values("Hostnames", p.get("hostnames"))
    v.values("Tags", p.get("tags"))
    v.values("Known vulnerabilities", p.get("vulns"))
    v.values("Services", p.get("service_preview"))
    v.table("Certificate on the abuse.ch SSL blocklist", p.get("sslbl_matches"),
            [("port", "Port"), ("sha1", "SHA-1"), ("reason", "Reason"), ("listed", "Listed")])
    if p.get("ip_str"):
        v.link("Open in Shodan", f"https://www.shodan.io/host/{p['ip_str']}")
    return v


def _spur_label(value: Any, cap: bool = False) -> str:
    text = str(value or "").replace("_", " ").lower()
    out = " ".join({"vpn": "VPN", "tor": "Tor", "ai": "AI"}.get(w, w) for w in text.split())
    return out[:1].upper() + out[1:] if cap else out


def _spur(p: dict) -> View:
    from stealthops import flags
    v = View()
    bits = []
    names = flags.spur_names(p)
    tunnels = [t for t in p.get("tunnels") or [] if isinstance(t, dict) and (t.get("type") or t.get("operator"))]
    for t in tunnels:
        bits.append(flags.spur_tunnel_text(t, names))
    if not tunnels and (p.get("tunnel_type") or p.get("tunnel_operator")):
        bits.append(flags.spur_tunnel_text({"type": p.get("tunnel_type"), "operator": p.get("tunnel_operator")},
                                           names))
    if p.get("client_proxies"):
        bits.append("proxy networks seen on it: " + ", ".join(flags._spur_name(x, names)
                                                                for x in p["client_proxies"]))
    if not bits:
        bits.append("No VPN, proxy or Tor seen")
    if p.get("infrastructure"):
        bits.append(_spur_label(p["infrastructure"]))
    v.headline("; ".join(dict.fromkeys(bits)), _flag_tone("spur", p))
    v.fact("Network", asn_text(p.get("as_number"), p.get("as_organization")))
    v.fact("WHOIS organization", p.get("whois_organization"))
    v.fact("Location", ", ".join(str(x) for x in (p.get("location_city"), p.get("location_state"),
                                                   p.get("location_country")) if x))
    v.values("Spur risk tags", [_spur_label(r) for r in p.get("risks") or []])
    v.values("Services (protocols)", p.get("services"))
    for t in tunnels:
        op = flags._spur_name(t.get("operator"), names) if t.get("operator") else "the VPN"
        if t.get("entries"):
            v.values(f"Entry IPs of {op}", t["entries"], t.get("entries_total"))
            v.note("Entry IPs", "Where users connect; their traffic leaves the internet at this IP, so this IP "
                                "is what logs show.")
        if t.get("exits"):
            v.values(f"Exit IPs of {op}", t["exits"], t.get("exits_total"))
            v.note("Exit IPs", "Users connect to this IP; their traffic leaves the internet at the exit IPs, "
                               "so logs show those, not this one.")
    v.fact("Clients seen", p.get("client_count"))
    v.fact("Client countries", p.get("client_countries"))
    v.values("Client types", [_spur_label(x) for x in p.get("client_types") or []])
    v.values("Client behaviours", [_spur_label(b, cap=True) for b in p.get("client_behaviors") or []])
    v.values("Proxy networks seen on this IP", [flags._spur_name(x, names) for x in p.get("client_proxies") or []])
    conc = p.get("client_concentration") if isinstance(p.get("client_concentration"), dict) else {}
    where = ", ".join(str(conc[k]) for k in ("city", "state", "country") if conc.get(k))
    if where:
        v.fact("Clients concentrated in", where + (f" (density {conc['density']})"
                                                   if conc.get("density") is not None else ""))
    v.fact("Client spread", p.get("client_spread"))
    profiles = [x for x in p.get("service_profiles") or [] if isinstance(x, dict)]
    if profiles:
        v.table("Service profiles (Spur)", [{
            "name": x.get("name") or x.get("tag"),
            "seen_as": x.get("seen_as"),
            "categories": ", ".join(_spur_label(c) for c in x.get("categories") or []),
            "traits": ", ".join(t for t, on in (("anonymous", x.get("isAnonymous")),
                                                 ("callback proxy", x.get("isCallbackProxy")),
                                                 ("no-log", x.get("isNoLog")),
                                                 ("enterprise", x.get("isEnterprise")),
                                                 ("inactive", x.get("isInactive")),
                                                 ("free tier", x.get("allowsFreeAccess")),
                                                 ("crypto payment", x.get("allowsCrypto"))) if on),
            "ips": x.get("distinctIPs"),
        } for x in profiles], [("name", "Service"), ("seen_as", "Seen as"), ("categories", "Categories"),
                               ("traits", "Traits"), ("ips", "IPs Spur tracks")])
        if any(x.get("isCallbackProxy") for x in profiles):
            v.note("Service profiles", "From Spur's tag metadata; callback proxies run on end-user devices "
                                       "(often without the owner knowing), so the IP's owner is rarely the actor.")
        else:
            v.note("Service profiles", "From Spur's tag metadata.")
    v.fact("Data date", p.get("data_date"))
    if p.get("ip"):
        v.link("Open in Spur", f"https://spur.us/context/{p['ip']}")
    return v


def _abuseipdb(p: dict) -> View:
    v = View()
    score = int(p.get("abuse_confidence_score") or 0)
    head = f"{score}% abuse confidence"
    if p.get("total_reports"):
        head += f" · {plural(p['total_reports'], 'report')}"
        if p.get("distinct_reporters"):
            head += f" from {plural(p['distinct_reporters'], 'reporter')}"
        if p.get("last_reported_at"):
            head += f" · last {fmt_date(p['last_reported_at'])}"
    else:
        head += " · no reports"
    v.headline(head, _flag_tone("abuseipdb", p))
    v.fact("ISP", p.get("isp"))
    v.fact("Usage type", p.get("usage_type"))
    v.fact("Domain", p.get("domain"))
    v.fact("Country", p.get("country_code"))
    v.values("Hostnames", p.get("hostnames"))
    if p.get("is_whitelisted"):
        v.fact("Allow-listed", "Yes (AbuseIPDB marks it as a known good address)", "good")
    if p.get("is_tor"):
        v.fact("Tor exit", "Yes: reports may be about Tor users", "warn")
    if p.get("category_counts"):
        basis = f" (newest {p['reports_returned']} reports)" if p.get("reports_returned") else ""
        v.fact("Report categories" + basis, counted(p["category_counts"], cap=12))
    if p.get("reporter_countries"):
        v.fact("Reporter countries", counted(p["reporter_countries"]))
    comments = []
    for r in p.get("report_comments") or []:
        if isinstance(r, dict) and r.get("comment"):
            times = r.get("times_reported") or 1
            comments.append(f"{fmt_date(r.get('last_reported_at'))}{f' (×{times})' if times > 1 else ''}: "
                            f"{r['comment']}")
    v.values("Report comments (reporter-written, unverified; most reported first)", comments)
    if p.get("ip_address"):
        v.link("Open in AbuseIPDB", f"https://www.abuseipdb.com/check/{p['ip_address']}")
    return v


def _otx(p: dict) -> View:
    v = View()
    count = p.get("pulse_count_display") or p.get("pulse_count") or 0
    head = "No pulses" if str(count) in ("0", "") else (f"{count} pulses" if str(count) != "1" else "1 pulse")
    if str(count) not in ("0", ""):
        head += f" ({p.get('curated_pulse_count', 0)} curated, {p.get('aggregator_pulse_count', 0)} from aggregators)"
    v.headline(head, _flag_tone("otx", p))
    v.note("Note", p.get("pulse_note"))
    v.values("Malware families", p.get("related_malware_families"))
    v.values("Adversaries", p.get("related_adversaries"))
    if p.get("pulse_authors"):
        v.fact("Pulse authors", counted(p["pulse_authors"]))
    if p.get("reputation") not in (None, 0):
        v.fact("Reputation", p.get("reputation"))
    v.values("OTX validation", p.get("validation"))
    v.fact("False-positive reports", p.get("false_positive_reports"))
    loc = ", ".join(str(x) for x in (p.get("otx_city"), p.get("otx_country_name")) if x)
    v.fact("OTX location", loc)
    v.fact("OTX network", p.get("otx_asn"))
    rows = []
    for pulse in p.get("pulses") or []:
        if not isinstance(pulse, dict):
            continue
        copies = pulse.get("copies") or 1
        rows.append({"created": pulse.get("created"),
                     "name": f"{pulse.get('name')}" + (f" ×{copies}" if copies > 1 else ""),
                     "author": pulse.get("author"), "malware": ", ".join((pulse.get("malware_families") or [])[:3]),
                     "adversary": pulse.get("adversary"), "kind": "aggregator" if pulse.get("aggregator") else "",
                     "link": pulse.get("link")})
    v.table("Pulses (curated first)", rows, [("created", "Created"), ("name", "Pulse"), ("author", "Author"),
                                             ("malware", "Malware"), ("adversary", "Adversary"),
                                             ("kind", "Source"), ("link", "Link")])
    if p.get("pulse_count_capped"):
        v.note("Coverage", "OTX returns at most 50 pulses"
               + (f"; a pulse search finds about {fmt_count(p['pulse_search_hits'])}"
                  if p.get("pulse_search_hits") is not None else ""))
    samples = [r for r in p.get("malware_samples") or [] if isinstance(r, dict)]
    if samples:
        rows = [{"seen": r.get("seen"), "sha256": r.get("sha256"),
                 "labels": ", ".join(dict.fromkeys(str(x) for x in (r.get("detections") or {}).values()))[:120]}
                for r in samples]
        more = str(p.get("malware_sample_count") or "").endswith("+")
        v.table("Files seen contacting it" + (" (newest; OTX has more)" if more else ""), rows,
                [("seen", "Seen"), ("sha256", "SHA-256"), ("labels", "AV labels")])
        v.note("Note", p.get("malware_note"))
    return v


def _greynoise(p: dict) -> View:
    v = View()
    if str(p.get("target_type")) == "asn":
        v.headline(f"{plural(p.get('total') or 0, 'scanning IP')} seen in this network",
                   _flag_tone("greynoise", p))
        for key in ("classifications", "actors", "tags", "countries", "organizations", "operating_systems"):
            v.values(label(key), p.get(key))
        return v
    cls = str(p.get("classification") or "").lower()
    if p.get("riot"):
        head = "Common business service" + (f": {p['name']}" if p.get("name") else "")
    elif p.get("noise"):
        head = f"Scanning the internet ({cls or 'unclassified'})" + (f": {p['name']}" if p.get("name") else "")
    elif p.get("observed") is False or not cls:
        head = "Not seen scanning the internet"
    else:
        head = cls
    v.headline(head, _flag_tone("greynoise", p))
    if cls:
        v.fact("Classification", cls, "bad" if cls == "malicious" else None)
    v.fact("Actor", p.get("name"))
    v.fact("Last seen", fmt_date(p.get("last_seen")))
    if p.get("ip"):
        v.link("Open in GreyNoise", f"https://viz.greynoise.io/ip/{p['ip']}")
    return v


def _dnsdumpster(p: dict) -> View:
    v = View()
    counts = [f"{fmt_count(p[k])} {t}" for k, t in (("a_count", "A"), ("ns_count", "NS"), ("mx_count", "MX"),
                                                    ("cname_count", "CNAME"), ("txt_count", "TXT")) if p.get(k)]
    v.headline(", ".join(counts) + " records" if counts else "No records")
    for key, name in (("a_hosts", "Hosts"), ("ns_hosts", "Name servers"), ("mx_hosts", "Mail servers"),
                      ("resolved_ips", "IPs"), ("txt_records", "TXT records")):
        value = p.get(key)
        if isinstance(value, list) and value and isinstance(value[0], dict):
            v.table(name, value, ["host", "ip", "asn", "asn_name", "country"])
        else:
            v.values(name, value)
    if p.get("api_record_limit_hit"):
        v.note("Coverage", p.get("limit_note") or "DNSDumpster's record limit was reached; more exist")
    return v


_PDNS_COLS = [("rrname", "Name"), ("rrtype", "Type"), ("rdata_text", "Value"), ("hosting", "Hosting"),
              ("count", "Times seen"), ("first_seen", "First seen"), ("last_seen", "Last seen"),
              ("bailiwick", "Answered by zone")]
_PDNS_SCOPES = {"name": "this name's own records", "subdomains": "names under it",
                "both": "this name's own records and names under it"}


def _pdns_rows(rows: Any) -> list[dict]:
    """Rows with a Hosting cell for A/AAAA values in CDN or shared-platform space."""
    out = []
    for row in rows if isinstance(rows, list) else []:
        if not isinstance(row, dict):
            continue
        row = dict(row)
        if str(row.get("rrtype") or "").upper() in ("A", "AAAA") and not row.get("hosting"):
            try:
                from stealthops import noise
                tags = list(dict.fromkeys(t for t in (noise.cdn_for_ip(str(v)) for v in row.get("rdata") or []) if t))
            except Exception:
                tags = []
            if tags:
                row["hosting"] = "; ".join(re.sub(r"\s*\((?:published ranges?|by AS number)\)", "", t) for t in tags)
        out.append(row)
    return out


def _dnsdb(p: dict) -> View:
    v = View()
    if str(p.get("target_type")) == "ip":
        v.headline(f"{plural(p.get('rrname_count') or 0, 'name')} pointed at this IP")
        v.table("Names", p.get("rdata_records"), _PDNS_COLS)
        if not p.get("rdata_records"):
            v.values("Names", p.get("rrnames"))
    else:
        name = str(p.get("domain") or p.get("_target") or "")
        scope = str(p.get("scope") or "both")
        head = plural(p.get("rrset_count") or 0, "record set") if scope != "subdomains" else ""
        sub_rows = p.get("subdomain_rrsets") if isinstance(p.get("subdomain_rrsets"), list) else []
        if p.get("subdomain_count") is not None:
            names = p.get("subdomain_count") or 0
            part = f"{plural(names, 'name')} under it"
            if sub_rows:
                part += f" ({plural(len(sub_rows), 'history row')})"
            head = f"{head}, {part}" if head else part
        v.headline(head)
        v.fact("Scope", f"{_PDNS_SCOPES.get(scope, scope)}" + (f" — queried {name}" if name else ""))
        try:
            from stealthops import psl
            info = psl.analyze(name) if name else None
            apex = (info.private_registrable or info.icann_registrable) if info else None
        except Exception:
            apex = None
        if apex and apex != name.lower().rstrip("."):
            v.note("Apex", f"{name} is a host under {apex}; look up {apex} for the domain's own records and "
                           "its other subdomains")
        v.table(f"Records of {name}" if name else "Record history", _pdns_rows(p.get("rrsets")), _PDNS_COLS)
        if p.get("rrset_limit_hit") or p.get("rrsets_not_returned"):
            v.note("Coverage", f"{fmt_count(p.get('rrsets_not_returned') or 0)} more record sets past the limit "
                               f"of {p.get('rrset_limit') or '?'}")
        if p.get("fetch_limit_hit"):
            v.note("Coverage", f"DNSDB returned its row limit ({fmt_count(p['fetch_limit_hit'])}); older rows exist")
        hit = p.get("typed_limit_hit") if isinstance(p.get("typed_limit_hit"), dict) else None
        if hit:
            v.note("Coverage", f"The {', '.join(hit.get('types') or [])} query returned DNSDB's row limit "
                               f"({fmt_count(hit.get('limit'))}); older rows of that type exist")
        types = sorted({str(r.get("rrtype") or "").upper() for r in sub_rows if isinstance(r, dict)} - {""})
        sub_label = "Record history of names under it" + (f" ({', '.join(types)})" if types else "")
        v.table(sub_label, _pdns_rows(sub_rows), _PDNS_COLS)
        v.values("Names under it", p.get("subdomains"), total=p.get("subdomain_count"))
        if p.get("subdomain_limit_hit"):
            v.note("Coverage", f"DNSDB's row limit for names under it ({p.get('subdomain_limit') or '?'} per "
                               "query) was reached: more exist")
        elif p.get("subdomain_limit"):
            v.note("Coverage", f"complete for names under it (under the {p['subdomain_limit']}-row limit)")
        if any(r.get("hosting") for r in _pdns_rows((p.get("rrsets") or []) + sub_rows)):
            v.note("Hosting", "values in CDN or shared-platform space: other names on the same IP are "
                              "co-hosted customers, not a link")
        if any(isinstance(r, dict) and r.get("bailiwick") for r in (p.get("rrsets") or []) + sub_rows):
            v.note("Answered by zone", "the zone that served the answer (DNSDB's bailiwick): the same NS set "
                                       "can appear twice, once from the parent zone's delegation and once "
                                       "from the zone itself")
    v.note("Note", p.get("folded_note"))
    return v


def _urlscan(p: dict) -> View:
    v = View()
    total = p.get("total_available")
    count = p.get("result_count") or 0
    v.headline(f"{plural(total if total is not None else count, 'scan')}" +
               (f" ({count} shown)" if total and total > count else ""))
    v.table("Recent scans", p.get("recent_scans"), [("time", "Scanned"), ("url", "Page"), ("country", "Country"),
                                                     ("ip", "IP"), ("result_url", "Report")])
    v.fact("New scan submitted", p.get("submitted_result") or p.get("submitted_uuid"))
    if p.get("query"):
        v.link("Open in urlscan.io", f"https://urlscan.io/search/#{quote(str(p['query']), safe='')}")
    return v


def _securitytrails(p: dict) -> View:
    v = View()
    v.headline(f"{plural(p.get('subdomain_count') or 0, 'subdomain')}"
               + (f", {plural(p['ip_history_count'], 'past address', 'past addresses')}" if p.get("ip_history_count")
                  else ""))

    def names(key: str, fn: Callable[[Any], str]) -> list[str]:
        return [x for x in (fn(i) for i in p.get(key) or []) if x]

    def pick(*fields: str) -> Callable[[Any], str]:
        return lambda i: str(next((i.get(f) for f in fields if i.get(f)), "") if isinstance(i, dict) else i or "")
    v.values("A records", names("current_a_records", pick()))
    v.values("Name servers", names("current_ns_records", pick("nameserver", "hostname")))
    v.values("Mail servers", names("current_mx_records", lambda i: (f"{i.get('priority')} " if isinstance(i, dict)
                                                                     and i.get("priority") is not None else "")
                                   + pick("hostname", "exchange")(i)))
    v.values("TXT records", names("current_txt_records", pick("value")))
    v.values("Subdomains", p.get("subdomains"))
    v.values("Address history", p.get("ip_history"))
    if p.get("domain"):
        v.link("Open in SecurityTrails", f"https://securitytrails.com/domain/{p['domain']}/dns")
    return v


def _viewdns(p: dict) -> View:
    v = View()
    listed = p.get("spam_db_listed")
    hits = p.get("spam_db_hits") or []
    if listed:
        v.headline(f"Listed on {plural(len(hits) or 1, 'spam blocklist')}", "bad")
    elif p.get("reverseip_domain_count") is not None:
        v.headline(f"{plural(p['reverseip_domain_count'], 'domain')} on this IP")
    elif p.get("registrar_name"):
        v.headline(f"Registered at {p['registrar_name']}" + (f" on {fmt_date(p['created_date'])}"
                                                            if p.get("created_date") else ""))
    reg = p.get("registrar_name")
    if reg and p.get("registrar_iana_id"):
        reg = f"{reg} (IANA {p['registrar_iana_id']})"
    v.fact("Registrar", reg)
    for key, name in (("created_date", "Created"), ("updated_date", "Updated"), ("expires_date", "Expires")):
        v.fact(name, fmt_date(p.get(key)))
    v.values("Status", p.get("domain_status"))
    v.values("Name servers (WHOIS)", p.get("whois_name_servers"))
    who = ", ".join(str(x) for x in (p.get("registrant_name"), p.get("registrant_organization"),
                                     p.get("registrant_email")) if x)
    v.fact("Registrant", who)
    v.fact("Location", ", ".join(str(x) for x in (p.get("city"), p.get("region_name"), p.get("country_name")) if x))
    v.fact("Abuse contact", p.get("abuse_email"))
    v.values("Abuse contacts", p.get("abuse_contacts"))
    if p.get("spam_db_checked") and not listed:
        v.fact("Spam blocklists", f"Not listed ({p['spam_db_checked']} checked)"
               if isinstance(p["spam_db_checked"], int) else "Not listed", "good")
    v.table("Spam blocklists listing it", hits, [("name", "Blocklist"), ("result", "Result")])
    v.table("Domains on this IP", p.get("reverseip_domains"), [("domain", "Domain"), ("last_seen", "Last seen")],
            total=p.get("reverseip_domain_count"))
    v.table("Address history", p.get("ip_history"), [("ip", "IP"), ("date", "Date"), ("lastseen", "Last seen"),
                                                     ("owner", "Owner")])
    subs = p.get("subdomains")
    if isinstance(subs, list) and subs and isinstance(subs[0], dict):
        v.table("Subdomains", subs, [("name", "Name"), ("subdomain", "Name"), ("ip", "IP")],
                total=p.get("subdomain_count"))
    else:
        v.values("Subdomains", subs, total=p.get("subdomain_count"))
    v.table("Domains sharing the mail server", p.get("reverse_mx_domains"), ["mx", "domain", "last_resolved"])
    v.table("Domains sharing the name server", p.get("reverse_ns_domains"), ["ns", "domain", "last_resolved"])
    v.table("Domains with the same registrant", p.get("reverse_whois_domains"), ["domain", "last_resolved"])
    v.values("Reverse DNS", p.get("reverse_dns_hostnames"))
    for key, more in (("subdomains_more", "subdomains"), ("reverseip_more", "domains on this IP")):
        if p.get(key):
            v.note("Coverage", f"More {more} exist than one page returns")
    if p.get("pivot_lookups_skipped"):
        v.note("Not run", "reverse MX / NS / WHOIS lookups (VIEWDNS_ENABLE_PIVOTS=1 runs them)")
    if str(p.get("target_type")) == "ip":
        ip = p.get("ip") or p.get("_target")
        if ip:
            v.link("Open in ViewDNS", f"https://viewdns.info/reverseip/?host={quote(str(ip))}&t=1")
    else:
        domain = p.get("domain") or p.get("domain_name") or p.get("_target")
        if domain:
            v.link("Open in ViewDNS", f"https://viewdns.info/whois/?domain={quote(str(domain))}")
    return v


def _spamhaus(p: dict) -> View:
    v = View()
    name = p.get("list") or "Spamhaus DROP"
    v.headline(f"Listed on {name}" if p.get("listed") else f"Not on {name}", "bad" if p.get("listed") else "good")
    if p.get("asn"):
        v.fact("Network", asn_text(p.get("asn"), p.get("as_name")))
    v.fact("Domain", p.get("domain"))
    v.fact("Country", p.get("country_code"))
    v.fact("Registry", p.get("rir"))
    v.table("Matching ranges", p.get("drop_matches"), [("cidr", "Range"), ("sblid", "SBL ID"), ("rir", "Registry")])
    v.note("Note", p.get("drop_note"))
    if p.get("entries_checked"):
        v.note("Coverage", f"{fmt_count(p['entries_checked'])} list entries checked")
    if str(p.get("target_type")) == "ip" and (p.get("ip") or p.get("_target")):
        v.link("Open in Spamhaus", f"https://check.spamhaus.org/results/?query={quote(str(p.get('ip') or p['_target']))}")
    return v


def _former_holder(v: View, hints: Any) -> None:
    """RIPE database leads for an ASN with no holder (deleted aut-num): as-sets and peers."""
    if not isinstance(hints, dict):
        return
    if hints.get("aut_num_note"):
        v.fact("Aut-num object", hints["aut_num_note"], "warn")
    rows = []
    for item in hints.get("as_sets") or []:
        windows = ", ".join(f"{w.get('from') or '?'} to {w.get('to') or ('now' if w.get('still_listed') else '?')}"
                            for w in item.get("member_windows") or [])
        rows.append({"as_set": item.get("as_set"), "mnt_by": ", ".join(item.get("mnt_by") or []),
                     "admin_c": ", ".join(item.get("admin_c") or []), "org": ", ".join(item.get("org") or []),
                     "member": windows or item.get("error") or "",
                     "found_via": item.get("found_via") or "lists the ASN now (search)"})
    v.table("as-sets that listed it (RIPE database)", rows,
            [("as_set", "as-set"), ("member", "Member"), ("mnt_by", "Maintainer"), ("admin_c", "Admin-c"),
             ("org", "Org")] + ([("found_via", "Found")] if any(i.get("found_via") for i in hints.get("as_sets") or [])
                                else []))
    leads = [dict(r, reached=f"{r.get('as_sets_reached', 0)} as-sets, {r.get('as_sets_listing_it', 0)} listing it")
             for r in hints.get("leads_checked") or []]
    v.table("Leads followed (the search sees current objects only)", leads,
            [("lead", "Lead"), ("kind", "Kind"), ("basis", "From"), ("reached", "Result")])
    if leads:
        v.fact("Lead note", hints.get("lead_note"))
    v.table("Networks whose routing policy names it", [dict(r, policy_text="; ".join(r.get("policy") or []))
                                                       for r in hints.get("peers") or []],
            [("aut_num", "Aut-num"), ("as_name", "Name"), ("policy_text", "Policy")])
    if rows or hints.get("peers"):
        v.fact("Note", hints.get("note"))
    for key in ("as_sets_error", "peers_error", "aut_num_error"):
        if hints.get(key):
            v.fact("Failed: RIPE database", str(hints[key]), "warn")


def _ripestat(p: dict) -> View:
    v = View()
    if p.get("target_type") == "ip":
        origins = p.get("current_origins") or []
        if p.get("announced_prefix") and origins:
            holders = p.get("current_origin_holders") or []
            who = ", ".join(asn_text(o, (holders[i] if i < len(holders) else None))
                            for i, o in enumerate(origins))
            v.headline(f"Announced as {p['announced_prefix']} by {who}")
        elif p.get("announced") is False or not p.get("announced_prefix"):
            v.headline("Not announced in BGP", "warn")
        v.fact("Registrant", p.get("registrant"))
        geo = ", ".join(str(x) for x in (p.get("geolite_city"), p.get("geolite_country")) if x)
        v.fact("Location (GeoLite)", geo)
        if p.get("country_disagreement"):
            v.fact("Country disagreement", p["country_disagreement"], "warn")
        v.fact("Geofeed", p.get("geofeed_url"))
        v.values("Registry", [str(a).upper() for a in p.get("authorities") or []])
        if p.get("possible_leased_space"):
            note = str(p.get("leasing_note") or "Yes").replace("origin_history", "the origin history") \
                .replace("route_objects", "the route objects")
            v.fact("Possibly leased space", note, "warn")
        v.values("Leasing signals", p.get("leasing_signals"))
        v.values("Abuse contacts", p.get("abuse_contacts"))
        v.table("Registered networks (most specific first)", p.get("networks"),
                ["range", "name", "org", "status", "country", "created", "source"])
        v.table("Route objects", p.get("route_objects"), ["route", "origin", "maintainer", "source", "created"])
        origin_rows = [dict(r, holder_seen=r.get("origin_holder") or "; ".join(r.get("origin_holder_hints") or []))
                       for r in p.get("origin_history") or [] if isinstance(r, dict)]
        columns = [("origin", "Origin AS"), ("prefix", "Prefix"), ("first_seen", "First seen"),
                   ("last_seen", "Last seen"), ("current", "Current")]
        if any(r.get("holder_seen") for r in origin_rows):
            columns.insert(1, ("holder_seen", "Holder (or as-set hint)"))
        v.table("Origin history", origin_rows, columns)
        if p.get("rpki_invalid"):
            v.fact("RPKI", p.get("rpki_note") or "Invalid", "warn")
        v.table("RPKI", p.get("rpki"), ["origin", "prefix", "status"])
        v.table("Transfers", p.get("transfers"), ["transferred", "resource", "from_holder", "to_holder",
                                                  "from_registry", "to_registry"])
        hist = p.get("registration_history") or {}
        if hist:
            v.fact("Registration history", f"{hist.get('object')}: {hist.get('versions_kept')} versions, "
                   f"{fmt_date(hist.get('first_version_at'))} to {fmt_date(hist.get('last_changed_at'))}")
            for field in hist.get("changed_fields") or []:
                v.fact(f"Changed: {label(field).lower()}", f"{(hist.get('earliest') or {}).get(field, '-')} → "
                       f"{(hist.get('current') or {}).get(field, '-')}")
        resource = p.get("ip")
    else:
        head = asn_text(p.get("asn"), p.get("holder"))
        if p.get("announced_prefix_count") is not None:
            head += f" · {plural(p['announced_prefix_count'], 'announced prefix', 'announced prefixes')}"
        v.headline(head, _flag_tone("ripestat", p))
        v.fact("Country", p.get("country"))
        v.fact("Registry", p.get("rir"))
        _former_holder(v, p.get("former_holder_hints"))
        if p.get("is_announced") is not None:
            v.fact("Announced", yes_no(p["is_announced"]), None if p["is_announced"] else "warn")
        v.fact("Upstreams seen", p.get("observed_upstreams"))
        if isinstance(p.get("neighbour_counts"), dict):
            v.fact("Neighbours", cell("", p["neighbour_counts"]))
        v.values("Abuse contacts", p.get("abuse_contacts"))
        v.table("Announced prefixes", p.get("announced_prefixes"), ["prefix", "first_seen", "last_seen"])
        v.table("Upstream networks", p.get("upstream_neighbours"), [("asn", "ASN"), ("power", "Power"),
                                                                    ("v4_peers", "IPv4 peers"),
                                                                    ("v6_peers", "IPv6 peers")])
        v.table("Downstream networks", p.get("downstream_neighbours"), [("asn", "ASN"), ("power", "Power"),
                                                                        ("v4_peers", "IPv4 peers"),
                                                                        ("v6_peers", "IPv6 peers")])
        v.table("Transfers", p.get("transfers"), ["transferred", "resource", "from_holder", "to_holder",
                                                  "from_registry", "to_registry"])
        resource = f"AS{p['asn']}" if p.get("asn") else None
    if resource:
        v.link("Open in RIPEstat", f"https://stat.ripe.net/{resource}")
    return v


def _wayback(p: dict) -> View:
    v = View()
    if p.get("first_seen"):
        head = f"Archived {fmt_date(p['first_seen'])} to {fmt_date(p.get('last_seen'))}"
        if p.get("archive_months") is not None:
            head += f" ({plural(p['archive_months'], 'month')} with captures)"
        v.headline(head)
    elif not p.get("error"):
        v.headline("No captures in the Wayback Machine")
    v.note("Note", p.get("note"))
    status = p.get("status_codes")
    if isinstance(status, dict) and status:
        v.fact("HTTP status of captures", ", ".join(f"{c} ×{n}" for c, n in sorted(status.items())))
    if p.get("unique_urls") is not None:
        v.fact("Archived URLs", fmt_count(p["unique_urls"]) + (" (limit reached, more exist)"
                                                                if p.get("url_cap_hit") else ""))
    v.values("Notable subdomains", p.get("notable_subdomains"))
    v.values("Notable paths", p.get("notable_paths"))
    v.values("Subdomains", p.get("subdomains"))
    v.table("URLs", p.get("urls"), [("first_seen", "First capture"), ("status", "Status"),
                                    ("mimetype", "Type"), ("url", "URL")])
    if p.get("url_list_note"):
        v.note("Archived URLs", "Not fetched with lookups (Wayback takes 25-60 s): console 'wb urls "
               f"{p.get('domain') or '<domain>'}', MCP wayback_urls")
    if p.get("domain"):
        v.link("Open in the Wayback Machine", f"https://web.archive.org/web/*/{p['domain']}/*")
    return v


def _validin(p: dict) -> View:
    v = View()
    counts = p.get("record_counts") or {}
    head = ", ".join(f"{fmt_count(n)} {t}" for t, n in sorted(counts.items())) + " records" if counts else ""
    if p.get("first_seen"):
        head += f" · {fmt_date(p['first_seen'])} to {fmt_date(p.get('last_seen'))}"
    v.headline(head.strip(" ·") or "No records")
    v.fact("Distinct domains", p.get("unique_domains"))
    cols = [("type", "Type"), ("value", "Value"), ("first_seen", "First seen"), ("last_seen", "Last seen")]
    v.table("History", p.get("history"), cols)
    v.table("Domains resolving here", p.get("resolved_domains"), cols)
    v.table("Name server for", p.get("nameserver_for"), cols[1:])
    v.table("Pivots", p.get("pivots"), cols)
    if p.get("limited"):
        v.note("Coverage", "Cut at Validin's result limit (VALIDIN_LIMIT; 250 on Community)")
    if p.get("cached_at"):
        v.note("Cached", f"Validin answer from {fmt_date(p['cached_at'], True)}; no quota used")
    return v


def _torproject(p: dict) -> View:
    v = View()
    if p.get("tor_exit"):
        v.headline("Tor exit relay: traffic from this IP comes from Tor users, not the operator", "warn")
    elif p.get("tor_relay"):
        v.headline("Tor relay (not an exit)", "warn")
    else:
        v.headline("Not a Tor exit or relay in the last week (ExoneraTor answers for older dates)", "good")
    rows = []
    for r in p.get("relays") or []:
        if isinstance(r, dict):
            rows.append({**r, "network": asn_text(r.get("as"), r.get("as_name")) if r.get("as") else r.get("as_name"),
                         "country": str(r.get("country") or "").upper()})
    v.table("Relays", rows, [("nickname", "Nickname"), ("flags", "Flags"), ("network", "Network"),
                             ("country", "Country"), ("first_seen", "First seen"), ("last_seen", "Last seen"),
                             ("contact", "Contact"), ("link", "Link")])
    ip = p.get("ip") or p.get("_target")
    if ip:
        v.link("Open in Tor Metrics", f"https://metrics.torproject.org/rs.html#search/{quote(str(ip))}")
    return v


def _ipinfo(p: dict) -> View:
    v = View()
    loc = ", ".join(str(x) for x in (p.get("city"), p.get("region"), p.get("country")) if x)
    v.headline(" · ".join(x for x in (str(p.get("org") or ""), loc) if x))
    v.fact("Hostname", p.get("hostname"))
    v.fact("Network", asn_text(p.get("asn"), p.get("org_name")) if p.get("asn") else p.get("org"))
    v.fact("Location", loc)
    v.fact("Coordinates", p.get("loc"))
    v.fact("Time zone", p.get("timezone"))
    if p.get("ip"):
        v.link("Open in ipinfo", f"https://ipinfo.io/{p['ip']}")
    return v


def _abusech(p: dict) -> View:
    v = View()
    bits = []
    if p.get("threatfox_ioc_count"):
        bits.append(f"{plural(p['threatfox_ioc_count'], 'ThreatFox IOC')}")
    host = p.get("urlhaus_host") if isinstance(p.get("urlhaus_host"), dict) else {}
    if host.get("url_count"):
        online = p.get("urlhaus_online_urls") or 0
        bits.append(f"{plural(host['url_count'], 'URLhaus URL')}" + (f" ({online} online)" if online else ""))
    uh_url = p.get("urlhaus_url") if isinstance(p.get("urlhaus_url"), dict) else {}
    if uh_url:
        bits.append(f"on URLhaus ({uh_url.get('status') or 'listed'})")
    if p.get("feodo_listed"):
        bits.append("Feodo Tracker botnet C2")
    if bits:
        v.headline("Listed: " + ", ".join(bits), _flag_tone("abusech", p) or "bad")
    else:
        checked = ["ThreatFox", "URLhaus"] + (["Feodo Tracker"] if "feodo_listed" in p else [])
        v.headline("Not on " + ", ".join(checked[:-1]) + " or " + checked[-1], "good")
    v.values("Malware families", p.get("malware_families"))
    feodo = p.get("feodo") if isinstance(p.get("feodo"), dict) else {}
    if feodo:
        v.fact("Feodo Tracker", ", ".join(x for x in (
            str(feodo.get("malware") or ""), f"port {feodo['port']}" if feodo.get("port") else "",
            str(feodo.get("status") or ""), f"first seen {fmt_date(feodo.get('first_seen'))}"
            if feodo.get("first_seen") else "", f"last online {fmt_date(feodo.get('last_online'))}"
            if feodo.get("last_online") else "") if x), "bad")
    if host:
        v.fact("URLhaus host", ", ".join(x for x in (
            f"first seen {fmt_date(host.get('first_seen'))}" if host.get("first_seen") else "",
            cell("blacklists", host.get("blacklists")) if host.get("blacklists") else "") if x))
    if uh_url:
        v.fact("URLhaus URL", ", ".join(str(x) for x in (uh_url.get("status"), uh_url.get("threat"),
                                                         fmt_date(uh_url.get("date_added") or uh_url.get("added")))
                                        if x), "bad" if uh_url.get("status") == "online" else "warn")
    v.table("ThreatFox IOCs", p.get("threatfox_iocs"),
            ["first_seen", "ioc", "threat_type", "malware", "confidence", "link"])
    v.table("URLhaus URLs", p.get("urlhaus_urls"), ["added", "status", "threat", "url", "link"],
            total=host.get("url_count"))
    v.table("Files served (URLhaus)", p.get("urlhaus_payloads"), ["first_seen", "file_type", "signature", "sha256"])
    target = p.get("_target")
    if feodo and target:
        v.link("Open in Feodo Tracker", f"https://feodotracker.abuse.ch/browse/host/{quote(target)}/")
    if host.get("link") or uh_url.get("link"):
        v.link("Open in URLhaus", host.get("link") or uh_url.get("link"))
    if target and not (feodo or host.get("link") or uh_url.get("link")):
        v.link("Open in ThreatFox", f"https://threatfox.abuse.ch/browse.php?search={quote('ioc:' + target, safe='')}")
    return v


def _peeringdb(p: dict) -> View:
    v = View()
    if not p.get("found"):
        v.headline(p.get("note") or "Not registered in PeeringDB")
        return v
    head = " · ".join(x for x in (str(p.get("name") or ""), "/".join(p.get("network_types") or []),
                                  f"{plural(p.get('ix_count') or 0, 'exchange')}, "
                                  f"{plural(p.get('facility_count') or 0, 'facility', 'facilities')}") if x)
    v.headline(head)
    v.fact("Also known as", p.get("aka"))
    v.fact("Long name", p.get("name_long"))
    v.fact("Website", p.get("website"))
    org = p.get("organization") if isinstance(p.get("organization"), dict) else {}
    if org:
        v.fact("Organization", ", ".join(str(x) for x in (org.get("name"), org.get("city"), org.get("country")) if x))
    v.fact("Scope", p.get("scope"))
    v.fact("Traffic", ", ".join(str(x) for x in (p.get("traffic_level"), p.get("traffic_ratio")) if x))
    v.fact("Peering policy", p.get("peering_policy"))
    v.fact("IRR as-set", p.get("irr_as_set"))
    if p.get("prefixes4_declared") or p.get("prefixes6_declared"):
        v.fact("Prefixes declared", f"{p.get('prefixes4_declared') or 0} IPv4, {p.get('prefixes6_declared') or 0} IPv6")
    v.fact("Registered", fmt_date(p.get("created")))
    v.fact("Last updated", fmt_date(p.get("updated")))
    v.fact("Operator notes", p.get("notes"))
    v.table("Exchanges", p.get("exchanges"), ["exchange", "speed_mbps", "ipaddr4", "route_server_peer"],
            total=p.get("exchanges_total"))
    v.table("Facilities", p.get("facilities"), ["facility", "city", "country"], total=p.get("facilities_total"))
    v.table("Contacts", p.get("contacts"), ["role", "name", "email", "phone", "url"])
    return v


def _crtsh(p: dict) -> View:
    v = View()
    issuers = p.get("issuers") if isinstance(p.get("issuers"), dict) else {}
    head = f"{plural(p.get('certificate_count') or 0, 'certificate')}, {plural(p.get('name_count') or 0, 'name')}"
    if issuers:
        head += f" · mostly {next(iter(issuers))}"
    v.headline(head)
    v.fact("Issuers", counted(issuers))
    v.values("Wildcards", p.get("wildcards"))
    v.table("Names on its certificates", p.get("ct_names"),
            [("name", "Name"), ("first_seen", "First seen"), ("last_seen", "Last seen"),
             ("certificates", "Certificates"), ("issuers", "Issuers")], total=p.get("name_count"))
    v.table("Other names sharing its certificates", p.get("ct_co_certificate_names"),
            [("name", "Name"), ("shared_cert_names", "Names on the certificates"), ("first_seen", "First seen"),
             ("last_seen", "Last seen"), ("issuers", "Issuers")], total=p.get("co_certificate_name_count"))
    if p.get("truncated"):
        v.note("Coverage", "crt.sh returned its maximum; older certificates may be missing")
    v.note("Note", p.get("certspotter_note"))
    return v


def _flag_tone(provider: str, p: dict) -> str | None:
    """Headline colour: only from the provider's own verdicts (stealthops.flags), never a rating of ours."""
    from stealthops import flags
    return flags.tone(provider, {k: v for k, v in p.items() if k != "_target"})


def _sample_evidence(p: dict) -> str:
    """Hybrid Analysis headline: dated evidence, no verdict on the target.  Samples that are pages of the
    target submitted for scanning and spam-bot runs (recipient lists) are counted separately."""
    samples = [r for r in p.get("samples") or [] if isinstance(r, dict)]
    n = p.get("sample_count") or len(samples)
    if not n:
        return "No sandbox samples mention it"
    target = str(p.get("query") or "").partition(":")[2].lower() or str(p.get("_target") or "").lower()

    def own_page(r: dict) -> bool:
        name = str(r.get("name") or "").lower()
        if not (target and name.startswith(("http://", "https://"))):
            return False
        host = name.split("://", 1)[1].split("/", 1)[0].split(":", 1)[0]
        return host == target or host.endswith("." + target)
    pages = [r for r in samples if own_page(r)]
    spam = [r for r in samples if r.get("noise") == "spam_bot_recipient_list"]
    other_bad = [r for r in samples if r.get("verdict") == "malicious" and r not in spam and r not in pages]
    parts = [plural(n, "sandbox sample")]
    if other_bad:
        dates = sorted(str(r.get("analysed") or "")[:10] for r in other_bad if r.get("analysed"))
        when = (f", newest {dates[-1]}" if len(dates) > 1 else f", {dates[-1]}") if dates else ""
        parts.append(f"{len(other_bad)} judged malicious by Hybrid Analysis{when}")
    if spam:
        parts.append(f"{len(spam)} spam bot{'s' if len(spam) != 1 else ''} (recipient list)")
    if pages:
        parts.append(f"{len(pages)} {'are pages' if len(pages) != 1 else 'is a page'} of this site submitted for scanning")
    return " · ".join(parts)


def _sandbox_search(p: dict, provider: str) -> View:
    v = View()
    n = p.get("sample_count") or 0
    if provider == "hybridanalysis":
        v.headline(_sample_evidence(p), None if n else "muted")
        v.note("Note", p.get("recipient_note"))
        cols = ["analysed", "verdict", "threat_score", "family", "name", "sha256", "spam_bot", "link"]
        rows = []
        for r in p.get("samples") or []:
            if isinstance(r, dict):
                rows.append(dict(r, spam_bot=(f"Yes: {r.get('domains_contacted')} domains contacted"
                                              if r.get("noise") == "spam_bot_recipient_list" else "")))
        p = dict(p, samples=rows)
        if p.get("recipient_list_families"):
            v.fact("Spam-bot families (recipient list)", ", ".join(p["recipient_list_families"]), "muted")
    else:
        hi = p.get("high_score_count") or 0
        scored = p.get("scored_count", n)
        head = f"{plural(n, 'sandbox sample')}" + (
            (f" ({hi} of the {scored} newest scored 8+ by Triage)" if scored < n else f" ({hi} scored 8+ by Triage)")
            if n else " mention it")
        dates = sorted(str(r.get("submitted") or "")[:10] for r in p.get("samples") or [] if isinstance(r, dict)
                       and r.get("submitted"))
        if dates:
            head += f" · {dates[0]} to {dates[-1]}" if dates[0] != dates[-1] else f" · {dates[0]}"
        v.headline(head, None if n else "muted")
        cols = ["submitted", "score", "family", "name", "link"]
    if p.get("families"):
        v.fact("Families", counted(p["families"]))
    v.table("Samples (newest first)", p.get("samples"), cols, total=n)
    v.note("Note", p.get("note"))
    v.note("Coverage", p.get("recipient_check_note"))
    return v


def _mnemonic(p: dict) -> View:
    v = View()
    if p.get("not_seen"):
        v.headline("Not seen by Mnemonic passive DNS", "muted")
        v.note("Note", p.get("note"))
        return v
    v.headline(plural(p.get("record_count") or len(p.get("records") or []), "passive DNS record"))
    v.values("Names", p.get("names"))
    v.table("Records", p.get("records"), [("last_seen", "Last seen"), ("first_seen", "First seen"),
                                          ("rrtype", "Type"), ("query", "Name"), ("answer", "Answer"),
                                          ("count", "Times seen")], total=p.get("record_count"))
    if p.get("note"):
        v.note("Coverage", p.get("note"))
    elif p.get("limit_hit"):
        v.note("Coverage", "Cut at the record limit (MNEMONIC_LIMIT)")
    return v


def _mxtoolbox(p: dict) -> View:
    from stealthops.enrichment.providers import mxtoolbox
    v = View()
    tone = "bad" if p.get("failed_count") else ("warn" if p.get("warning_count") or p.get("errors") else "good")
    v.headline(p.get("verdict") or mxtoolbox.verdict(p), tone)
    bl = p.get("blocklists") if isinstance(p.get("blocklists"), dict) else {}
    v.table("Listed on", bl.get("listed"), [("ip", "IP"), ("name", "Blocklist"), ("info", "Reason"),
                                            ("url", "Details / delisting")])
    v.table("Problems", p.get("problems"), [("check", "Check"), ("name", "Test"), ("info", "Result")])
    v.table("Warnings", p.get("warnings"), [("check", "Check"), ("name", "Test"), ("info", "Result")])
    v.table("Mail servers", p.get("mail_servers"), [("preference", "Pref"), ("host", "Host"), ("ip", "IP"),
                                                    ("asn", "ASN"), ("as_name", "Network")])
    for name, key in (("Mail provider", "email_service_provider"), ("DNS provider", "dns_service_provider"),
                      ("Reverse DNS (PTR)", "ptr")):
        v.fact(name, p.get(key))
    v.fact("MXToolbox reputation", p.get("mx_reputation"))
    if bl:
        v.note("Blocklist check", f"{', '.join(bl.get('ips_checked') or [])}: {bl.get('lists_checked')} lists"
               + (f", {bl['timeouts']} timed out" if bl.get("timeouts") else ""))
    if p.get("passed_count"):
        per = ", ".join(f"{c['command']} {c['passed_count']}" for c in p.get("checks") or [] if c.get("passed_count"))
        v.note("Passed", f"{p['passed_count']} tests ({per})")
    for cmd, why in (p.get("skipped_checks") or {}).items():
        v.note(f"Not run: {cmd}", why)
    for what, err in (p.get("errors") or {}).items():
        v.note(f"Failed: {what}", err, "warn")
    arg = p.get("argument") or p.get("_target")
    if arg:
        action = ("blacklist:" if str(p.get("target_type")) == "ip" else "mx:") + str(arg)
        v.link("Open in MXToolbox", f"https://mxtoolbox.com/SuperTool.aspx?action={quote(action, safe='')}&run=toolpage")
    return v


def _malpedia(p: dict) -> View:
    """A Malpedia family or actor record (on-demand tools; never an indicator result)."""
    v = View()
    name = p.get("common_name") or p.get("id")
    v.headline(f"{name} ({p.get('id')})" if name != p.get("id") else str(name), None)
    v.values("Also known as", p.get("alt_names") or p.get("synonyms") or [])
    v.values("Attribution", p.get("attribution") or [])
    v.fact("Country", p.get("country"))
    v.values("Families", p.get("families") or [])
    v.fact("References", p.get("reference_count"))
    v.fact("Updated", p.get("updated"))
    for tlp, rules in (p.get("yara_rules") or {}).items():
        v.values(f"YARA rules ({tlp})", rules)
    return v


_VIEWS: dict[str, Callable[[dict], View]] = {
    "virustotal": _vt, "censys": _censys, "shodan": _shodan, "spur": _spur, "abuseipdb": _abuseipdb,
    "otx": _otx, "greynoise": _greynoise, "dnsdumpster": _dnsdumpster, "dnsdb": _dnsdb, "urlscan": _urlscan,
    "securitytrails": _securitytrails, "viewdns": _viewdns, "spamhaus": _spamhaus, "ripestat": _ripestat,
    "wayback": _wayback, "validin": _validin, "torproject": _torproject, "ipinfo": _ipinfo, "abusech": _abusech,
    "peeringdb": _peeringdb, "crtsh": _crtsh, "mnemonic": _mnemonic, "mxtoolbox": _mxtoolbox,
    "hybridanalysis": lambda p: _sandbox_search(p, "hybridanalysis"),
    "triage": lambda p: _sandbox_search(p, "triage"),
    "malpedia": lambda p: _malpedia(p),
}

# Payload keys a view may leave out of the error check: an error plus these is still a result.
_RESULT_WITH_ERROR = ("checks", "records", "rrsets", "pulses", "services", "first_seen")


def is_error_only(payload: Any) -> bool:
    if not isinstance(payload, dict) or not payload.get("error"):
        return False
    return not any(payload.get(k) for k in _RESULT_WITH_ERROR)


def build(provider: str, payload: Any, target: str | None = None) -> list[dict[str, Any]]:
    """The human view of one provider's payload (items, see the module docstring).  `target` (the queried
    indicator) lets a view link to the provider's page when the payload doesn't name the indicator."""
    if not isinstance(payload, dict):
        return [{"label": "Result", "text": str(payload), "tone": None}]
    if is_error_only(payload):
        v = View()
        v.headline(humanize_error(payload["error"]), "muted" if is_not_applicable(payload) else "bad")
        for key in ("hint", "auth_hint", "fallback_reason", "note", "message"):
            v.note(label(key) if key != "auth_hint" else "Hint", payload.get(key))
        _footer(provider, {k: val for k, val in payload.items() if k not in ("link", "search_link")}, v)
        return v.items
    fn = _VIEWS.get(provider)
    if fn is None:
        return generic_view(provider, payload)
    v = fn(dict(payload, _target=str(target or "").strip()) if target else payload)
    _footer(provider, payload, v)
    if payload.get("error"):
        v.items.insert(1 if v.items and v.items[0].get("headline") else 0,
                       {"label": "Partly failed", "text": humanize_error(payload["error"]), "tone": "warn"})
    return v.items


def is_not_applicable(payload: Any) -> bool:
    return isinstance(payload, dict) and humanize_error(payload.get("error")) == "Not applicable to this target type"


def headline(provider: str, payload: Any, target: str | None = None) -> tuple[str, str | None]:
    """The view's one-line verdict and tone (overview tab)."""
    items = build(provider, payload, target)
    first = items[0] if items else {}
    if first.get("headline"):
        return str(first.get("text") or ""), first.get("tone")
    return "", None


def ordered(providers: Any) -> list[str]:
    """Provider names in the `providers` table order (by kind of intelligence), unknown ones last."""
    names = list(providers)
    try:
        from stealthops.enrichment.manager import providers_by_intel_type
        order = [n for _, group in providers_by_intel_type() for n in group]
    except Exception:  # noqa: BLE001
        order = []
    rank = {n: i for i, n in enumerate(order)}
    return sorted(names, key=lambda n: (rank.get(n, len(rank)), n))
