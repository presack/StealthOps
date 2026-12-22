"""CLI output formatting for StealthOps."""

from __future__ import annotations

import ctypes
import ipaddress
import os
import re
import sys
from typing import Any

_ANSI_READY: bool | None = None


# ---------------------------------------------------------------------------
# ANSI / color helpers
# ---------------------------------------------------------------------------

def _c(enabled: bool, text: str, code: str) -> str:
    if not enabled:
        return text
    return f"\x1b[{code}m{text}\x1b[0m"


def _enable_ansi() -> bool:
    if os.name != "nt":
        return True
    try:
        import colorama  # type: ignore
        colorama.just_fix_windows_console()
        return True
    except Exception:
        pass
    ENABLE_VIRTUAL_TERMINAL_PROCESSING = 0x0004
    handles = (-11, -12)
    kernel32 = ctypes.windll.kernel32
    ok_any = False
    for handle_id in handles:
        handle = kernel32.GetStdHandle(handle_id)
        if handle in (0, -1):
            continue
        mode = ctypes.c_uint()
        if not kernel32.GetConsoleMode(handle, ctypes.byref(mode)):
            continue
        new_mode = mode.value | ENABLE_VIRTUAL_TERMINAL_PROCESSING
        if kernel32.SetConsoleMode(handle, new_mode):
            ok_any = True
    return ok_any


def interactive_stdio() -> bool:
    return sys.stdin.isatty() and sys.stdout.isatty()


def color_enabled(no_color: bool) -> bool:
    global _ANSI_READY
    if no_color:
        return False
    if os.environ.get("NO_COLOR"):
        return False
    if not interactive_stdio():
        return False
    if _ANSI_READY is None:
        _ANSI_READY = _enable_ansi()
    return bool(_ANSI_READY)


def truncate_text(value: str, max_len: int = 64) -> str:
    text = value.strip()
    if len(text) <= max_len:
        return text
    return text[: max_len - 3].rstrip() + "..."


def colorize_report(report: str, use_color: bool) -> str:
    if not use_color:
        return report
    out = []
    for line in report.splitlines():
        if line.startswith("==="):
            out.append(_c(True, line, "96"))
        elif line.startswith("error:"):
            out.append(_c(True, line, "91"))
        else:
            out.append(line)
    return "\n".join(out)


# ---------------------------------------------------------------------------
# Human-readable field labels
# ---------------------------------------------------------------------------

def human_label(key: str) -> str:
    labels = {
        "domain_name": "Domain Name",
        "creation_date": "Creation Date",
        "expiration_date": "Expiration Date",
        "updated_date": "Updated Date",
        "whois_server": "WHOIS Server",
        "canonical_name": "Canonical Name",
        "derived_domain": "Derived Domain",
        "aliases": "Aliases",
        "addresses": "Addresses",
        "address_lookup_error": "Address Lookup Error",
        "reverse_dns": "Reverse DNS",
        "status_code": "Status Code",
        "final_url": "Final URL",
        "tor_routed": "Tor Routed",
        "whois_error": "WHOIS Error",
        "network_whois_error": "Network WHOIS Error",
        "network_whois_warning": "Network WHOIS Warning",
        "net_name": "Net Name",
        "asn": "ASN",
        "net_type": "Net Type",
        "start_address": "Start Address",
        "end_address": "End Address",
        "ip_version": "IP Version",
        "abuse_email": "Abuse Email",
        "abuse_phone": "Abuse Phone",
        "rdap_url": "RDAP URL",
    }
    if key in labels:
        return labels[key]
    return key.replace("_", " ").strip().title()


# ---------------------------------------------------------------------------
# Main CLI report
# ---------------------------------------------------------------------------

def format_headers_section(headers_data: dict) -> list[str]:
    """HTTP HEADERS section lines (used by the full report and the console
    `headers` command)."""
    lines = ["=== HTTP HEADERS ===  [source: GET + response headers]"]
    if headers_data.get("skipped"):
        if headers_data.get("skip_reason"):
            lines.append(f"Headers {headers_data['skip_reason']}")
        else:
            lines.append("Skipped (enable with 'headers on' or --headers; contacts the target)")
        return lines
    if headers_data.get("pending"):
        lines.append(f"URL: {headers_data.get('url', '-')}")
        lines.append("Fetching via Tor in the background - type 'headers' when the ready notice appears")
        return lines
    lines.append(f"URL: {headers_data.get('url', '-')}")
    if "header_error" in headers_data:
        lines.append(f"Tor Routed: {headers_data.get('tor_routed', '-')}")
        lines.append(f"header_error: {headers_data.get('header_error')}")
        return lines
    lines.append(f"Status Code: {headers_data.get('status_code', '-')}")
    lines.append(f"Final URL: {headers_data.get('final_url', '-')}")
    lines.append(f"Tor Routed: {headers_data.get('tor_routed', '-')}")
    if headers_data.get("header_warning"):
        lines.append(f"[!] {headers_data['header_warning']}")
    lines.append("headers:")
    for key, value in headers_data.get("headers", {}).items():
        lines.append(f"- {key}: {value}")
    return lines


def format_cli_report(result: dict, full: bool = False) -> str:
    address_data = result.get("address", {})
    dns_data = result.get("dns", {})
    mx_data = result.get("mx", {})
    whois_data = result.get("whois", {})
    network_whois_data = result.get("network_whois", {})
    headers_data = result.get("headers", {})
    enrichment_data = result.get("enrichment", {})

    if result.get("asn_query"):
        asn_num = result.get("asn_query", "")
        asn_rdap = result.get("asn_rdap", {})
        asn_lines: list[str] = []
        asn_lines.append(f"=== ASN LOOKUP ===  [source: RDAP autnum/{asn_num}]")
        for field, label in (
            ("handle", "Handle"),
            ("name", "Name"),
            ("org_name", "Organization"),
            ("type", "Type"),
            ("country", "Country"),
            ("autnum_range", "Autnum Range"),
            ("creation_date", "Registered"),
            ("updated_date", "Last Updated"),
            ("abuse_email", "Abuse Email"),
            ("abuse_phone", "Abuse Phone"),
            ("rdap_url", "RDAP Source"),
        ):
            value = asn_rdap.get(field)
            if value not in (None, ""):
                asn_lines.append(f"{label}: {value}")
        if asn_rdap.get("asn_rdap_error"):
            asn_lines.append(f"error: {asn_rdap['asn_rdap_error']}")
        rdap_record = str(asn_rdap.get("asn_rdap_record", "")).strip()
        if rdap_record:
            asn_lines.append("")
            asn_lines.append("=== ASN RDAP RECORD ===")
            asn_lines.extend(rdap_record.splitlines())
        if enrichment_data.get("enabled"):
            asn_lines.append("")
            enrich_block = format_enrichment_report(dict(enrichment_data), full=full).splitlines()
            if enrich_block:
                enrich_block[0] = "=== ENRICHMENT ===  [source: optional provider APIs]"
            asn_lines.extend(enrich_block)
            consensus_lines = build_enrichment_consensus(enrichment_data)
            if consensus_lines:
                asn_lines.append("")
                asn_lines.extend(consensus_lines)
        return "\n".join(asn_lines)

    lines: list[str] = []
    if result.get("passive_only"):
        lines.append("[passive-only] third-party sources only: live DNS, MX, PTR and HTTP headers were not queried")
        lines.append("")
    lines.append("=== ADDRESS LOOKUP ===  [source: resolver + DNS records]")
    for field in ["query", "canonical_name", "derived_domain", "aliases", "addresses", "reverse_dns", "address_lookup_error"]:
        if field in address_data:
            value = address_data[field]
            if isinstance(value, list):
                value = ", ".join(str(v) for v in value) if value else "-"
            lines.append(f"{human_label(field)}: {value}")

    # IP targets: the domain-only sections (WHOIS, DNS summary, MX, NS, TXT) are shown only when
    # they hold something, e.g. a domain derived from the PTR name.  NETWORK WHOIS covers the IP.
    try:
        ipaddress.ip_address(str(address_data.get("query") or "").strip())
        ip_target = True
    except ValueError:
        ip_target = False

    whois_record = str(whois_data.get("domain_whois_record", "")).strip()
    whois_error = str(whois_data.get("whois_error", "")).strip()
    whois_sparse = str(whois_data.get("whois_sparse_warning", "")).strip()
    show_whois = not ip_target or bool(whois_record or address_data.get("derived_domain"))
    if show_whois:
        lines.append("")
        lines.append("=== WHOIS ===  [source: whois <domain>]")
    if not show_whois:
        pass
    elif whois_record:
        lines.extend(whois_record.splitlines())
    elif whois_error:
        lines.append(f"WHOIS Error: {whois_error}")
    else:
        lines.append("Awaiting data...")
    if whois_sparse:
        lines.append(f"[!] WHOIS: {whois_sparse}")
    scope_warning = str(whois_data.get("registration_scope_warning", "")).strip()
    if scope_warning:
        lines.append(f"[!] Registration scope: {scope_warning}")

    if not ip_target:
        lines.append("")
        lines.append("=== DNS SUMMARY ===  [source: dns query A/AAAA]")
        lines.append(f"domain: {dns_data.get('domain', '-')}")
        lines.append(f"A: {', '.join(dns_data.get('a', [])) or '-'}")
        lines.append(f"AAAA: {', '.join(dns_data.get('aaaa', [])) or '-'}")
    dnssec = result.get("dnssec")
    if isinstance(dnssec, dict) and not ip_target:
        lines.append(f"DNSSEC: {dnssec.get('status') or dnssec.get('error') or '-'}"
                     + (f" ({dnssec['zone']})" if dnssec.get("zone") and dnssec.get("zone") != dns_data.get("domain") else ""))

    mx_records = mx_data.get("mx", [])
    show_mx = not ip_target or bool(mx_records or mx_data.get("null_mx"))
    if show_mx:
        lines.append("")
        lines.append("=== MX RECORDS ===  [source: dns query MX]")
        lines.append(f"Domain: {mx_data.get('domain', '-')}")
    if not show_mx:
        pass
    elif mx_data.get("null_mx"):
        lines.append("- null MX (RFC 7505): the domain accepts no mail")
    elif mx_records:
        for entry in mx_records:
            lines.append(f"- {entry.get('priority', '-')}: {entry.get('host', '-')}")
    else:
        lines.append("- none")
    if show_mx and "mx_warning" in mx_data:
        lines.append(f"mx_warning: {mx_data.get('mx_warning')}")
    if show_mx and "mx_error" in mx_data:
        lines.append(f"mx_error: {mx_data.get('mx_error')}")

    tenant_data = result.get("tenant")
    if isinstance(tenant_data, dict):
        from stealthops.cloud_tenant import format_lines as _tenant_lines
        lines.append("")
        lines.append("=== CLOUD TENANT ===  [source: login.microsoftonline.com + DNS]")
        lines.extend(_tenant_lines(tenant_data))

    mail_auth = result.get("email_auth")
    if isinstance(mail_auth, dict):
        lines.append("")
        lines.append("=== MAIL AUTHENTICATION ===  [source: DNS TXT: SPF, _dmarc, _smtp._tls, _mta-sts, default._bimi]")
        if mail_auth.get("skipped"):
            lines.append(f"skipped: {mail_auth['skipped']}")
        else:
            from stealthops.email_auth import format_lines as _mail_lines
            lines.extend(_mail_lines(mail_auth, full=full))

    cloud_data = result.get("cloud_hosting")
    if isinstance(cloud_data, dict) and cloud_data.get("checked"):
        from stealthops.cloud_ranges import format_lines as _cloud_lines
        lines.append("")
        lines.append("=== CLOUD HOSTING ===  [source: published AWS / Azure / Google Cloud / Oracle / Cloudflare / Fastly ranges]")
        lines.extend(_cloud_lines(cloud_data))

    tor_data = result.get("tor")
    if isinstance(tor_data, dict):
        from stealthops.enrichment.providers.torproject import format_lines as _tor_lines
        tor_lines = _tor_lines(tor_data, single_ip=bool(tor_data.get("target_is_ip")))
        if tor_lines:
            lines.append("")
            lines.append("=== TOR ===  [source: Tor Project exit list + relay list]")
            lines.extend(tor_lines)

    lines.append("")
    lines.append("=== NETWORK WHOIS ===  [source: RDAP]")
    asn_present = "asn" in network_whois_data
    asn_reason = str(network_whois_data.get("asn_unavailable_reason", "")).strip()
    if asn_present:
        lines.append(f"ASN: {network_whois_data.get('asn')}")
    else:
        fallback = asn_reason or "unavailable (origin ASN was not returned by the RDAP response)"
        lines.append(f"ASN: {fallback}")
    if network_whois_data.get("asn_org"):
        lines.append(f"ASN Organization: {network_whois_data['asn_org']}")
    for field in [
        "ip", "organization", "net_name", "cidr", "start_address", "end_address",
        "country", "ip_version", "net_type", "abuse_email", "abuse_phone", "rdap_url",
        "network_whois_warning", "network_whois_error",
    ]:
        if field in network_whois_data:
            value = network_whois_data[field]
            if isinstance(value, list):
                value = ", ".join(str(v) for v in value) if value else "-"
            lines.append(f"{human_label(field)}: {value}")

    for title, key in (("NS RECORDS", "ns"), ("TXT RECORDS", "txt")):
        records = dns_data.get(key, [])
        if ip_target and not records:
            continue
        lines.append("")
        lines.append(f"=== {title} ===  [source: dns query {key.upper()}]")
        if records:
            lines.extend(f"- {value}" for value in records)
        else:
            lines.append("- none")

    lines.append("")
    lines.extend(format_headers_section(headers_data))

    extra_dns = []
    for field in ("cname", "caa", "soa", "ptr"):
        vals = dns_data.get(field, [])
        if vals:
            extra_dns.append(f"{field.upper()}: {', '.join(vals)}")
    dns_notes = [f"{k}: {dns_data.get(k)}" for k in sorted(k for k in dns_data.keys() if k.endswith(("_error", "_warning")))]
    if extra_dns or dns_notes:
        lines.append("")
        lines.append("=== ADDITIONAL DNS ===")
        lines.extend(extra_dns)
        lines.extend(dns_notes)

    if enrichment_data.get("enabled"):
        lines.append("")
        enrich_block = format_enrichment_report(dict(enrichment_data), full=full).splitlines()
        if enrich_block:
            enrich_block[0] = "=== ENRICHMENT ===  [source: optional provider APIs]"
        lines.extend(enrich_block)
        consensus_lines = build_enrichment_consensus(enrichment_data)
        if consensus_lines:
            lines.append("")
            lines.extend(consensus_lines)

    try:
        from stealthops.noise import report_context
        context = report_context(result)
    except Exception:  # context is advisory: never break the report
        context = []
    if context:
        lines.append("")
        lines.append("=== CONTEXT ===  [source: Tranco + noise checks]")
        lines.extend(f"[!] {c}" if not c.startswith("  ") else c for c in context)

    return "\n".join(lines)


# ---------------------------------------------------------------------------
# Enrichment consensus
# ---------------------------------------------------------------------------

def build_enrichment_consensus(enrichment_data: dict) -> list[str]:
    providers = enrichment_data.get("providers", {})
    if not isinstance(providers, dict) or not providers:
        return []

    def provider_risk(provider: str, payload: dict) -> tuple[str, str]:
        if not isinstance(payload, dict):
            return "unknown", "non-dict payload"
        if payload.get("error"):
            return "unknown", f"{provider}: error present"
        explicit = str(payload.get("risk_level", "")).strip().lower()
        if explicit in {"high", "medium", "low"}:
            return explicit, f"{provider}: risk_level={explicit}"

        if provider == "virustotal":
            stats = payload.get("last_analysis_stats", {})
            mal = int(stats.get("malicious", 0) or 0) if isinstance(stats, dict) else 0
            susp = int(stats.get("suspicious", 0) or 0) if isinstance(stats, dict) else 0
            rep = int(payload.get("reputation", 0) or 0)
            if mal > 0 or rep < 0:
                return "high", f"{provider}: malicious={mal}, reputation={rep}"
            if susp > 0:
                return "medium", f"{provider}: suspicious={susp}"
            return "low", f"{provider}: no malicious/suspicious detections"

        if provider == "abuseipdb":
            score = int(payload.get("abuse_confidence_score", 0) or 0)
            if score >= 70:
                return "high", f"{provider}: abuse_confidence_score={score}"
            if score >= 20:
                return "medium", f"{provider}: abuse_confidence_score={score}"
            return "low", f"{provider}: abuse_confidence_score={score}"

        if provider == "greynoise":
            if str(payload.get("target_type")) == "asn":
                risk = str(payload.get("risk_level", "low")).lower()
                if risk in {"high", "medium", "low"}:
                    return risk, f"{provider}: asn risk_level={risk}"
                return "unknown", f"{provider}: asn stats incomplete"
            cls = str(payload.get("classification", "")).lower()
            if cls == "malicious":
                return "high", f"{provider}: classification=malicious"
            if bool(payload.get("noise")) and not bool(payload.get("riot")):
                return "medium", f"{provider}: noise=true riot=false"
            return "low", f"{provider}: no malicious/noise flags"

        if provider == "censys":
            if payload.get("domain"):
                return "unknown", f"{provider}: domain counts are exposure, not risk"
            if str(payload.get("target_type")) == "asn":
                matches = int(payload.get("match_count", 0) or 0)
                if matches >= 500:
                    return "high", f"{provider}: asn match_count={matches}"
                if matches >= 100:
                    return "medium", f"{provider}: asn match_count={matches}"
                return "low", f"{provider}: asn match_count={matches}"
            services = int(payload.get("service_count", 0) or 0)
            if services >= 20:
                return "high", f"{provider}: service_count={services}"
            if services >= 5:
                return "medium", f"{provider}: service_count={services}"
            return "low", f"{provider}: service_count={services}"

        if provider == "shodan":
            if str(payload.get("target_type")) == "domain":
                return "unknown", f"{provider}: domain host counts are exposure, not risk"
            if str(payload.get("target_type")) == "asn":
                total = int(payload.get("total_matches", 0) or 0)
                if total >= 500:
                    return "high", f"{provider}: asn total_matches={total}"
                if total >= 100:
                    return "medium", f"{provider}: asn total_matches={total}"
                return "low", f"{provider}: asn total_matches={total}"
            vulns = int(payload.get("vuln_count", 0) or 0)
            open_ports = int(payload.get("open_port_count", 0) or 0)
            if vulns > 0 or open_ports >= 20:
                return "high", f"{provider}: vuln_count={vulns}, open_port_count={open_ports}"
            if open_ports >= 5:
                return "medium", f"{provider}: open_port_count={open_ports}"
            return "low", f"{provider}: open_port_count={open_ports}"

        if provider == "mxtoolbox":
            failed = int(payload.get("failed_count", 0) or 0)
            warns = int(payload.get("warning_count", 0) or 0)
            if failed > 0:
                return "high", f"{provider}: failed_count={failed}"
            if warns > 0:
                return "medium", f"{provider}: warning_count={warns}"
            return "low", f"{provider}: no failed/warning checks"

        if provider == "spur":
            risks = payload.get("risks", [])
            count = len(risks) if isinstance(risks, list) else 0
            if count >= 2:
                return "high", f"{provider}: risks={count}"
            if count == 1:
                return "medium", f"{provider}: risks=1"
            return "low", f"{provider}: no risks flagged"

        if provider == "spamhaus":
            listed = bool(payload.get("listed"))
            asn = payload.get("asn")
            if listed:
                return "high", f"{provider}: ASN AS{asn} is listed in ASN-DROP"
            return "low", f"{provider}: ASN AS{asn} not listed in ASN-DROP"

        return "unknown", f"{provider}: insufficient scoring metadata"

    assessed: list[tuple[str, str, str]] = []
    for provider in sorted(providers.keys()):
        payload = providers.get(provider, {})
        level, reason = provider_risk(provider, payload if isinstance(payload, dict) else {})
        assessed.append((provider, level, reason))

    high = sum(1 for _, level, _ in assessed if level == "high")
    medium = sum(1 for _, level, _ in assessed if level == "medium")
    low = sum(1 for _, level, _ in assessed if level == "low")
    unknown = sum(1 for _, level, _ in assessed if level == "unknown")

    overall = "low"
    if high >= 3:
        overall = "critical"
    elif high >= 1:
        overall = "high"
    elif medium >= 2:
        overall = "medium"
    elif not (low or medium):
        overall = "unknown"  # nothing scored: no votes is not a "low risk" verdict

    use_color = bool(enrichment_data.get("_use_color"))

    def risk_color(level: str) -> str:
        if level in {"critical", "high"}:
            return "91"
        if level == "medium":
            return "93"
        if level == "low":
            return "92"
        return "97"

    def colorize(text: str, level: str) -> str:
        if not use_color:
            return text
        return _c(True, text, risk_color(level))

    lines: list[str] = []
    lines.append("=== ENRICHMENT CONSENSUS ===")
    lines.append(f"Overall Risk: {colorize(overall, overall)}")
    lines.append(
        "Votes: "
        + f"high={colorize(str(high), 'high')}, "
        + f"medium={colorize(str(medium), 'medium')}, "
        + f"low={colorize(str(low), 'low')}, "
        + f"unknown={colorize(str(unknown), 'unknown')}"
    )
    lines.append("Drivers:")
    drivers = [reason for _, level, reason in assessed if level in {"high", "medium"}]
    if not drivers:
        drivers = [reason for _, _, reason in assessed if reason]
    for reason in drivers[:5]:
        lines.append(f"- {reason}")
    lines.append("Provider Votes:")
    for provider, level, _ in assessed:
        lines.append(f"- {provider}: {colorize(level, level)}")
    return lines


# ---------------------------------------------------------------------------
# Enrichment report
# ---------------------------------------------------------------------------

_ENVELOPE_STANDARD = {
    "schema_version", "tool", "target", "target_type", "defanged", "route", "results", "entities",
    "entity_count", "warnings", "truncated", "truncated_fields", "next_offset", "quota", "generated_at",
    "error", "case", "skipped", "noise", "popularity", "summary", "detail", "sent", "cases", "export",
    "active_case",
}


def _case_summary(case: dict[str, Any]) -> str:
    tiers = case.get("tiers") or {}
    parts = [f"{t} {n}" for t, n in tiers.items() if n]
    line = f"case '{case.get('name')}': {case.get('entity_count', 0)} entities"
    return line + (f" ({', '.join(parts)})" if parts else "")


def _short(value: Any, width: int = 90) -> str:
    text = ", ".join(str(v) for v in value) if isinstance(value, list) else str(value)
    text = " ".join(text.split())
    return text if len(text) <= width else text[: width - 3] + "..."


_FULL_HASH_RE = re.compile(r"[0-9a-fA-F]{32}|[0-9a-fA-F]{40}|[0-9a-fA-F]{64}|[0-9a-fA-F]{128}")
_PIVOT_HASH_KEYS = {"tlsh", "ssdeep", "imphash", "telfhash", "gimphash", "dhash_icon", "authentihash",
                    "rich_pe_header_hash", "vhash"}
_LONG_TEXT_KEYS = {"call", "why", "note", "description", "rule", "title", "summary"}


def _cell(key: Any, value: Any, width: int) -> str:
    """One 'Label: value' cell (labels and value formats shared with the provider views).  Pivot values
    (file hashes) are never cut: a cut hash can't be copied into the next command; URLs and explanatory
    text get more room than ordinary fields."""
    from stealthops import views
    k = str(key)
    text = " ".join((views.cell(k, value) if isinstance(value, bool) or views._DATE_KEYS.search(k)
                     else str(value)).split())
    name = views.label(k)
    if _FULL_HASH_RE.fullmatch(text) or k in _PIVOT_HASH_KEYS:
        return f"{name}: {text}"
    if text.startswith(("http://", "https://")):
        width = max(width, 160)
    elif k in _LONG_TEXT_KEYS or k.endswith("_note"):
        width = max(width, 200)
    elif k == "name":
        width = max(width, 90)
    return f"{name}: {_short(text, width)}"


# Bookkeeping left out of pivot output (kept in the data; `json on` shows it).  `query` and `link`
# stay: on a pivot they say what was searched and where to see it.
_PIVOT_HIDDEN = {"source", "target_type", "summary", "calls_made", "auth_model", "organization_id_used", "api_mode",
                 "key_fallback_used", "key_attempts", "result_keys", "pages_fetched", "max_results_used",
                 "include_expired", "transient", "category_counts_basis", "report_window_days"}


def _data_lines(data: Any, full: bool, indent: str = "  ") -> list[str]:
    """Generic, compact rendering of one source's `data` block."""
    if not isinstance(data, dict):
        return [f"{indent}{_short(data)}"] if data not in (None, "", [], {}) else []
    out: list[str] = []
    from stealthops.views import HIDDEN, label
    scalars = [_cell(k, v, 40) for k, v in data.items()
               if not isinstance(v, (dict, list)) and v not in (None, "") and not str(k).startswith("_")
               and k not in _PIVOT_HIDDEN]
    if scalars:
        out.append(indent + "  ".join(scalars))
    for key, value in data.items():
        if str(key).startswith("_") or value in (None, [], {}) or (key in HIDDEN and key not in ("query", "link")):
            continue
        if key == "pivot_queries" and isinstance(value, list):
            # suggested similar_samples calls: show them as console commands
            out.append(f"{indent}next pivots ({len(value)}):")
            for row in value:
                if isinstance(row, dict) and row.get("kind"):
                    why = f"   ({row['why']})" if row.get("why") else ""
                    out.append(f"{indent}  similar {row['kind']} {row.get('value')}{why}")
            continue
        if isinstance(value, list):
            rows = value if full else value[:10]
            more = "" if full or len(value) <= 10 else f" (first 10 of {len(value)}; 'full' shows all)"
            out.append(f"{indent}{label(key)} ({len(value)}){more}:")
            for row in rows:
                if isinstance(row, dict):
                    cells = [_cell(k, v, 50) for k, v in row.items()
                             if not isinstance(v, (dict, list)) and v not in (None, "")][:6]
                    out.append(f"{indent}  - {'  '.join(cells)}")
                else:
                    text = " ".join(str(row).split())
                    out.append(f"{indent}  - {text if _FULL_HASH_RE.fullmatch(text) else _short(text, 160 if text.startswith(('http://', 'https://')) else 90)}")
        elif isinstance(value, dict):
            inner = [_cell(k, v, 40) for k, v in value.items() if not isinstance(v, (dict, list)) and v not in (None, "")]
            if inner:
                out.append(f"{indent}{label(key)}: {'  '.join(inner[:8])}")
            grouped = {k: v for k, v in value.items() if isinstance(v, list) and v and isinstance(v[0], dict)}
            if grouped:  # e.g. per-port history spans: {"443/tcp": [{first_seen, last_seen, title, ...}]}
                out.append(f"{indent}{label(key)}:")
                for sub, rows in grouped.items():
                    # time spans (oldest first) show the newest; other lists their first rows
                    spans = any("first_seen" in r or "last_seen" in r for r in rows if isinstance(r, dict))
                    shown = rows if full else (rows[-5:] if spans else rows[:5])
                    more = ("" if full or len(rows) <= 5 else
                            f" ({'last' if spans else 'first'} 5 of {len(rows)}; 'full' shows all)")
                    out.append(f"{indent}  {sub}{more}")
                    for row in shown:
                        cells = [_cell(k, v, 50) for k, v in row.items()
                                 if not isinstance(v, (dict, list)) and v not in (None, "")][:9]
                        out.append(f"{indent}    - {'  '.join(cells)}")
    return out


def _otx_pulse_lines(data: dict[str, Any], full: bool) -> list[str]:
    pulse = data.get("pulse") or {}
    text = data.get("untrusted_text") or {}
    kind = "curated" if pulse.get("curated") else ("aggregator" if pulse.get("aggregator") else "uncurated")
    out = [f"  name (untrusted): {_short(text.get('name'), 100)}",
           f"  author={pulse.get('author') or '-'}  created={str(pulse.get('created') or '-')[:10]}  "
           f"modified={str(pulse.get('modified') or '-')[:10]}  tlp={pulse.get('tlp') or '-'}  {kind}"]
    for label, key in (("adversary", "adversary"), ("malware", "malware_families"), ("att&ck", "attack_ids"),
                       ("tags", "tags"), ("countries", "targeted_countries"), ("industries", "industries")):
        value = pulse.get(key)
        if value:
            out.append(f"  {label}: {_short(', '.join(value) if isinstance(value, list) else value, 120)}")
    if text.get("description"):
        out.append(f"  description (untrusted): {_short(text['description'], 2000 if full else 300)}")
    refs = text.get("references") or []
    for ref in refs if full else refs[:5]:
        out.append(f"  ref: {_short(ref, 120)}")
    if not full and len(refs) > 5:
        out.append(f"  (+{len(refs) - 5} more references, use `full`)")
    counts = ", ".join(f"{k} {v}" for k, v in (data.get("type_counts") or {}).items())
    out.append(f"  indicators: {data.get('indicator_total')} total; this page {data.get('indicators_on_page')}"
               + (f" ({counts})" if counts else ""))
    rows = data.get("indicators") or []
    for row in rows if full else rows[:50]:
        title = f"  {_short(row.get('title'), 50)}" if row.get("title") else ""
        out.append(f"    {str(row.get('type')):<16} {_short(row.get('indicator'), 70)}  "
                   f"{str(row.get('created') or '')[:10]}{title}")
    if not full and len(rows) > 50:
        out.append(f"    (+{len(rows) - 50} more, use `full`)")
    return out


def _contact_text(item: dict[str, Any]) -> str:
    value = str(item.get("value") or "")
    flags = [f for f, k in (("hashed", "vt_hashed"), ("privacy", "privacy_value"), ("weak", "weak_pivot"))
             if item.get(k)]
    return value + (f" [{', '.join(flags)}]" if flags else "")


def _whois_history_lines(data: dict[str, Any], full: bool) -> list[str]:
    """whois_history: summary, periods, changes, then the newest snapshots."""
    s = data.get("summary") or {}
    out = [f"  {data.get('domain')}: {s.get('snapshots', 0)} snapshot(s) {s.get('first_seen') or '-'} .. "
           f"{s.get('last_seen') or '-'}  (VirusTotal has {data.get('total') if data.get('total') is not None else '?'})",
           f"  created {s.get('created') or '-'}   registrar now: {s.get('current_registrar') or '-'}"]
    at = s.get("registrar_at_creation") or {}
    if at:
        out.append(f"  registrar at creation: {at.get('registrar')}  (first snapshot {at.get('first_snapshot')}, "
                   f"{at.get('days_after_creation')} days after creation)")
    flags = []
    if s.get("re_registered"):
        flags.append("RE-REGISTERED")
    if s.get("registrar_transfers"):
        flags.append(f"{s['registrar_transfers']} transfer(s)")
    if s.get("privacy_services"):
        flags.append("privacy: " + ", ".join(s["privacy_services"]))
    if flags:
        out.append("  " + "  |  ".join(flags))
    periods = data.get("periods") or []
    if periods:
        out.append("  periods:")
    for p in periods:
        out.append(f"    {p.get('from')} .. {p.get('to')}  ({p.get('snapshots')})  {p.get('registrar') or '-'}  "
                   f"created {p.get('created') or '-'}")
        out.append(f"      ns: {_short(', '.join(p.get('name_servers') or []) or '-', 200 if full else 110)}")
        reg = p.get("registrant") or {}
        bits = [f"{f}={'; '.join(_contact_text(v) for v in vals)}" for f, vals in reg.items()]
        if p.get("registrant_email_domains"):
            bits.append("email domains=" + ", ".join(p["registrant_email_domains"]))
        if p.get("privacy_services"):
            bits.append("privacy=" + ", ".join(p["privacy_services"]))
        if bits:
            out.append(f"      registrant: {_short('  '.join(bits), 400 if full else 160)}")
    if data.get("ns_filter"):
        windows = data.get("registrars_while_on_ns") or []
        out.append(f"  registrar while on {', '.join(data['ns_filter'])}:" + ("" if windows else " none seen"))
        for w in windows:
            span = f"{w.get('from')} .. {w.get('to')}" + (" (still current)" if w.get("still_current") else "")
            bounds = f"  [window between {w.get('after') or '?'} and {w.get('before') or 'now'}]"
            out.append(f"    {span}  {w.get('registrar') or '-'}{bounds}")
            if w.get("privacy_services"):
                out.append(f"      privacy: {', '.join(w['privacy_services'])}")
    changes = data.get("changes") or []
    if changes:
        out.append("  changes:")
    for c in changes if full else changes[:30]:
        when = f"{c.get('previous_seen') or '?'} -> {c.get('seen') or '?'}"
        if c["type"] == "name_servers":
            detail = "  ".join(f"{sign}{', '.join(c[key])}" for sign, key in (("+", "added"), ("-", "removed"))
                               if c.get(key))
        else:
            detail = f"{c.get('field') + ': ' if c.get('field') else ''}{c.get('from')} -> {c.get('to')}"
            if c.get("privacy_value"):
                detail += "  [privacy value]"
        out.append(f"    {when}  {c['type']}: {_short(detail, 200 if full else 120)}")
    if not full and len(changes) > 30:
        out.append(f"    (+{len(changes) - 30} more, use `full`)")
    pivots = data.get("contact_pivots") or []
    if pivots:
        out.append("  registrant values to compare across domains (leads, not proof):")
        for p in pivots:
            out.append(f"    {p['field']}: {p['value']}{' [hashed]' if p.get('vt_hashed') else ''}  "
                       f"{p.get('first_seen')} .. {p.get('last_seen')}")
    snaps = data.get("snapshots") or []
    if snaps and full:
        out.append("  snapshots (newest first):")
        for snap in snaps:
            reg = snap.get("registrant") or {}
            who = ", ".join(f"{k}={_contact_text(v)}" for k, v in reg.items() if k in ("organization", "email"))
            out.append(f"    {str(snap.get('seen') or '')[:10]}  {snap.get('view'):<9}  {snap.get('registrar') or '-'}  "
                       f"created {snap.get('created') or '-'}  exp {snap.get('expires') or '-'}"
                       + (f"  {who}" if who else ""))
    elif snaps:
        out.append(f"  ({len(snaps)} snapshot rows: use `full` to list them)")
    return out


def _wayback_lines(tool: str, data: dict[str, Any], full: bool) -> list[str]:
    """wayback_versions: digest table + changes + captures; wayback_snapshot: capture facts + diff."""
    out: list[str] = []
    if tool == "wayback_versions":
        out.append(f"  {data.get('capture_count', 0)} capture(s) listed  {str(data.get('first_capture') or '-')[:10]} .. "
                   f"{str(data.get('last_capture') or '-')[:10]}  collapse={data.get('collapse')}  "
                   f"distinct contents={data.get('distinct_digests', 0)}")
        digests = data.get("digests") or []
        if digests:
            out.append("  contents (digest | first .. last capture | captures | status):")
            for row in digests if full else digests[:15]:
                out.append(f"    {str(row.get('digest'))[:12]}  {str(row.get('first_archived_at'))[:10]} .. "
                           f"{str(row.get('last_archived_at'))[:10]}  x{row.get('captures')}  "
                           f"{','.join(row.get('statuses') or [])}")
            if not full and len(digests) > 15:
                out.append(f"    (+{len(digests) - 15} more, use `full`)")
        changes = data.get("changes") or []
        if changes:
            out.append("  content changes:")
            for c in changes if full else changes[-15:]:
                after = f"after {c['changed_after']} " if c.get("changed_after") else ""
                out.append(f"    {after}by {c.get('changed_by')}: {str(c.get('from_digest'))[:12]} -> "
                           f"{str(c.get('to_digest'))[:12]}  ({c.get('from_status')} -> {c.get('to_status')})")
            if not full and len(changes) > 15:
                out.append(f"    (last 15 of {len(changes)}, use `full`)")
        caps = data.get("captures") or []
        if caps:
            out.append("  captures (timestamp | status | type | digest):")
            for c in caps if full else caps[-25:]:
                orig = f"  {c['original']}" if c.get("original") else ""
                out.append(f"    {c.get('timestamp')}  {c.get('status') or '-':>3}  {str(c.get('mimetype') or '-'):<16} "
                           f"{str(c.get('digest') or '-')[:12]}{orig}")
            if not full and len(caps) > 25:
                out.append(f"    (last 25 of {len(caps)}, use `full`)")
        out.append(f"  view: {data.get('view_url_template')}")
        return out
    out.append(f"  archived_at={data.get('archived_at')}  status={data.get('status_code')}  "
               f"type={_short(data.get('content_type'), 40)}  bytes={data.get('body_bytes_read')}"
               + ("  (truncated)" if data.get("truncated") else ""))
    out.append(f"  sha256={data.get('body_sha256')}")
    if data.get("title"):
        out.append(f"  title: {_short(data['title'], 100)}")
    out.append(f"  view: {data.get('view_url')}")
    for hop in data.get("redirects") or []:
        out.append(f"  redirect ({hop.get('status')}) -> {hop.get('to_timestamp')} {_short(hop.get('to_url'), 80)}")
    orig = data.get("original_headers") or {}
    for name in ("server", "last-modified", "location", "content-type"):
        if orig.get(name):
            out.append(f"  original {name}: {_short(orig[name], 80)}")
    for kind in ("trackers", "contacts"):
        values = [str(t.get("value")) for t in data.get(kind) or [] if isinstance(t, dict)]
        if values:
            out.append(f"  {kind}: {', '.join(values[:10])}")
    if data.get("asset_url_count"):
        out.append(f"  asset URLs: {data['asset_url_count']}")
    fp = data.get("fingerprints") or {}
    if fp.get("html_hash") is not None:
        out.append(f"  html_hash={fp.get('html_hash')}" + (f"  title_hash={fp['title_hash']}" if "title_hash" in fp else ""))
    ev = data.get("evidence") or {}
    if ev.get("saved"):
        out.append(f"  evidence: {ev.get('record_path')}")
    cmp_ = data.get("comparison")
    if isinstance(cmp_, dict):
        out.append("")
        if cmp_.get("error"):
            out.append(f"  compare with {cmp_.get('other_timestamp')}: {cmp_['error']}")
        elif cmp_.get("same_body"):
            out.append(f"  compare with {cmp_.get('other_archived_at')}: identical body")
        else:
            out.append(f"  compare with {cmp_.get('other_archived_at')} ({cmp_.get('compared')}): "
                       f"+{cmp_.get('lines_added')} / -{cmp_.get('lines_removed')} lines")
            diff = str(cmp_.get("diff") or "").splitlines()
            shown = diff if full else diff[:80]
            out.extend(f"    {line}" for line in shown)
            if len(shown) < len(diff):
                out.append(f"    (+{len(diff) - len(shown)} more diff lines, use `full`)")
    if data.get("body"):
        out.append("")
        out.append("  --- body ---")
        body_lines = str(data["body"]).splitlines()
        out.extend(f"  {line}" for line in (body_lines if full else body_lines[:60]))
        if not full and len(body_lines) > 60:
            out.append(f"  (+{len(body_lines) - 60} more lines, use `full`)")
    return out


def _source_name(source: Any) -> str:
    """A result source as people read it: the provider's name, or the key in words (file_summary -> File summary)."""
    from stealthops import views
    from stealthops.enrichment.manager import PROVIDER_SPECS
    key = str(source)
    return views.display_name(key) if key in PROVIDER_SPECS else views.label(key)


def format_envelope(result: dict[str, Any], use_color: bool = False, full: bool = False) -> str:
    """Console rendering of any service-layer result (reverse/record/ct/shodan/urlscan ...):
    header, scalar extras, per-source data, entities, warnings and paging hints."""
    tool = str(result.get("tool") or "result")
    lines = [f"=== {tool.upper().replace('_', ' ')} ===  [{result.get('target') or '-'}]"]
    if result.get("error"):
        lines.append(f"error: {result['error']}")
        if result.get("detail"):
            lines.append(f"  {result['detail']}")
    for item in result.get("cases") or []:
        if isinstance(item, dict):
            mark = "* " if item.get("name") == result.get("active_case") else "  "
            lines.append(f"{mark}{_case_summary(item)}  updated {str(item.get('updated_at') or '')[:10]}"
                         + (f"  - {item['description']}" if item.get("description") else ""))
    if isinstance(result.get("export"), dict):
        info = result["export"]
        lines.append(f"saved: {info.get('path')}  ({info.get('entity_count')} entities, {info.get('bytes')} bytes)")
    from stealthops.views import cell as _vcell, label as _vlabel
    extras = [f"{_vlabel(k)}: {_short(_vcell(k, v))}" for k, v in result.items()
              if k not in _ENVELOPE_STANDARD and not k.startswith("_") and not isinstance(v, dict)
              and v not in (None, "", []) and not (isinstance(v, list) and isinstance(v[0], dict))]
    lines.extend(extras)
    # lists of rows at the top level (job rows, new items): one line per row, like provider data
    row_lists = {k: v for k, v in result.items() if k not in _ENVELOPE_STANDARD and not k.startswith("_")
                 and isinstance(v, list) and v and isinstance(v[0], dict)}
    if row_lists:
        lines.extend(_data_lines(row_lists, full, indent=""))
    for source, entry in (result.get("results") or {}).items():
        if not isinstance(entry, dict):
            continue
        state = "error" if entry.get("error") and not entry.get("ok") else "ok"
        cached = " (cached)" if entry.get("cached_at") else ""
        lines.append("")
        lines.append(f"[{_source_name(source)}] {state}{cached}" + (f": {entry['error']}" if entry.get("error") else ""))
        if tool == "otx_pulse" and isinstance(entry.get("data"), dict) and entry["data"].get("pulse"):
            lines.extend(_otx_pulse_lines(entry["data"], full))
        elif tool == "whois_history" and isinstance(entry.get("data"), dict) and entry["data"].get("summary"):
            lines.extend(_whois_history_lines(entry["data"], full))
        elif tool == "email_auth" and isinstance(entry.get("data"), dict) and entry.get("ok"):
            from stealthops.email_auth import format_lines as _mail_lines
            data = entry["data"]
            dnssec = data.get("dnssec") or {}
            lines.append(f"  DNSSEC: {dnssec.get('status') or dnssec.get('error') or '-'}")
            lines.extend("  " + line for line in _mail_lines(data, full))
        elif tool in ("wayback_versions", "wayback_snapshot") and entry.get("ok"):
            lines.extend(_wayback_lines(tool, entry.get("data") or {}, full))
        else:
            lines.extend(_data_lines(entry.get("data"), full))
    entities = result.get("entities") or []
    if entities:
        total = result.get("entity_count") or len(entities)
        shown = entities if full else entities[:50]
        lines.append("")
        lines.append(f"=== ENTITIES ===  [{len(shown)} of {total}]")
        width = min(max(len(str(e.get("value", ""))) for e in shown), 60)
        for item in shown:
            seen = ""
            if item.get("first_seen") or item.get("last_seen"):
                seen = f"  [{str(item.get('first_seen') or '?')[:10]} .. {str(item.get('last_seen') or '?')[:10]}]"
            rel = item.get("relation") or ", ".join(item.get("relations") or [])
            noise = f"  (noise: {item['noise']})" if item.get("noise") else ""
            tier = f"{item['tier']:<8}" if tool.startswith("case") and item.get("tier") else ""
            note = f"  note: {_short(item['note'], 60)}" if item.get("note") else ""
            value = str(item.get("value", ""))
            value = value if _FULL_HASH_RE.fullmatch(value) else _short(value, 160 if "://" in value else 60)
            lines.append(f"  {tier}{str(item.get('type', '')):<8} {value:<{width}}  "
                         f"{_short(rel, 70)}{seen}{noise}{note}".rstrip())
    for warning in result.get("warnings") or []:
        lines.append(f"[!] {warning}")
    if result.get("next_offset") is not None:
        lines.append(f"more entities: type 'more' (offset {result['next_offset']})")
    elif result.get("next_cursor") or result.get("next_page"):
        lines.append("more results: type 'more'")
    quota = result.get("quota") or {}
    spent = []
    for name, q in quota.items():
        if isinstance(q, dict) and isinstance(q.get("remaining"), dict):
            spent.append(f"{name} " + ", ".join(f"{w} {left} left" for w, left in q["remaining"].items()))
    if spent:
        lines.append("budget: " + "; ".join(spent))
    if isinstance(result.get("case"), dict):
        case = result["case"]
        if "added" in case:
            lines.append(f"case '{case.get('name')}': +{case.get('added')} entities")
        else:
            lines.append(_case_summary(case))
    return colorize_report("\n".join(lines), use_color)


def format_shodan_scan(result: dict[str, Any], use_color: bool = False, full: bool = False) -> str:
    """Console rendering of service.shodan_scan / shodan_scan_status: plan or scan state, then the
    services Shodan reports per scanned IP (port, product, title, certificate, CVEs)."""
    tool = str(result.get("tool") or "shodan_scan")
    lines = [f"=== {tool.upper().replace('_', ' ')} ===  [{result.get('target') or '-'}]"]
    if result.get("error"):
        lines.append(f"error: {result['error']}")
        if result.get("detail"):
            lines.append(f"  {result['detail']}")
    for item in result.get("skipped") or []:
        if isinstance(item, dict):
            lines.append(f"  skipped {item.get('ip')}: {item.get('reason')}")
    if result.get("candidate_ips"):
        lines.append(f"  candidate IPs: {', '.join(result['candidate_ips'])}")
    plan = result.get("plan") or {}
    if plan and result.get("dry_run"):
        lines.append(f"plan: {len(plan.get('ips') or [])} IP(s) {', '.join(plan.get('ips') or [])}; "
                     f"{plan.get('credits_needed')} scan credit(s); account left {plan.get('scan_credits_left')}")
    data = ((result.get("results") or {}).get("shodan") or {}).get("data") or {}
    scan = data.get("scan") or {}
    if scan:
        bits = [f"scan {scan.get('id')}", f"status {scan.get('status') or '?'}"]
        if scan.get("count") is not None:
            bits.append(f"{scan['count']} IP(s)")
        if scan.get("credits_left") is not None:
            bits.append(f"scan credits left {scan['credits_left']}")
        if scan.get("created") or scan.get("submitted_at"):
            bits.append(f"created {str(scan.get('created') or scan.get('submitted_at'))[:19]}")
        lines.append("  ".join(bits))
    for ip, host in (data.get("hosts") or {}).items():
        if not isinstance(host, dict):
            continue
        lines.append("")
        if host.get("error"):
            lines.append(f"[{ip}] error: {host['error']}")
            continue
        head = f"[{ip}]"
        if host.get("org"):
            head += f" {host['org']}"
        if host.get("last_update"):
            head += f"  updated {str(host['last_update'])[:19]}"
        if host.get("services_seen_by_scan") is not None:
            head += f"  ({host['services_seen_by_scan']} banner(s) from this scan)"
        lines.append(head)
        if host.get("hostnames"):
            lines.append(f"  hostnames: {', '.join(str(h) for h in host['hostnames'][:8])}")
        services = host.get("services") or []
        if not services:
            lines.append("  no services reported")
        for row in services if full else services[:25]:
            port = f"{row.get('port')}/{row.get('transport') or 'tcp'}"
            what = " ".join(str(row[k]) for k in ("product", "version") if row.get(k)) or row.get("server") or ""
            cells = [f"{port:<10}", ("* " if row.get("new_in_scan") else "  ") + _short(what, 40)]
            if row.get("title"):
                cells.append(f"title={_short(row['title'], 50)}")
            elif row.get("banner"):
                cells.append(f"banner={_short(row['banner'], 50)}")
            if row.get("status"):
                cells.append(f"http {row['status']}")
            if row.get("cert_cn"):
                cells.append(f"cert={_short(row['cert_cn'], 40)}")
            if row.get("vulns"):
                cells.append(f"CVEs: {', '.join(row['vulns'][:5])}" + (" ..." if len(row["vulns"]) > 5 else ""))
            lines.append("  " + "  ".join(c for c in cells if c.strip()))
        if not full and len(services) > 25:
            lines.append(f"  ... {len(services) - 25} more ('full' or --json shows all)")
        if host.get("vulns"):
            lines.append(f"  host CVEs ({len(host['vulns'])}): {', '.join(host['vulns'][:10])}")
        if any(r.get("new_in_scan") for r in services):
            lines.append("  * = banner collected by this scan")
    entities = result.get("entities") or []
    if entities:
        lines.append("")
        lines.append(f"=== ENTITIES ===  [{len(entities)} of {result.get('entity_count') or len(entities)}]")
        for item in entities[:50]:
            lines.append(f"  {str(item.get('type', '')):<8} {_short(item.get('value', ''), 60)}  {_short(item.get('relation') or '', 70)}")
    for warning in result.get("warnings") or []:
        lines.append(f"[!] {warning}")
    quota = result.get("quota") or {}
    remaining = ((quota.get("shodan_scan") or {}).get("remaining") or {}).get("month")
    if remaining is not None:
        lines.append(f"budget: shodan_scan month {remaining} left")
    if isinstance(result.get("case"), dict) and "added" in result["case"]:
        lines.append(f"case '{result['case'].get('name')}': +{result['case'].get('added')} entities")
    return colorize_report("\n".join(lines), use_color)


def _vt_file_lines(data: dict[str, Any], entities: list[dict[str, Any]], full: bool) -> list[str]:
    """Body of a vt_file report (console)."""
    out: list[str] = []
    label = f"  {data['threat_label']}" if data.get("threat_label") else ""
    out.append(f"- detections: {data.get('detections') or '-'}{label}")
    out.append(f"- {data.get('file_type') or '?'}, {data.get('size') or '?'} B   sha256 {data.get('sha256')}")
    if data.get("md5") or data.get("sha1"):
        out.append(f"- md5 {data.get('md5') or '?'}  sha1 {data.get('sha1') or '?'}")
    out.append(f"- first submitted {str(data.get('first_submission') or '?')[:10]}, "
               f"last {str(data.get('last_submission') or '?')[:10]}"
               + (f", first seen in the wild {str(data['first_seen_itw'])[:10]}" if data.get("first_seen_itw") else "")
               + (f", {data['times_submitted']} submissions" if data.get("times_submitted") else ""))
    names = data.get("names") or []
    if names:
        shown = names if full else names[:8]
        more = f" (+{data.get('names_total', len(names)) - len(shown)} more)" if data.get("names_total", len(names)) > len(shown) else ""
        out.append(f"- names: {', '.join(shown)}{more}")
    if data.get("tags"):
        out.append(f"- tags: {', '.join(data['tags'])}")
    pe = data.get("pe_info") or {}
    if pe:
        out.append("- pe: " + ", ".join(f"{k} {v}" for k, v in pe.items()))
    sig = data.get("signature") or {}
    if sig:
        signer = (sig.get("signers_details") or [{}])[0]
        out.append(f"- signature: verified={sig.get('verified') or '?'}  signers: {sig.get('signers') or '?'}")
        if signer.get("thumbprint"):
            out.append(f"    first signer thumbprint {signer['thumbprint']}  serial {signer.get('serial number') or '?'}")
        for key in ("product", "description", "original name", "file version"):
            if sig.get(key):
                out.append(f"    {key}: {sig[key]}")
    for block in ("installer_info", "exiftool"):
        meta = data.get(block)
        if isinstance(meta, dict) and meta:
            out.append(f"- {block}:")
            items = list(meta.items())
            for key, value in items if full else items[:20]:
                out.append(f"    {key}: {value}")
            if not full and len(items) > 20:
                out.append(f"    ... {len(items) - 20} more (full)")
    if data.get("yara_rules"):
        out.append(f"- yara: {', '.join(data['yara_rules'])}")
    for finding in (data.get("malicious_or_suspicious_findings") or [])[: None if full else 8]:
        out.append(f"    {finding.get('engine')}: {finding.get('result') or finding.get('category')}")
    hosts = [e for e in entities if e.get("type") != "hash" and "file metadata" in str(e.get("relation"))]
    if hosts:
        out.append("- named in metadata:")
        for e in hosts:
            out.append(f"    {e['type']:<6} {e['value']}  ({e.get('relation', '')})")
    out.append(f"- {data.get('link')}")
    return out


_BEHAVIOUR_SECTIONS = (
    ("command_executions", "command lines"), ("processes_created", "processes created"),
    ("services_created", "services created"), ("services_started", "services started"),
    ("mutexes_created", "mutexes"), ("registry_keys_set", "registry keys set"),
)


def _vt_behaviour_lines(data: dict[str, Any], configs: Any, full: bool) -> list[str]:
    """Sandbox behaviour block of a vt_file report (console)."""
    out = ["=== SANDBOX BEHAVIOUR (VirusTotal, merged) ==="]
    if not data.get("found"):
        out.append(f"- {data.get('note') or 'no sandbox reports'}")
        return out
    if data.get("sandboxes"):
        out.append(f"- sandboxes with a verdict: {', '.join(data['sandboxes'])}")
    for config in configs or []:
        fields = ", ".join(f"{k} {', '.join(map(str, v)) if isinstance(v, list) else v}"
                           for k, v in config.items()
                           if k not in ("tool", "sources", "inferred", "evidence") and v not in (None, "", []))
        inferred = " (INFERRED)" if config.get("inferred") else ""
        out.append(f"- REMOTE ACCESS {config.get('tool')}{inferred}: {fields}")
        if config.get("relay_host", "") is None and not config.get("relay_candidates"):
            out.append("    relay not found in sandbox data")
        if config.get("sources"):
            out.append(f"    from: {', '.join(config['sources'])}")
        for item in config.get("evidence") or []:
            where = "/".join(x for x in (item.get("source"), item.get("field")) if x)
            out.append(f"    evidence{f' [{where}]' if where else ''}: {item.get('text')}")
    reports = data.get("sandbox_reports") or {}
    if reports.get("fetched"):
        out.append(f"- per-sandbox reports: {', '.join(reports.get('sandboxes') or []) or 'none'}"
                   + (f" (remote-access data from {', '.join(reports['contributed_remote_access'])})"
                      if reports.get("contributed_remote_access") else ""))
    elif reports.get("error"):
        out.append(f"- per-sandbox reports: error {reports['error']}")
    totals = data.get("totals") or {}
    limit = None if full else 10

    def section(name: str, label: str, rows: list[str]) -> None:
        if not rows:
            return
        total = totals.get(name, len(rows))
        out.append(f"- {label} ({total}):")
        out.extend(f"    {row}" for row in rows[:limit])
        if limit is not None and total > limit:
            out.append(f"    ... {total - limit} more (full)")

    for name, label in _BEHAVIOUR_SECTIONS[:4]:
        section(name, label, data.get(name) or [])
    section("dns_lookups", "DNS lookups", [f"{r.get('hostname')} -> {', '.join(r.get('resolved_ips') or []) or '-'}"
                                           + ("  [background]" if r.get("background") else "")
                                           for r in data.get("dns_lookups") or []])
    section("ip_traffic", "IP traffic", [f"{r.get('ip')}:{r.get('port')} {r.get('protocol') or ''}".rstrip()
                                         for r in data.get("ip_traffic") or []])
    section("http_conversations", "HTTP", [f"{r.get('method') or '?'} {r.get('url')} -> {r.get('status') or '?'}"
                                           for r in data.get("http_conversations") or []])
    for name, label in _BEHAVIOUR_SECTIONS[4:]:
        section(name, label, data.get(name) or [])
    if data.get("mitre_attack_techniques"):
        out.append(f"- MITRE ATT&CK: {', '.join(data['mitre_attack_techniques'])}")
    return out


def format_vt_relations(result: dict[str, Any], use_color: bool = False, full: bool = False) -> str:
    """Console rendering of a service.vt_relations / vt_download envelope."""
    lines = [f"=== VIRUSTOTAL {result.get('tool', '').upper().replace('_', ' ')} ===  [{result.get('target')}]"]
    if result.get("error"):
        lines.append(f"- error: {result['error']}")
    for rel, entry in (result.get("results") or {}).items():
        data = (entry or {}).get("data") or {}
        if result.get("tool") == "vt_file":
            if rel == "virustotal_behaviour":
                if not entry.get("error"):
                    lines.extend(_vt_behaviour_lines(data, result.get("remote_access"), full))
            elif not entry.get("error"):
                lines.extend(_vt_file_lines(data, result.get("entities") or [], full))
            continue
        if result.get("tool") == "vt_download":
            if data.get("evidence"):
                lines.append(f"- saved: {data['evidence'].get('body_path')}")
                lines.append(f"- sha256 {data.get('sha256')}  md5 {data.get('md5')}  size {data.get('size')}")
                lines.append(f"- {data.get('link')}")
            continue
        if entry.get("error"):
            lines.append(f"[{rel}] error: {entry['error']}")
            continue
        total = data.get("total")
        lines.append(f"[{rel}] {data.get('relation', '')}: {total if total is not None else '?'} total, "
                     f"{data.get('detected_in_page', 0)} of {data.get('returned', 0)} shown detected")
        items = data.get("items") or []
        for item in items if full else items[:10]:
            det = item.get("detections") or "-"
            if item.get("type") == "file":
                label = f" {item['threat_label']}" if item.get("threat_label") else ""
                dl = " [downloadable]" if item.get("downloadable") else ""
                lines.append(f"  {det:>7} {item.get('sha256')} {item.get('name') or '?'} "
                             f"({item.get('file_type') or '?'}, {item.get('size') or '?'} B, "
                             f"first {str(item.get('first_submission') or '?')[:10]}){label}{dl}")
            elif item.get("type") == "resolution":
                other = item.get("ip") if data.get("target_kind") == "domain" else item.get("domain")
                other_det = item.get("ip_detections") if data.get("target_kind") == "domain" else item.get("domain_detections")
                lines.append(f"  {other_det or '-':>7} {other}  last resolved "
                             f"{str(item.get('last_resolved') or '?')[:10]}")
            else:
                value = item.get("domain") or item.get("ip") or item.get("url") or item.get("id")
                extra = item.get("as_owner") or item.get("registrar") or ""
                lines.append(f"  {det:>7} {value} {extra}".rstrip())
    for warning in result.get("warnings") or []:
        lines.append(f"! {warning}")
    return colorize_report("\n".join(lines), use_color)


def format_enrichment_report(enrichment_data: dict, full: bool = False) -> str:
    """Text report of enrichment results; full=True lifts every display cap."""
    from stealthops.enrichment_render import EnrichmentRenderer  # imports this module: no cycle at load

    return EnrichmentRenderer(full).render(enrichment_data)
