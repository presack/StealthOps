"""CLI output formatting for StealthOps."""

from __future__ import annotations

import ctypes
import os
import sys
from datetime import datetime, timezone
from typing import Any, Callable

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
    for field in ["query", "canonical_name", "derived_domain", "aliases", "addresses", "address_lookup_error"]:
        if field in address_data:
            value = address_data[field]
            if isinstance(value, list):
                value = ", ".join(str(v) for v in value) if value else "-"
            lines.append(f"{human_label(field)}: {value}")

    lines.append("")
    lines.append("=== WHOIS ===  [source: whois <domain>]")
    whois_record = str(whois_data.get("domain_whois_record", "")).strip()
    whois_error = str(whois_data.get("whois_error", "")).strip()
    whois_sparse = str(whois_data.get("whois_sparse_warning", "")).strip()
    if whois_record:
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

    lines.append("")
    lines.append("=== DNS SUMMARY ===  [source: dns query A/AAAA]")
    lines.append(f"domain: {dns_data.get('domain', '-')}")
    lines.append(f"A: {', '.join(dns_data.get('a', [])) or '-'}")
    lines.append(f"AAAA: {', '.join(dns_data.get('aaaa', [])) or '-'}")

    lines.append("")
    lines.append("=== MX RECORDS ===  [source: dns query MX]")
    lines.append(f"Domain: {mx_data.get('domain', '-')}")
    mx_records = mx_data.get("mx", [])
    if mx_records:
        for entry in mx_records:
            lines.append(f"- {entry.get('priority', '-')}: {entry.get('host', '-')}")
    else:
        lines.append("- none")
    if "mx_warning" in mx_data:
        lines.append(f"mx_warning: {mx_data.get('mx_warning')}")
    if "mx_error" in mx_data:
        lines.append(f"mx_error: {mx_data.get('mx_error')}")

    tenant_data = result.get("tenant")
    if isinstance(tenant_data, dict):
        from stealthops.cloud_tenant import format_lines as _tenant_lines
        lines.append("")
        lines.append("=== CLOUD TENANT ===  [source: login.microsoftonline.com + DNS]")
        lines.extend(_tenant_lines(tenant_data))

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

    lines.append("")
    lines.append("=== NS RECORDS ===  [source: dns query NS]")
    ns_records = dns_data.get("ns", [])
    if ns_records:
        for value in ns_records:
            lines.append(f"- {value}")
    else:
        lines.append("- none")

    lines.append("")
    lines.append("=== TXT RECORDS ===  [source: dns query TXT]")
    txt_records = dns_data.get("txt", [])
    if txt_records:
        for value in txt_records:
            lines.append(f"- {value}")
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


def _data_lines(data: Any, full: bool, indent: str = "  ") -> list[str]:
    """Generic, compact rendering of one source's `data` block."""
    if not isinstance(data, dict):
        return [f"{indent}{_short(data)}"] if data not in (None, "", [], {}) else []
    out: list[str] = []
    scalars = [f"{k}={_short(v, 40)}" for k, v in data.items()
               if not isinstance(v, (dict, list)) and v not in (None, "") and not str(k).startswith("_")
               and k != "source"]
    if scalars:
        out.append(indent + "  ".join(scalars))
    for key, value in data.items():
        if str(key).startswith("_") or value in (None, [], {}):
            continue
        if isinstance(value, list):
            rows = value if full else value[:10]
            more = "" if full or len(value) <= 10 else f" (first 10 of {len(value)}; 'full' shows all)"
            out.append(f"{indent}{key}: {len(value)}{more}")
            for row in rows:
                if isinstance(row, dict):
                    cells = [f"{k}={_short(v, 50)}" for k, v in row.items()
                             if not isinstance(v, (dict, list)) and v not in (None, "")][:6]
                    out.append(f"{indent}  - {'  '.join(cells)}")
                else:
                    out.append(f"{indent}  - {_short(row)}")
        elif isinstance(value, dict):
            inner = [f"{k}={_short(v, 40)}" for k, v in value.items() if not isinstance(v, (dict, list)) and v not in (None, "")]
            if inner:
                out.append(f"{indent}{key}: {'  '.join(inner[:8])}")
            grouped = {k: v for k, v in value.items() if isinstance(v, list) and v and isinstance(v[0], dict)}
            if grouped:  # e.g. per-port history spans: {"443/tcp": [{first_seen, last_seen, title, ...}]}
                out.append(f"{indent}{key}:")
                for sub, rows in grouped.items():
                    shown = rows if full else rows[-5:]
                    more = "" if full or len(rows) <= 5 else f" (last 5 of {len(rows)}; 'full' shows all)"
                    out.append(f"{indent}  {sub}{more}")
                    for row in shown:
                        cells = [f"{k}={_short(v, 50)}" for k, v in row.items()
                                 if not isinstance(v, (dict, list)) and v not in (None, "")][:9]
                        out.append(f"{indent}    - {'  '.join(cells)}")
    return out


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
    extras = [f"{k}: {_short(v)}" for k, v in result.items()
              if k not in _ENVELOPE_STANDARD and not k.startswith("_") and not isinstance(v, dict)
              and v not in (None, "", [])]
    lines.extend(extras)
    for source, entry in (result.get("results") or {}).items():
        if not isinstance(entry, dict):
            continue
        state = "error" if entry.get("error") and not entry.get("ok") else "ok"
        cached = " (cached)" if entry.get("cached_at") else ""
        lines.append("")
        lines.append(f"[{source}] {state}{cached}" + (f": {entry['error']}" if entry.get("error") else ""))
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
            lines.append(f"  {tier}{str(item.get('type', '')):<8} {_short(item.get('value', ''), 60):<{width}}  "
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


def format_vt_relations(result: dict[str, Any], use_color: bool = False, full: bool = False) -> str:
    """Console rendering of a service.vt_relations / vt_download envelope."""
    lines = [f"=== VIRUSTOTAL {result.get('tool', '').upper().replace('_', ' ')} ===  [{result.get('target')}]"]
    if result.get("error"):
        lines.append(f"- error: {result['error']}")
    for rel, entry in (result.get("results") or {}).items():
        data = (entry or {}).get("data") or {}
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
            else:
                value = item.get("domain") or item.get("ip") or item.get("url") or item.get("id")
                extra = item.get("as_owner") or item.get("registrar") or ""
                lines.append(f"  {det:>7} {value} {extra}".rstrip())
    for warning in result.get("warnings") or []:
        lines.append(f"! {warning}")
    return colorize_report("\n".join(lines), use_color)


def format_enrichment_report(enrichment_data: dict, full: bool = False) -> str:
    def ts_to_iso(value: object) -> str:
        try:
            ts = int(value)
            return datetime.fromtimestamp(ts, tz=timezone.utc).strftime("%Y-%m-%d %H:%M:%SZ")
        except Exception:
            return str(value)

    def color_severity(text: str, severity: str, use_color: bool) -> str:
        if not use_color:
            return text
        if severity == "high":
            return _c(True, text, "91")
        if severity == "medium":
            return _c(True, text, "93")
        if severity == "low":
            return _c(True, text, "92")
        return text

    def append_summary(payload: dict, lines: list[str]) -> None:
        summary = payload.get("summary")
        if summary:
            lines.append(f"- summary: {summary}")

    def is_list_of_dicts(value: object) -> bool:
        return isinstance(value, list) and bool(value) and all(isinstance(v, dict) for v in value)

    def select_table_columns(rows: list[dict], provider: str = "", label: str = "") -> list[str]:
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
            ("viewdns", "reverseip_domains"): ["domain", "last_resolved"],
            ("viewdns", "reverse_mx_domains"): ["mx", "domain", "last_resolved"],
            ("viewdns", "reverse_ns_domains"): ["ns", "domain", "last_resolved"],
            ("viewdns", "reverse_whois_domains"): ["query", "domain", "last_resolved"],
            ("viewdns", "spam_db_hits"): ["name", "host", "ip", "lastseen", "type"],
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

    def render_dict_list_table(lines: list[str], label: str, rows: list[dict], cap: int = 25, provider: str = "") -> None:
        if not rows:
            return
        if full:
            cap = 10_000
        shown = rows[:cap]
        cols = select_table_columns(shown, provider=provider, label=label)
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

    def render_list_field(lines: list[str], label: str, value: list, cap: int = 30, provider: str = "") -> None:
        if not isinstance(value, list) or not value:
            return
        if full:
            cap = 10_000
        if is_list_of_dicts(value):
            render_dict_list_table(lines, label, value, cap=cap, provider=provider)
            return
        display = [str(v) for v in value[:cap]]
        tail = f" ... (+{len(value)-cap} more)" if len(value) > cap else ""
        lines.append(f"- {label}: {', '.join(display)}{tail}")

    def provider_header(name: str, use_color: bool) -> str:
        if not use_color:
            return f"[{name}]"
        palette = {
            "virustotal": "91", "abuseipdb": "31;103", "greynoise": "30;107", "censys": "96",
            "shodan": "94", "spur": "95", "mxtoolbox": "92", "viewdns": "93",
            "dnsdb": "96;44", "dnsdumpster": "36", "securitytrails": "34;103",
            "spamhaus": "97;41", "ripestat": "36;44", "wayback": "33", "crtsh": "32", "validin": "35;107",
        }
        return _c(True, f"[{name}]", palette.get(name, "97"))

    def vt_render(provider: str, payload: dict, lines: list[str], use_color: bool) -> None:
        lines.append(provider_header(provider, use_color))
        append_summary(payload, lines)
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
            rep_text = color_severity(str(reputation), rep_sev, use_color)
            lines.append(f"- reputation: {rep_text}")
        stats = payload.get("last_analysis_stats", {})
        if isinstance(stats, dict) and stats:
            malicious = int(stats.get("malicious", 0) or 0)
            suspicious = int(stats.get("suspicious", 0) or 0)
            harmless = int(stats.get("harmless", 0) or 0)
            undetected = int(stats.get("undetected", 0) or 0)
            timeout = int(stats.get("timeout", 0) or 0)
            lines.append("- detection summary:")
            lines.append(f"  malicious: {color_severity(str(malicious), 'high', use_color)}")
            lines.append(f"  suspicious: {color_severity(str(suspicious), 'medium', use_color)}")
            lines.append(f"  harmless: {color_severity(str(harmless), 'low', use_color)}")
            lines.append(f"  undetected: {undetected}")
            lines.append(f"  timeout: {timeout}")
        votes = payload.get("total_votes", {})
        if isinstance(votes, dict) and votes:
            mal_votes = int(votes.get("malicious", 0) or 0)
            harmless_votes = int(votes.get("harmless", 0) or 0)
            lines.append("- community votes:")
            lines.append(f"  malicious: {color_severity(str(mal_votes), 'high', use_color)}")
            lines.append(f"  harmless: {color_severity(str(harmless_votes), 'low', use_color)}")
        mal_count = int(stats.get("malicious", 0) or 0) if isinstance(stats, dict) else 0
        susp_count = int(stats.get("suspicious", 0) or 0) if isinstance(stats, dict) else 0
        rep_num = int(reputation) if reputation is not None else 0
        vt_risk = "high" if mal_count > 0 or rep_num < 0 else ("medium" if susp_count > 0 else "low")
        lines.append(
            f"- risk: {color_severity(vt_risk, 'high' if vt_risk == 'high' else ('medium' if vt_risk == 'medium' else 'low'), use_color)} "
            f"(malicious={mal_count}, suspicious={susp_count}, reputation={rep_num})"
        )
        findings = payload.get("malicious_or_suspicious_findings", [])
        if isinstance(findings, list) and findings:
            render_dict_list_table(lines, "findings", [v for v in findings if isinstance(v, dict)], cap=30, provider=provider)
        if payload.get("whois_date") not in (None, ""):
            lines.append(f"- whois_date: {ts_to_iso(payload.get('whois_date'))}")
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

    def censys_render(provider: str, payload: dict, lines: list[str], use_color: bool) -> None:
        lines.append(provider_header(provider, use_color))
        append_summary(payload, lines)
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
            render_list_field(lines, "sample_hosts", payload.get("sample_hosts", []), cap=20, provider=provider)
            render_list_field(lines, "sample_orgs", payload.get("sample_orgs", []), cap=20, provider=provider)
            render_list_field(lines, "sample_countries", payload.get("sample_countries", []), cap=20, provider=provider)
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
                    render_list_field(lines, f"{label} sample", sample, cap=10, provider=provider)
                elif payload.get(f"{label}_error"):
                    lines.append(f"- {label}: error {payload.get(label + '_error')}")
            render_list_field(lines, "subdomains", payload.get("subdomains", []), cap=30, provider=provider)
            render_list_field(lines, "other_hostnames (contain the name, not under it)",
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
            render_list_field(lines, "services", payload["services"], cap=20, provider=provider)
            names = payload.get("forward_dns_names") or []
            render_list_field(lines, "forward_dns_names (resolve to this IP)", names, cap=20, provider=provider)
            vulns = payload.get("vulnerabilities") or {}
            if vulns:
                capped = " (Censys lists at most 50 per service)" if vulns.get("per_service_cap_hit") else ""
                lines.append(f"- vulnerabilities: {vulns.get('count')} matched by version, {vulns.get('kev')} on CISA KEV{capped}")
                render_list_field(lines, "top vulnerabilities", vulns.get("top") or [], cap=10, provider=provider)
            if payload.get("link"):
                lines.append(f"- link: {payload['link']}")
            return
        service_count = int(payload.get("service_count", 0) or 0)
        sev = "high" if service_count >= 20 else ("medium" if service_count >= 5 else "low")
        lines.append(f"- service_count: {color_severity(str(service_count), sev, use_color)}")
        top_services = payload.get("top_services", [])
        if isinstance(top_services, list) and top_services:
            lines.append("- top_services:")
            for svc in (top_services if full else top_services[:12]):
                lines.append(f"  - {svc}")
        sample_ports = payload.get("sample_ports", [])
        if isinstance(sample_ports, list) and sample_ports:
            lines.append(f"- sample_ports: {', '.join(str(p) for p in sample_ports)}")
        result_keys = payload.get("result_keys", [])
        if isinstance(result_keys, list) and result_keys:
            lines.append(f"- result_keys: {', '.join(str(k) for k in result_keys)}")

    def shodan_render(provider: str, payload: dict, lines: list[str], use_color: bool) -> None:
        lines.append(provider_header(provider, use_color))
        append_summary(payload, lines)
        if payload.get("error"):
            lines.append(f"- error: {payload.get('error')}")
        if str(payload.get("target_type")) == "asn":
            for key in ("target_type", "asn", "query", "total_matches", "sample_count"):
                value = payload.get(key)
                if value in (None, "", []):
                    continue
                lines.append(f"- {key}: {value}")
            render_list_field(lines, "top_orgs", payload.get("top_orgs", []), cap=10, provider=provider)
            render_list_field(lines, "top_countries", payload.get("top_countries", []), cap=10, provider=provider)
            render_list_field(lines, "top_ports", payload.get("top_ports", []), cap=10, provider=provider)
            render_list_field(lines, "sample_hosts", payload.get("sample_hosts", []), cap=12, provider=provider)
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
                for h in (hosts if full else hosts[:12]):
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
                        bits.append(color_severity(f"{len(h['vulns'])} CVEs ({', '.join(h['vulns'][:3])})",
                                                   "high", use_color))
                    lines.append("  - " + " | ".join(bits))
                shown = len(hosts) if full else min(len(hosts), 12)
                hidden = len(hosts) - shown + int(payload.get("hosts_not_shown") or 0)
                if hidden > 0:
                    lines.append(f"  ... (+{hidden} more hosts{'' if full else ', `full` shows them'})")
            notable = payload.get("notable_services") or []
            if notable:
                lines.append("- non-web services:")
                lines.extend(f"  - {n}" for n in (notable if full else notable[:10]))
            render_list_field(lines, "subdomains", payload.get("subdomains", []), cap=15, provider=provider)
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
            lines.append(f"- ports ({len(ports)}): {', '.join(str(p) for p in (ports if full else ports[:20]))}")
        open_count = int(payload.get("open_port_count", 0) or 0)
        lines.append(
            f"- open_port_count: {color_severity(str(open_count), 'high' if open_count >= 20 else ('medium' if open_count >= 5 else 'low'), use_color)}"
        )
        vuln_count = int(payload.get("vuln_count", 0) or 0)
        lines.append(f"- vuln_count: {color_severity(str(vuln_count), 'high' if vuln_count > 0 else 'low', use_color)}")
        hostnames = payload.get("hostnames", [])
        if isinstance(hostnames, list) and hostnames:
            lines.append(f"- hostnames: {', '.join(str(v) for v in hostnames)}")
        tags = payload.get("tags", [])
        if isinstance(tags, list) and tags:
            lines.append(f"- tags: {', '.join(str(v) for v in tags)}")
        preview = payload.get("service_preview", [])
        if isinstance(preview, list) and preview:
            lines.append("- service_preview:")
            for item in (preview if full else preview[:8]):
                lines.append(f"  - {item}")

    def spur_render(provider: str, payload: dict, lines: list[str], use_color: bool) -> None:
        lines.append(provider_header(provider, use_color))
        append_summary(payload, lines)
        risk_level = str(payload.get("risk_level", "low"))
        sev = "high" if risk_level == "high" else ("medium" if risk_level == "medium" else "low")
        lines.append(f"- risk_level: {color_severity(risk_level, sev, use_color)}")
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

    def abuseipdb_render(provider: str, payload: dict, lines: list[str], use_color: bool) -> None:
        lines.append(provider_header(provider, use_color))
        append_summary(payload, lines)
        score = int(payload.get("abuse_confidence_score", 0) or 0)
        risk_level = str(payload.get("risk_level", "low"))
        sev = "high" if risk_level == "high" else ("medium" if risk_level == "medium" else "low")
        lines.append(f"- risk_level: {color_severity(risk_level, sev, use_color)}")
        lines.append(f"- abuse_confidence_score: {color_severity(str(score), sev, use_color)}")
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
            shown = comments if full else comments[:5]
            lines.append(f"- report comments ({len(comments)} distinct patterns, most reported first; reporter-written, unverified):")
            for item in shown:
                when = str(item.get("last_reported_at") or "")[:10]
                times = item.get("times_reported") or 1
                suffix = f" (x{times})" if times > 1 else ""
                text = str(item.get("comment") or "")
                if not full and len(text) > 200:
                    text = text[:197] + "..."
                lines.append(f"  [{when}]{suffix} {text}")
            if not full and len(comments) > len(shown):
                lines.append(f"  ... (+{len(comments) - len(shown)} more; use 'full')")

    def otx_render(provider: str, payload: dict, lines: list[str], use_color: bool) -> None:
        lines.append(provider_header(provider, use_color))
        append_summary(payload, lines)
        if payload.get("error"):
            lines.append(f"- error: {payload.get('error')}")
            return
        risk_level = str(payload.get("risk_level", "low"))
        sev = "high" if risk_level == "high" else ("medium" if risk_level == "medium" else "low")
        lines.append(f"- risk_level: {color_severity(risk_level, sev, use_color)}")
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
                shown = values if full else values[:6]
                more = f" (+{len(values) - len(shown)} more)" if len(values) > len(shown) else ""
                lines.append(f"- {key}: {', '.join(str(v) for v in shown)}{more}")
        if payload.get("false_positive_reports"):
            lines.append(f"- false_positive_reports: {payload['false_positive_reports']}")
        pulses = payload.get("pulses") or []
        if pulses:
            shown = pulses if full else pulses[:5]
            lines.append(f"- top pulses (curated first):")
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
            if not full and len(pulses) > len(shown):
                lines.append(f"  ... (+{len(pulses) - len(shown)} more; use 'full')")

    def greynoise_render(provider: str, payload: dict, lines: list[str], use_color: bool) -> None:
        lines.append(provider_header(provider, use_color))
        append_summary(payload, lines)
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
        lines.append(f"- risk_level: {color_severity(risk_level, sev, use_color)}")
        if str(payload.get("target_type")) == "asn":
            for key in ("target_type", "asn", "query", "api_model", "total"):
                value = payload.get(key)
                if value in (None, "", []):
                    continue
                lines.append(f"- {key}: {value}")
            for key in ("classifications", "actors", "tags", "countries", "organizations", "operating_systems"):
                render_list_field(lines, key, payload.get(key, []), cap=20, provider=provider)
            if payload.get("fallback_error"):
                lines.append(f"- fallback_error: {payload.get('fallback_error')}")
            return
        for key in ("target_type", "ip", "classification", "noise", "riot", "name", "last_seen", "message"):
            value = payload.get(key)
            if value in (None, "", []):
                continue
            lines.append(f"- {key}: {value}")

    def dnsdumpster_render(provider: str, payload: dict, lines: list[str], use_color: bool) -> None:
        lines.append(provider_header(provider, use_color))
        append_summary(payload, lines)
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
                render_list_field(lines, label, value, cap=40, provider=provider)
        result_keys = payload.get("result_keys", [])
        if isinstance(result_keys, list) and result_keys:
            lines.append(f"- result_keys: {', '.join(str(v) for v in result_keys)}")

    def dnsdb_render(provider: str, payload: dict, lines: list[str], use_color: bool) -> None:
        lines.append(provider_header(provider, use_color))
        append_summary(payload, lines)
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
                render_list_field(lines, label, value, cap=cap, provider=provider)
        if payload.get("subdomain_error"):
            lines.append(f"- subdomain_error: {payload.get('subdomain_error')}")

    def urlscan_render(provider: str, payload: dict, lines: list[str], use_color: bool) -> None:
        def trunc(text: object, max_len: int) -> str:
            value = str(text or "")
            if len(value) <= max_len:
                return value
            return value[: max_len - 3] + "..."

        lines.append(provider_header(provider, use_color))
        append_summary(payload, lines)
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
            max_rows = len(scans) if full else 20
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

    def securitytrails_render(provider: str, payload: dict, lines: list[str], use_color: bool) -> None:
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

        lines.append(provider_header(provider, use_color))
        append_summary(payload, lines)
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
            _a_cap, _ns_cap, _mx_cap, _txt_cap = (10_000, 10_000, 10_000, 10_000) if full else (12, 10, 10, 8)
            if a_records:
                lines.append(f"  A ({len(a_records)}): {', '.join(a_records[:_a_cap])}" + (f" ... (+{len(a_records)-_a_cap} more)" if len(a_records) > _a_cap else ""))
            if ns_records:
                lines.append(f"  NS ({len(ns_records)}): {', '.join(ns_records[:_ns_cap])}" + (f" ... (+{len(ns_records)-_ns_cap} more)" if len(ns_records) > _ns_cap else ""))
            if mx_records:
                lines.append(f"  MX ({len(mx_records)}): {', '.join(mx_records[:_mx_cap])}" + (f" ... (+{len(mx_records)-_mx_cap} more)" if len(mx_records) > _mx_cap else ""))
            if txt_records:
                shown_txt = txt_records if full else txt_records[:_txt_cap]
                preview = [v if len(v) <= 90 else v[:87] + "..." for v in shown_txt]
                lines.append(f"  TXT ({len(txt_records)}): " + " | ".join(preview) + (f" ... (+{len(txt_records)-_txt_cap} more)" if not full and len(txt_records) > _txt_cap else ""))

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
                cap_hs = 10_000 if full else 20
                lines.append("- high_signal_subdomains:")
                for item in high_signal[:cap_hs]:
                    lines.append(f"  - {item}")
                if len(high_signal) > cap_hs:
                    lines.append(f"  ... (+{len(high_signal)-cap_hs} more)")
            cap = 10_000 if full else 30
            lines.append("- subdomains:")
            for item in subdomains[:cap]:
                lines.append(f"  - {item}")
            if len(subdomains) > cap:
                lines.append(f"  ... (+{len(subdomains)-cap} more)")

        ip_history = [str(v).strip() for v in as_list(payload.get("ip_history")) if str(v).strip()]
        if ip_history:
            cap = 10_000 if full else 20
            lines.append("- ip_history:")
            for item in ip_history[:cap]:
                lines.append(f"  - {item}")
            if len(ip_history) > cap:
                lines.append(f"  ... (+{len(ip_history)-cap} more)")
        for key in ("subdomains_error", "ip_history_error"):
            value = payload.get(key)
            if value:
                lines.append(f"- {key}: {value}")

    def viewdns_render(provider: str, payload: dict, lines: list[str], use_color: bool) -> None:
        lines.append(provider_header(provider, use_color))
        append_summary(payload, lines)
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
            "abuse_contact_count", "spam_db_hit_count", "spam_db_listed", "pivot_lookups_skipped",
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
                render_list_field(lines, label, value, cap=cap, provider=provider)
        for key in (
            "subdomains_error", "ip_history_error", "reverseip_error", "dnsrecord_error",
            "abuse_contact_error", "spam_db_error", "reverse_whois_error",
        ):
            value = payload.get(key)
            if value:
                lines.append(f"- {key}: {value}")

    def mxtoolbox_render(provider: str, payload: dict, lines: list[str], use_color: bool) -> None:
        lines.append(f"[{provider}]")
        append_summary(payload, lines)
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
        lines.append(f"- failed_count: {color_severity(str(failed), 'high' if failed else 'low', use_color)}")
        lines.append(f"- warning_count: {color_severity(str(warnings), 'medium' if warnings else 'low', use_color)}")
        lines.append(f"- passed_count: {color_severity(str(passed), 'low', use_color)}")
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
                    + f": failed={color_severity(str(fc), 'high' if fc else 'low', use_color)}, "
                    + f"warning={color_severity(str(wc), 'medium' if wc else 'low', use_color)}, "
                    + f"passed={color_severity(str(pc), 'low', use_color)}"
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
                    lines.append(f"  - {color_severity(str(item), sev, use_color)}")

    def spamhaus_render(provider: str, payload: dict, lines: list[str], use_color: bool) -> None:
        lines.append(provider_header(provider, use_color))
        append_summary(payload, lines)
        listed = bool(payload.get("listed"))
        listed_text = color_severity("yes" if listed else "no", "high" if listed else "low", use_color)
        for key in ("target_type", "asn", "listed", "as_name", "domain", "country_code", "rir"):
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

    def ripestat_render(provider: str, payload: dict, lines: list[str], use_color: bool) -> None:
        lines.append(provider_header(provider, use_color))
        append_summary(payload, lines)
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
                lines.append(f"- {color_severity('possible_leased_space', 'medium', use_color)}: "
                             f"{payload.get('leasing_note')}")
            render_list_field(lines, "leasing_signals", payload.get("leasing_signals", []), cap=10, provider=provider)
            render_list_field(lines, "abuse_contacts", payload.get("abuse_contacts", []), cap=10, provider=provider)
            render_list_field(lines, "networks", payload.get("networks", []), cap=10, provider=provider)
            render_list_field(lines, "route_objects", payload.get("route_objects", []), cap=10, provider=provider)
            render_list_field(lines, "origin_history", payload.get("origin_history", []), cap=15, provider=provider)
            for key in sorted(k for k in payload if k.endswith("_error")):
                lines.append(f"- {key}: {payload.get(key)}")
            return
        risk_level = str(payload.get("risk_level", "low"))
        sev = "high" if risk_level == "high" else ("medium" if risk_level == "medium" else "low")
        lines.append(f"- risk_level: {color_severity(risk_level, sev, use_color)}")
        for key in ("target_type", "asn", "resource", "holder", "country", "rir", "is_announced", "is_visible", "originating", "observed_upstreams", "announced_prefix_count"):
            value = payload.get(key)
            if value in (None, "", []):
                continue
            if key == "asn":
                lines.append(f"- {key}: AS{value}")
            else:
                lines.append(f"- {key}: {value}")
        render_list_field(lines, "abuse_contacts", payload.get("abuse_contacts", []), cap=15, provider=provider)
        render_list_field(lines, "announced_prefixes", payload.get("announced_prefixes", []), cap=25, provider=provider)
        for key in ("abuse_contacts_error", "routing_status_error", "announced_prefixes_error"):
            if payload.get(key):
                lines.append(f"- {key}: {payload.get(key)}")

    def wayback_render(provider: str, payload: dict, lines: list[str], use_color: bool) -> None:
        lines.append(provider_header(provider, use_color))
        append_summary(payload, lines)
        if payload.get("error"):
            lines.append(f"- error: {payload.get('error')}")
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
        render_list_field(lines, "subdomains", payload.get("subdomains", []), cap=50, provider=provider)
        render_list_field(lines, "notable_subdomains", payload.get("notable_subdomains", []), cap=20, provider=provider)
        render_list_field(lines, "notable_paths", payload.get("notable_paths", []), cap=20, provider=provider)
        for key in ("timeline_error", "url_discovery_error"):
            if payload.get(key):
                lines.append(f"- {key}: {payload[key]}")

    def validin_render(provider: str, payload: dict, lines: list[str], use_color: bool) -> None:
        lines.append(provider_header(provider, use_color))
        append_summary(payload, lines)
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
        render_list_field(lines, "history", payload.get("history", []), cap=25, provider=provider)
        render_list_field(lines, "resolved_domains", payload.get("resolved_domains", []), cap=25, provider=provider)
        render_list_field(lines, "nameserver_for", payload.get("nameserver_for", []), cap=15, provider=provider)
        render_list_field(lines, "pivots", payload.get("pivots", []), cap=25, provider=provider)
        if payload.get("pivots_error"):
            lines.append(f"- pivots_error: {payload['pivots_error']}")

    use_color = bool(enrichment_data.get("_use_color"))
    lines: list[str] = []
    lines.append("=== ENRICHMENT ONLY ===  [source: optional provider APIs]")
    lines.append(f"Selection: {', '.join(enrichment_data.get('selection', [])) or '-'}")
    lines.append(f"Resolved: {', '.join(enrichment_data.get('resolved', [])) or '-'}")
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
            lines.append(provider_header(provider, use_color))
            lines.append(f"- {payload}")
            continue
        renderers: dict[str, Callable[[str, dict, list[str], bool], None]] = {
            "virustotal": vt_render,
            "censys": censys_render,
            "shodan": shodan_render,
            "mxtoolbox": mxtoolbox_render,
            "spur": spur_render,
            "abuseipdb": abuseipdb_render,
            "otx": otx_render,
            "greynoise": greynoise_render,
            "dnsdumpster": dnsdumpster_render,
            "dnsdb": dnsdb_render,
            "viewdns": viewdns_render,
            "urlscan": urlscan_render,
            "securitytrails": securitytrails_render,
            "spamhaus": spamhaus_render,
            "ripestat": ripestat_render,
            "wayback": wayback_render,
            "validin": validin_render,
        }
        renderer = renderers.get(provider)
        if renderer:
            renderer(provider, payload, lines, use_color)
            continue
        lines.append(provider_header(provider, use_color))
        append_summary(payload, lines)
        for key in sorted(payload.keys()):
            value = payload.get(key)
            if value in (None, "", []) or key in ("summary", "source", "target_type"):
                continue
            if isinstance(value, dict):
                lines.append("- " + key + ": " + ", ".join(f"{k}={v}" for k, v in sorted(value.items())))
            elif isinstance(value, list):
                render_list_field(lines, key, value, cap=30, provider=provider)
            else:
                lines.append(f"- {key}: {value}")
    return "\n".join(lines)
