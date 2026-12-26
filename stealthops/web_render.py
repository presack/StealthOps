"""HTML rendering for the web UI: result panels, enrichment tables, login page.

Pure functions (no app state), split out of web_ui.build_app, where they were closures that
captured nothing.  web_ui imports and re-exports them.
"""

from __future__ import annotations

import html
import ipaddress
import json
import time
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any, Callable
from urllib.parse import urlparse

from stealthops.core_ops import ROUTE_MODE_SUMMARY, normalize_route_mode
from stealthops.enrichment import PROVIDER_SPECS, parse_enrichment_selection
from stealthops.formatter import whois_summary_lines

if TYPE_CHECKING:
    from fastapi import Request

    from stealthops.enrichment import EnrichmentManager


# Prebuilt Tailwind stylesheet served by the dashboard itself (scripts/build_css.py makes it).
STYLESHEET_TAG = "<link rel='stylesheet' href='/static/web.css'/>"


# Hosts whose pages are provider reports about an indicator (safe to open: they never contact the
# target).  Anything else that looks like a URL in a result is treated as an indicator and not linked.
PROVIDER_PAGE_HOSTS = (
    "urlscan.io", "virustotal.com", "shodan.io", "censys.io", "otx.alienvault.com", "web.archive.org",
    "crt.sh", "abuseipdb.com", "greynoise.io", "securitytrails.com", "viewdns.info", "ripe.net",
    "dnsdumpster.com", "ipinfo.io", "spur.us", "validin.com", "mxtoolbox.com", "spamhaus.org",
    "abuse.ch", "peeringdb.com", "hybrid-analysis.com", "tria.ge", "metrics.torproject.org", "mnemonic.no",
    "malpedia.caad.fkie.fraunhofer.de",
)


def is_provider_page(url: str) -> bool:
    try:
        parsed = urlparse(str(url))
    except ValueError:
        return False
    host = (parsed.hostname or "").lower()
    return parsed.scheme == "https" and any(host == h or host.endswith("." + h) for h in PROVIDER_PAGE_HOSTS)


def human_label(key: str) -> str:
    labels = {
        "domain_name": "Domain Name",
        "creation_date": "Creation Date",
        "expiration_date": "Expiration Date",
        "updated_date": "Updated Date",
        "whois_server": "WHOIS Server",
        "name_servers": "Name Servers",
        "canonical_name": "Canonical Name",
        "derived_domain": "Derived Domain",
        "ptr_note": "PTR Note",
        "aliases": "Aliases",
        "addresses": "Addresses",
        "address_lookup_error": "Address Lookup Error",
        "registrar_iana_id": "Registrar IANA ID",
        "status": "Domain Status",
        "whois_error": "WHOIS Error",
        "network_whois_error": "Network WHOIS Error",
        "network_whois_warning": "Network WHOIS Warning",
        "asn": "ASN",
        "net_name": "Net Name",
        "net_handle": "Net Handle",
        "net_type": "Net Type",
        "parent_handle": "Parent Handle",
        "ip_version": "IP Version",
        "start_address": "Start Address",
        "end_address": "End Address",
        "rdap_url": "RDAP URL",
        "abuse_email": "Abuse Email",
        "abuse_phone": "Abuse Phone",
        "tor_routed": "Tor Routed",
        "status_code": "Status Code",
        "final_url": "Final URL",
    }
    if key in labels:
        return labels[key]
    return key.replace("_", " ").strip().title()


_EXT_ICON = ("<svg xmlns='http://www.w3.org/2000/svg' width='10' height='10' viewBox='0 0 16 16' "
             "fill='currentColor' class='inline ml-0.5 -mt-0.5' aria-hidden='true'><path d='M9 2h5v5h-1.5V4.6"
             "L7.3 9.8 6.2 8.7l5.2-5.2H9V2zM3 4h4v1.5H4.5v6h6V9H12v4H3V4z'/></svg>")


_VIEW_TONES = {"bad": "text-red-300", "warn": "text-amber-300", "good": "text-emerald-300", "muted": "text-slate-400"}
_EXPAND_JS = ("var g=this.closest('.xpand');g.querySelectorAll('.xmore').forEach(function(e){e.classList.remove('hidden')});"
              "this.remove()")


def _more_button(count: int, extra_class: str = "") -> str:
    if count <= 0:
        return ""
    return (f"<button type='button' onclick=\"{_EXPAND_JS}\" class='text-cyan-400 text-[11px] mt-1 cursor-pointer "
            f"hover:text-cyan-300 block {extra_class}'>&#8595; Show {count} more</button>")


def provider_view(provider: str, payload: Any, target: str | None = None) -> list[dict[str, Any]]:
    """The provider's human view (stealthops.views.build): the same items the console renders."""
    from stealthops import views
    return views.build(provider, payload, target)


def _view_cell(text: str, row: dict, col: str) -> str:
    if col in ("link", "result_url") and is_provider_page(text):
        return ext_link(text, "open")
    return linkify(text, row, col)


def render_view(items: list[dict[str, Any]]) -> str:
    """A provider view: the headline, then label / value rows; tables and long lists span the panel."""
    from stealthops.views import DEFAULT_CAP
    head = ""
    rows = []
    for item in items:
        label = html.escape(str(item.get("label") or ""))
        tone = _VIEW_TONES.get(item.get("tone") or "", "text-slate-100")
        if item.get("headline"):
            head = f"<p class='text-sm mb-2 {tone}'>{html.escape(str(item.get('text') or ''))}</p>"
        elif "rows" in item:
            total = item.get("total") or len(item["rows"])
            count = (f"{len(item['rows'])} of {total:,}" if total > len(item["rows"]) else str(len(item["rows"])))
            thead = "".join(f"<th class='text-left py-1 pr-3 text-slate-400 font-normal'>{html.escape(h)}</th>"
                            for h in item["headers"])
            body = []
            for i, r in enumerate(item["rows"]):
                hidden = " class='xmore hidden'" if i >= DEFAULT_CAP else ""
                cells = "".join(
                    f"<td class='py-1 pr-3 align-top {'whitespace-nowrap' if len(str(r.get(c) or '')) <= 24 else 'break-all'}'>"
                    f"{_view_cell(str(r.get(c) or ''), r.get('_row') or r, c)}</td>"
                    for c in item["columns"])
                body.append(f"<tr{hidden}>{cells}</tr>")
            rows.append("<tr><td colspan='2' class='py-1.5 align-top'><div class='xpand overflow-x-auto'>"
                        f"<div class='text-slate-400 mb-1'>{label} <span class='text-slate-500'>({count})</span></div>"
                        f"<table class='w-full text-xs'><thead><tr>{thead}</tr></thead><tbody>{''.join(body)}</tbody>"
                        f"</table>{_more_button(len(item['rows']) - DEFAULT_CAP)}</div></td></tr>")
        elif "values" in item:
            values = item["values"]
            total = item.get("total") or len(values)
            count = f" <span class='text-slate-500'>({len(values)} of {total:,})</span>" if total > len(values) else (
                f" <span class='text-slate-500'>({len(values)})</span>" if len(values) > 1 else "")
            cap = DEFAULT_CAP if any(len(v) > 40 for v in values) else 20
            entries = "".join(f"<li class='break-all{' xmore hidden' if i >= cap else ''}'>{linkify(v)}</li>"
                              for i, v in enumerate(values))
            rows.append(f"<tr><td class='py-1.5 pr-3 align-top text-slate-400 whitespace-nowrap'>{label}{count}</td>"
                        f"<td class='py-1.5 align-top text-slate-100'><div class='xpand'><ul class='space-y-0.5'>"
                        f"{entries}</ul>{_more_button(len(values) - cap)}</div></td></tr>")
        elif "url" in item:
            link = ext_link(item["url"], str(item.get("label") or "")) if is_provider_page(item["url"]) \
                else html.escape(item["url"])
            rows.append(f"<tr><td colspan='2' class='pt-2 align-top'>{link}</td></tr>")
        else:
            rows.append(f"<tr><td class='py-1.5 pr-3 align-top text-slate-400 whitespace-nowrap'>{label}</td>"
                        f"<td class='py-1.5 align-top break-all {tone}'>{html.escape(str(item.get('text') or ''))}"
                        "</td></tr>")
    return head + "<table class='w-full text-xs'><tbody>" + "".join(rows) + "</tbody></table>"


def render_kv_rows(data: dict) -> str:
    rows = []
    for key, value in data.items():
        if isinstance(value, list):
            value_str = ", ".join(str(v) for v in value) if value else "-"
        elif isinstance(value, dict):
            value_str = json.dumps(value, ensure_ascii=True)
        else:
            value_str = str(value) if value not in (None, "") else "-"
        rows.append(
            f"<tr><td class='py-1 pr-3 align-top w-56 text-slate-400'>{html.escape(human_label(str(key)))}:</td>"
            f"<td class='py-1 pl-2 align-top text-slate-100 break-all'>{html.escape(value_str)}</td></tr>"
        )
    return "".join(rows)


def wayback_urls_control(payload: dict, job_id: str) -> str:
    """The Wayback tab's "Load archived URLs" button (lookups leave the 25-60 s URL list out), its
    progress line while the fetch runs, or the failure with a Retry button."""
    if not job_id or not (payload.get("url_list_note") or payload.get("_urls_pending") or payload.get("_urls_error")):
        return ""
    jid = html.escape(job_id)
    if payload.get("_urls_pending"):
        return (f"<p class='mt-3 text-sm text-cyan-300 animate-pulse' data-wayback-poll='{jid}'>Asking the Wayback "
                "Machine for archived URLs… (often 25-60 s; fills in automatically)</p>")
    button = (f"<button type='button' data-wayback-urls='{jid}' class='text-cyan-400 underline hover:text-cyan-300'>"
              + ("Retry" if payload.get("_urls_error") else "Load archived URLs") + "</button>")
    if payload.get("_urls_error"):
        return ("<p class='mt-3 text-sm text-amber-300'>" + html.escape(str(payload["_urls_error"])) + " " + button
                + "</p>")
    return ("<p class='mt-3 text-sm'>" + button + " <span class='text-slate-400 text-xs'>every archived URL under "
            "this domain, its subdomains and notable paths (takes 25-60 s; read from archive.org only, the site "
            "is not contacted)</span></p>")


def render_network_record(record_text: str) -> str:
    """Network WHOIS (RDAP) record: the registration fields, with the contact entities (handles,
    roles, e-mails, phones: often 20-40 lines) folded behind a one-line summary."""
    lines = record_text.splitlines()
    cut = next((i for i, line in enumerate(lines) if line.strip().lower() == "entities:"), None)
    if cut is None:
        return render_record_lines(record_text)
    main = "\n".join(lines[:cut]).rstrip()
    contacts = lines[cut + 1:]
    names = []
    for line in contacts:
        key, _, value = line.partition(":")
        if key.strip().lower() == "name" and value.strip() and value.strip() != "-" and value.strip() not in names:
            names.append(value.strip())
    count = sum(1 for line in contacts if line.strip().lower().startswith("- handle"))
    label = f"Contacts ({count or len(names)})" + (": " + ", ".join(names[:4]) + (" ..." if len(names) > 4 else "")
                                                  if names else "")
    return (render_record_lines(main)
            + "<details class='mt-2 text-sm'><summary class='cursor-pointer text-cyan-300'>"
            + html.escape(label) + "</summary>" + render_record_lines("\n".join(contacts)) + "</details>")


def render_record_lines(record_text: str) -> str:
    if not record_text.strip():
        return "<p class='text-slate-400 text-sm'>Awaiting data...</p>"
    rows = []
    for raw_line in record_text.splitlines():
        line = raw_line.rstrip()
        if not line.strip():
            rows.append("<tr><td class='py-1' colspan='2'>&nbsp;</td></tr>")
            continue
        if ":" in line:
            key, value = line.split(":", 1)
            rows.append(
                "<tr>"
                f"<td class='py-1 pr-3 align-top w-56 text-slate-400'>{html.escape(key.strip())}:</td>"
                f"<td class='py-1 pl-2 align-top text-slate-100 break-all'>{html.escape(value.strip())}</td>"
                "</tr>"
            )
        else:
            rows.append(
                "<tr>"
                f"<td class='py-1 text-slate-100 break-words' colspan='2'>{html.escape(line)}</td>"
                "</tr>"
            )
    return f"<table class='text-sm w-full'><tbody>{''.join(rows)}</tbody></table>"


def render_pre_block(record_text: str, compact: bool = False) -> str:
    if not record_text.strip():
        return "<p class='text-slate-400 text-sm'>Awaiting data...</p>"
    leading = " leading-tight" if compact else ""
    return (
        "<pre class='text-sm whitespace-pre-wrap break-words text-slate-100"
        + leading
        + "'>"
        + html.escape(record_text)
        + "</pre>"
    )


def ext_link(url: str, label: str | None = None) -> str:
    """An external link with the arrow icon; opens in a new tab without a referrer."""
    return (f"<a href='{html.escape(url, quote=True)}' target='_blank' rel='noopener noreferrer' "
            f"class='text-cyan-300 hover:text-cyan-200 hover:underline' title='Opens {html.escape(url)}'>"
            f"{html.escape(label if label is not None else url)}{_EXT_ICON}</a>")


def linkify(text: str, row: dict | None = None, col: str = "") -> str:
    """Provider pages become links.  A URL that is itself an indicator (a scanned page, a
        phishing link) is never linked directly: one click would reach the target from this
        browser, outside Tor.  When its row carries the provider's report page, the text links there."""
    value = str(text)
    if row and col in ("url", "page_url", "task_url") and isinstance(row.get("result_url"), str):
        return ext_link(row["result_url"], value) if is_provider_page(row["result_url"]) else html.escape(value)
    if value.startswith("https://") and " " not in value and is_provider_page(value):
        return ext_link(value)
    return html.escape(value)


FILE_HASH_LENGTHS = (32, 40, 64)


def is_file_hash(value: str) -> bool:
    """An MD5 / SHA-1 / SHA-256 typed as the query target."""
    text = str(value or "").strip()
    return len(text) in FILE_HASH_LENGTHS and all(c in "0123456789abcdefABCDEF" for c in text)


_FILE_SUMMARY_KEYS = ("assessment", "flagged_by", "found_in", "not_found_in", "verdicts", "family_names", "exploits",
                      "names", "signers", "first_seen", "family_note")


def render_file_results(env: dict) -> str:
    """A file_lookup envelope: summary, warnings, entities, then the full report as text."""
    from stealthops.formatter import format_envelope
    target = str(env.get("target") or "")
    if env.get("error"):
        return (f"<section class='bg-slate-800/70 rounded-xl p-5 shadow-xl mt-4'><h2 class='text-lg font-semibold'>"
                f"File {html.escape(target)}</h2><p class='text-red-400 mt-2'>{html.escape(str(env['error']))}</p>"
                "</section>")
    summary = (((env.get("results") or {}).get("file_summary") or {}).get("data")) or {}
    rows = {}
    for key in _FILE_SUMMARY_KEYS:
        value = summary.get(key)
        if value in (None, "", [], {}):
            continue
        if key == "first_seen" and isinstance(value, dict):
            value = f"{value.get('date')} ({value.get('source')})"
        elif key == "verdicts" and isinstance(value, dict):
            value = "; ".join(f"{k}: {v}" for k, v in value.items())
        rows[key.replace("_", " ")] = value
    warnings = "".join(f"<li>{html.escape(str(w))}</li>" for w in (env.get("warnings") or [])[:12])
    ent_rows = []
    for e in (env.get("entities") or [])[:40]:
        cls = " class='text-slate-500'" if e.get("noise") else ""
        ent_rows.append(f"<tr{cls}><td class='pr-3 align-top'>{html.escape(str(e.get('type')))}</td>"
                        f"<td class='pr-3 align-top break-all font-mono text-xs'>{html.escape(str(e.get('value')))}</td>"
                        f"<td class='align-top text-slate-400'>{html.escape(str(e.get('relation') or ''))}</td></tr>")
    full = format_envelope(env, use_color=False, full=True)
    return (
        "<section class='bg-slate-800/70 rounded-xl p-5 shadow-xl mt-4 space-y-4'>"
        f"<h2 class='text-lg font-semibold'>File <span class='font-mono text-sm break-all'>{html.escape(target)}</span></h2>"
        f"<table class='text-sm w-full'>{render_kv_rows(rows) if rows else ''}</table>"
        + (f"<ul class='list-disc pl-5 text-sm text-amber-300'>{warnings}</ul>" if warnings else "")
        + (f"<div><h3 class='font-semibold mb-1'>Entities ({len(env.get('entities') or [])})</h3>"
           f"<table class='text-sm w-full'>{''.join(ent_rows)}</table></div>" if ent_rows else "")
        + "<details><summary class='cursor-pointer text-cyan-300'>Full report (every source)</summary>"
        f"<pre class='mt-2 text-xs whitespace-pre-wrap break-all bg-slate-900 rounded p-3'>{html.escape(full)}</pre>"
        "</details></section>")


def render_results(results: dict, show_json: bool, job_id: str = "", cached_at: int = 0) -> str:
    if isinstance(results.get("file_lookup"), dict):
        return render_file_results(results["file_lookup"])
    address_data = results.get("address", {})
    dns_data = results.get("dns", {})
    mx_data = results.get("mx", {})
    whois_data = results.get("whois", {})
    network_whois_data = results.get("network_whois", {})
    header_data = results.get("headers", {})
    enrichment_data = results.get("enrichment", {})

    address_summary = {
        key: address_data.get(key)
        for key in [
            "query",
            "canonical_name",
            "derived_domain",
            "ptr_note",
            "aliases",
            "addresses",
            "address_lookup_error",
        ]
        if key in address_data
    }
    def compact_notice(value: str, max_len: int = 120) -> str:
        text = str(value or "").strip()
        if not text:
            return ""
        line = text.splitlines()[0].strip()
        lower_line = line.lower()
        if "connection reset by peer" in lower_line:
            return "WHOIS server reset the connection."
        if line.lower().startswith("no a/aaaa record available for network whois"):
            return "No IP address available for network WHOIS lookup."
        if len(line) > max_len:
            return line[: max_len - 3].rstrip() + "..."
        return line

    whois_record = str(whois_data.get("domain_whois_record", "")).strip()
    whois_error = compact_notice(whois_data.get("whois_error", ""))
    whois_warning = compact_notice(
        whois_data.get("registration_scope_warning") or whois_data.get("whois_warning", "")
    )
    network_whois_record = str(network_whois_data.get("network_whois_record", "")).strip()
    network_notice = compact_notice(
        network_whois_data.get("network_whois_warning")
        or network_whois_data.get("network_whois_error")
        or ""
    )
    query_value = str(address_data.get("query", "")).strip()
    is_ip_query = False
    try:
        ipaddress.ip_address(query_value)
        is_ip_query = True
    except Exception:
        is_ip_query = False

    address_error = compact_notice(address_data.get("address_lookup_error", ""))
    canonical_name = str(address_data.get("canonical_name", "")).strip()
    ip_reverse_lookup_failed = bool(
        is_ip_query and address_error and (not canonical_name or canonical_name == query_value)
    )

    dns_notices = []
    for key in sorted(k for k in dns_data.keys() if k.endswith("_error") and k != "ptr_error"):
        dns_notices.append(f"{key.replace('_', ' ').strip()}: {compact_notice(dns_data.get(key, ''))}")
    ptr_error = compact_notice(dns_data.get("ptr_error", ""))
    if ptr_error:
        if is_ip_query and "." in query_value:
            ptr_name = ".".join(reversed(query_value.split("."))) + ".in-addr.arpa"
            ptr_kind = "NameError" if "does not exist" in ptr_error.lower() or "nxdomain" in ptr_error.lower() else ptr_error
            dns_notices.append(f"DNS query for {ptr_name} returned an error from the server: {ptr_kind}")
        else:
            dns_notices.append(f"ptr error: {ptr_error}")
    if mx_data.get("mx_error"):
        dns_notices.append(f"mx error: {compact_notice(mx_data.get('mx_error', ''))}")

    def format_soa_data(value: str) -> str:
        parts = str(value).split()
        if len(parts) < 7:
            return str(value)
        mname, rname, serial, refresh, retry, expire, minimum = parts[:7]
        return (
            f"mname={mname}; rname={rname}; serial={serial}; "
            f"refresh={refresh}; retry={retry}; expire={expire}; minimum={minimum}"
        )

    dns_rows = []
    domain = str(dns_data.get("domain", "-"))
    for rtype, key in (
        ("A", "a"),
        ("AAAA", "aaaa"),
        ("PTR", "ptr"),
        ("NS", "ns"),
        ("TXT", "txt"),
        ("CNAME", "cname"),
        ("CAA", "caa"),
        ("SOA", "soa"),
    ):
        values = dns_data.get(key, [])
        for value in values:
            data_value = format_soa_data(str(value)) if rtype == "SOA" else str(value)
            dns_rows.append(
                "<tr>"
                f"<td class='py-1 pr-3 align-top whitespace-nowrap'>{html.escape(domain)}</td>"
                "<td class='py-1 pr-3 align-top whitespace-nowrap'>IN</td>"
                f"<td class='py-1 pr-3 align-top whitespace-nowrap'>{rtype}</td>"
                f"<td class='py-1 align-top break-all'>{html.escape(data_value)}</td>"
                "<td class='py-1 pl-3 align-top text-slate-400 whitespace-nowrap'>-</td>"
                "</tr>"
            )
    if mx_data.get("null_mx"):
        dns_rows.append(
            "<tr>"
            f"<td class='py-1 pr-3 align-top whitespace-nowrap'>{html.escape(str(mx_data.get('domain') or ''))}</td>"
            "<td class='py-1 pr-3 align-top whitespace-nowrap'>IN</td>"
            "<td class='py-1 pr-3 align-top whitespace-nowrap'>MX</td>"
            "<td class='py-1 align-top break-all'>0 . (null MX, RFC 7505: accepts no mail)</td>"
            "<td class='py-1 pl-3 align-top text-slate-400 whitespace-nowrap'>-</td>"
            "</tr>"
        )
    for mx in mx_data.get("mx", []):
        priority = mx.get("priority")
        host = mx.get("host", "-")
        data_value = f"preference={priority}; exchange={host}" if priority is not None else f"exchange={host}"
        dns_rows.append(
            "<tr>"
            f"<td class='py-1 pr-3 align-top whitespace-nowrap'>{html.escape(domain)}</td>"
            "<td class='py-1 pr-3 align-top whitespace-nowrap'>IN</td>"
            "<td class='py-1 pr-3 align-top whitespace-nowrap'>MX</td>"
            f"<td class='py-1 align-top break-all'>{html.escape(data_value)}</td>"
            "<td class='py-1 pl-3 align-top text-slate-400 whitespace-nowrap'>-</td>"
            "</tr>"
        )
    dns_records_html = "".join(dns_rows) if dns_rows else "<tr><td class='py-1 pr-3' colspan='5'>No records to display</td></tr>"

    # Cloud tenant (Microsoft 365 / Google Workspace) — domain targets only
    tenant_section_html = ""
    tenant_data = results.get("tenant")
    if isinstance(tenant_data, dict):
        t_ms = tenant_data.get("microsoft") or {}
        t_g = tenant_data.get("google") or {}
        # (level, label, value, css): level 0 = a provider heading with its status, 1 = detail under it
        t_rows: list[tuple[int, str, str, str]] = []
        if t_ms.get("found"):
            status = "Tenant found"
            if t_ms.get("via_parent"):
                status += f" (via parent domain {t_ms['via_parent']})"
            t_rows.append((0, "Microsoft 365 / Entra", status, "text-emerald-300"))
            if t_ms.get("tenant_id"):
                t_rows.append((1, "Tenant ID", str(t_ms["tenant_id"]), "font-mono"))
            if t_ms.get("brand_name"):
                t_rows.append((1, "Org name", str(t_ms["brand_name"]), ""))
            if t_ms.get("onmicrosoft_domain"):
                t_rows.append((1, "Initial domain", str(t_ms["onmicrosoft_domain"]), "font-mono"))
            if t_ms.get("auth_type"):
                auth = str(t_ms["auth_type"])
                if t_ms.get("auth_host"):
                    auth += f" → {t_ms['auth_host']}"
                t_rows.append((1, "Auth", auth, ""))
            cloud_bits = [b for b in (t_ms.get("cloud"), f"region {t_ms['region']}" if t_ms.get("region") else "") if b]
            if cloud_bits:
                t_rows.append((1, "Cloud", " · ".join(cloud_bits), ""))
        elif t_ms.get("consumer"):
            t_rows.append((0, "Microsoft 365 / Entra", "Consumer accounts (Microsoft account / login.live.com), not an org tenant",
                           "text-slate-400"))
        elif t_ms.get("error"):
            t_rows.append((0, "Microsoft 365 / Entra", f"Lookup failed: {t_ms['error']}", "text-amber-300"))
        elif t_ms.get("dns_signals"):
            t_rows.append((0, "Microsoft 365 / Entra", "No tenant; DNS signals found", "text-amber-300"))
        else:
            t_rows.append((0, "Microsoft 365 / Entra", "No tenant", "text-slate-400"))
        for sig in t_ms.get("dns_signals") or []:
            t_rows.append((1, "DNS signal", str(sig), "text-slate-300"))
        if t_g.get("workspace"):
            t_rows.append((0, "Google Workspace", str(t_g["workspace"]).capitalize(), "text-emerald-300"))
            for sig in t_g.get("dns_signals") or []:
                t_rows.append((1, "DNS signal", str(sig), "text-slate-300"))
        elif t_g.get("site_verification"):
            t_rows.append((0, "Google", "Site verification only (not proof of Workspace)", "text-slate-300"))
        elif tenant_data.get("dns_skipped"):
            t_rows.append((0, "Google Workspace", "Not checked (passive only: needs live DNS)", "text-slate-400"))
        else:
            t_rows.append((0, "Google Workspace", "No signals", "text-slate-400"))
        for tok in t_g.get("site_verification") or []:
            t_rows.append((1, "Site verification", str(tok), "font-mono text-xs"))
        t_aws = tenant_data.get("aws") or {}
        if t_aws.get("found"):
            t_rows.append((0, "AWS", "Signals found" + (f" ({', '.join(t_aws['regions'])})" if t_aws.get("regions") else ""),
                           "text-emerald-300"))
            for item in t_aws.get("services") or []:
                where = f" ({item['region']})" if item.get("region") else ""
                t_rows.append((1, str(item.get("service")), f"{item.get('host')}{where}", "font-mono text-xs"))
            for tok in t_aws.get("ses_verification") or []:
                t_rows.append((1, "SES verification", str(tok), "font-mono text-xs"))
            for sig in [x for x in t_aws.get("dns_signals") or [] if not str(x).startswith(("CNAME", "TXT _amazonses"))]:
                t_rows.append((1, "DNS signal", str(sig), "text-slate-300"))
        elif "aws" in tenant_data:
            t_rows.append((0, "AWS", "No DNS signals", "text-slate-400"))
        tokens = [t for t in tenant_data.get("verification_tokens") or []
                  if t.get("service") not in ("Google", "Microsoft 365")][:15]
        if tokens:
            t_rows.append((0, "Other verification tokens", f"{len(tokens)} found (one account each: the same value "
                           "on another domain is a strong link)", "text-emerald-300"))
            for tok in tokens:
                t_rows.append((1, str(tok.get("service")), str(tok.get("record")), "font-mono text-xs"))
        t_body = "".join(
            ("<tr class='border-t border-slate-700/60'>" if level == 0 and i else "<tr>")
            + (f"<td class='pt-2 pb-1 pr-3 align-top whitespace-nowrap font-semibold text-slate-200'>{html.escape(label)}</td>"
               if level == 0 else
               f"<td class='py-0.5 pr-3 pl-6 align-top whitespace-nowrap text-xs text-slate-400'>{html.escape(label)}</td>")
            + f"<td class='{'pt-2 pb-1' if level == 0 else 'py-0.5'} break-all {css}'>{html.escape(value)}</td>"
            "</tr>"
            for i, (level, label, value, css) in enumerate(t_rows)
        )
        tenant_section_html = (
            "<section class='bg-slate-800/70 rounded-xl p-5 shadow-xl mt-4'>"
            "<h3 class='font-semibold mb-2' title='login.microsoftonline.com + DNS'>Cloud tenant</h3>"
            f"<table class='text-sm w-full'><tbody>{t_body}</tbody></table>"
            "</section>"
        )

    mail_section_html = ""
    mail_data = results.get("email_auth")
    dnssec_data = results.get("dnssec")
    if isinstance(mail_data, dict) or isinstance(dnssec_data, dict):
        from stealthops.email_auth import MEANINGS as _MAIL_MEANINGS
        from stealthops.email_auth import format_items as _mail_items
        from stealthops.email_auth import meanings as _mail_meanings
        m_items: list[dict[str, Any]] = []
        glossary: dict[str, str] = {}
        if isinstance(dnssec_data, dict):
            m_items.append({"text": f"DNSSEC: {dnssec_data.get('status') or dnssec_data.get('error') or '-'}",
                            "hint": _MAIL_MEANINGS["DNSSEC"], "indent": False})
            glossary["DNSSEC"] = _MAIL_MEANINGS["DNSSEC"]
        if isinstance(mail_data, dict):
            if mail_data.get("skipped"):
                m_items.append({"text": f"skipped: {mail_data['skipped']}", "hint": None, "indent": False})
            else:
                m_items.extend(_mail_items(mail_data, full=True))
                glossary.update(_mail_meanings(mail_data))
        m_body = "".join(
            f"<div class='{'text-slate-400 pl-4 ' if item['indent'] else ''}break-all'>"
            + (f"<span class='underline decoration-dotted decoration-slate-500 cursor-help' "
               f"title='{html.escape(item['hint'], quote=True)}'>{html.escape(item['text'])}</span>"
               if item.get("hint") else html.escape(item["text"]))
            + "</div>"
            for item in m_items)
        glossary_html = ""
        if glossary:
            glossary_html = (
                "<details class='mt-3 text-sm'><summary class='cursor-pointer text-cyan-300'>What do these mean?</summary>"
                "<dl class='mt-2 space-y-1'>"
                + "".join(f"<div><dt class='inline font-semibold text-slate-200'>{html.escape(term)}</dt>"
                          f"<dd class='inline text-slate-400'> — {html.escape(text)}</dd></div>"
                          for term, text in glossary.items())
                + "</dl></details>")
        mail_section_html = (
            "<section class='bg-slate-800/70 rounded-xl p-5 shadow-xl mt-4'>"
            "<h3 class='font-semibold mb-2' title='DNS TXT: SPF, _dmarc, _smtp._tls, _mta-sts, default._bimi; DNSSEC from the resolver'>"
            "Mail authentication &amp; DNSSEC</h3>"
            f"<div class='text-sm font-mono space-y-0.5'>{m_body}</div>{glossary_html}</section>")

    cloud_section_html = ""
    cloud_data = results.get("cloud_hosting")
    if isinstance(cloud_data, dict) and cloud_data.get("checked"):
        from stealthops.cloud_ranges import match_label as _cloud_label
        # Same grouping and notes as the console (cloud_ranges.format_lines): one row per provider label.
        matches = [m for m in cloud_data.get("matches") or [] if isinstance(m, dict)]
        groups: dict[str, list[dict]] = {}
        for m in matches:
            groups.setdefault(_cloud_label(m), []).append(m)
        c_rows = [(", ".join(str(m.get("ip")) for m in ms[:4]) + (f" (+{len(ms) - 4} more)" if len(ms) > 4 else ""),
                   label, "text-amber-300" if any(m.get("cdn") for m in ms) else "text-emerald-300")
                  for label, ms in groups.items()]
        if cloud_data.get("unmatched"):
            c_rows.append(("Not in cloud ranges", ", ".join(str(v) for v in cloud_data["unmatched"][:10]), "text-slate-400"))
        if any(m.get("basis") == "asn" for m in matches):
            c_rows.append(("[by AS number]", "the AS may announce space it leases to others (weaker than a "
                           "published list)", "text-slate-400"))
        if any(m.get("shared_platform") for m in matches):
            c_rows.append(("[shared platform]", "many unrelated sites share these addresses; co-hosted names are "
                           "not related", "text-slate-400"))
        if cloud_data.get("status") == "loading" and not matches:
            c_rows.append(("Status", "Range lists still downloading: refresh in a moment", "text-slate-400"))
        if cloud_data.get("sources_unavailable"):
            c_rows.append(("Lists unavailable", ", ".join(cloud_data["sources_unavailable"]), "text-slate-400"))
        c_body = "".join(
            "<tr>"
            f"<td class='py-1 pr-3 text-slate-400 align-top whitespace-nowrap font-mono'>{html.escape(label)}</td>"
            f"<td class='py-1 break-all {css}'>{html.escape(value)}</td>"
            "</tr>"
            for label, value, css in c_rows
        )
        cloud_section_html = (
            "<section class='bg-slate-800/70 rounded-xl p-5 shadow-xl mt-4'>"
            "<h3 class='font-semibold mb-2' title='Published AWS / Azure / Google Cloud / Oracle / Cloudflare / Fastly IP ranges'>Cloud hosting</h3>"
            f"<table class='text-sm w-full'><tbody>{c_body}</tbody></table>"
            "</section>"
        )

    tor_data = results.get("tor")
    if isinstance(tor_data, dict):
        from stealthops.enrichment.providers.torproject import format_lines as _tor_lines
        t_lines = _tor_lines(tor_data, single_ip=bool(tor_data.get("target_is_ip")))
        if t_lines:
            hit = bool(tor_data.get("matches"))
            css = "text-amber-300" if hit else "text-slate-400"
            items = "".join(f"<li class='{css}'>{html.escape(line.strip())}</li>" for line in t_lines)
            cloud_section_html += (
                "<section class='bg-slate-800/70 rounded-xl p-5 shadow-xl mt-4'>"
                "<h3 class='font-semibold mb-2' title='Tor Project exit list + Onionoo relay list'>Tor</h3>"
                f"<ul class='text-sm space-y-1'>{items}</ul></section>")

    headers_rows = ""
    if header_data.get("pending"):
        via = " via Tor" if header_data.get("tor_routed") else ""
        headers_rows += (
            f"<tr><td class='py-1 pr-3 text-cyan-300 animate-pulse' colspan='2'>"
            f"Fetching headers{via}\u2026 (fills in automatically)</td></tr>"
        )
    if header_data.get("header_warning"):
        headers_rows += (
            "<tr><td class='py-1 pr-3 text-amber-300 text-xs' colspan='2'>"
            f"{html.escape(str(header_data['header_warning']))}</td></tr>"
        )
    if header_data.get("header_error"):
        retry = (
            f" <button type='button' data-headers-retry='{html.escape(job_id)}' "
            "class='ml-2 text-cyan-400 underline hover:text-cyan-300' title='Fetch the headers again "
            "(through Tor when the mode routes target contact through Tor)'>Retry</button>"
            if job_id else ""
        )
        headers_rows += (
            "<tr><td class='py-1 pr-3 text-red-400 text-xs' colspan='2'>"
            f"{html.escape(str(header_data['header_error']))}{retry}</td></tr>"
        )
    for key, value in header_data.get("headers", {}).items():
        headers_rows += (
            "<tr>"
            f"<td class='py-1 pr-3 text-slate-400'>{html.escape(str(key))}</td>"
            f"<td class='py-1 text-slate-100 break-all'>{html.escape(str(value))}</td>"
            "</tr>"
        )
    headers_not_fetched = (not headers_rows and bool(header_data.get("skipped"))
                           and not header_data.get("skip_reason"))
    if headers_not_fetched:
        fetch_now = (
            f" <button type='button' data-headers-retry='{html.escape(job_id)}' "
            "class='ml-2 text-cyan-400 underline hover:text-cyan-300' title='Fetch the headers now "
            "(through Tor when the mode routes target contact through Tor)'>Fetch now</button>"
            if job_id else ""
        )
        headers_rows = (
            "<tr><td class='py-1 pr-3 text-slate-400 text-xs' colspan='2'>Not fetched: the target would see "
            f"this request. Tick <em>Fetch headers</em> to include them.{fetch_now}</td></tr>"
        )
    if not headers_rows:
        headers_rows = "<tr><td class='py-1 pr-3' colspan='2'>No headers</td></tr>"

    def render_enrichment_value(provider_name: str, field_key: str, value: object) -> str:
        if value is None or value == "":
            return "<span class='text-slate-500'>-</span>"
        if isinstance(value, bool):
            return "Yes" if value else "No"
        from stealthops.views import label as _label

        _expand_js = "var g=this.closest('.xpand');g.querySelectorAll('.xmore').forEach(function(e){{e.classList.remove('hidden')}});this.remove()"

        def render_dict_list_table(dict_list: list[dict], cap: int = 30) -> str:
            provider_key = provider_name.strip().lower()
            field_key_l = field_key.strip().lower()
            provider_specific: dict[tuple[str, str], list[str]] = {
                ("virustotal", "malicious_or_suspicious_findings"): ["engine", "category", "result", "method"],
                ("urlscan", "recent_scans"): ["time", "url", "country", "ip", "result_url"],
                ("securitytrails", "current_ns_records"): ["nameserver", "nameserver_organization", "nameserver_count"],
                ("securitytrails", "current_mx_records"): ["priority", "hostname", "hostname_organization"],
                ("securitytrails", "current_txt_records"): ["value"],
                ("viewdns", "ip_history"): ["ip", "date", "lastseen"],
                ("viewdns", "subdomains"): ["name", "subdomain", "ip"],
                ("viewdns", "reverseip_domains"): ["domain", "last_seen"],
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
                ("abusech", "threatfox_iocs"): ["first_seen", "ioc", "threat_type", "malware", "confidence", "link"],
                ("abusech", "urlhaus_urls"): ["added", "status", "threat", "url", "link"],
                ("abusech", "urlhaus_payloads"): ["first_seen", "file_type", "signature", "sha256"],
                ("mnemonic", "records"): ["last_seen", "first_seen", "rrtype", "query", "answer", "count"],
                ("torproject", "relays"): ["nickname", "flags", "first_seen", "last_seen", "as_name", "contact", "link"],
                ("hybridanalysis", "samples"): ["analysed", "verdict", "threat_score", "family", "name", "sha256", "link"],
                ("triage", "samples"): ["submitted", "score", "family", "name", "link"],
                ("wayback", "urls"): ["first_seen", "status", "mimetype", "url"],
                ("crtsh", "ct_names"): ["name", "first_seen", "last_seen", "certificates", "issuers", "cert"],
                ("crtsh", "ct_co_certificate_names"): ["name", "shared_cert_names", "first_seen", "last_seen", "issuers"],
            }
            curated = provider_specific.get((provider_key, field_key_l))
            keys_seen: list[str] = []
            for item in dict_list:
                for key in item.keys():
                    if isinstance(key, str) and key not in keys_seen:
                        keys_seen.append(key)
            if curated is not None:
                # Curated column lists are deliberate — don't pad with
                # leftover fields the provider happens to also return.
                columns = [k for k in curated if k in keys_seen]
            else:
                preferred = [
                    "engine",
                    "category",
                    "result",
                    "command",
                    "hostname",
                    "nameserver",
                    "priority",
                    "ip",
                    "domain",
                    "time",
                    "score",
                    "value",
                    "type",
                    "port",
                    "protocol",
                    "service",
                    "error",
                ]
                ordered = [k for k in preferred if k in keys_seen]
                extras = sorted([k for k in keys_seen if k not in ordered])
                columns = (ordered + extras)[:6]
            if not columns:
                return "<span class='text-slate-500'>-</span>"

            _nowrap_cols = {"ip", "time", "date", "lastseen", "score", "country", "asn", "priority", "port", "protocol"}
            body_rows = []
            for i, item in enumerate(dict_list):
                extra = " xmore hidden" if i >= cap else ""
                cells: list[str] = []
                for col in columns:
                    raw = item.get(col)
                    if raw in (None, "", []):
                        raw = "-"
                    if col == "category":
                        category = str(raw).strip().lower()
                        if category == "malicious":
                            cell = "<span class='text-red-300'>malicious</span>"
                        elif category == "suspicious":
                            cell = "<span class='text-amber-300'>suspicious</span>"
                        else:
                            cell = html.escape(str(raw))
                    else:
                        cell = linkify(str(raw), item, col)
                    cell_class = "py-1 pr-3 align-top whitespace-nowrap" if col in _nowrap_cols else "py-1 pr-3 align-top break-all"
                    cells.append(f"<td class='{cell_class}'>{cell}</td>")
                body_rows.append(f"<tr class='{extra.strip()}'>" + "".join(cells) + "</tr>")

            more_count = len(dict_list) - cap
            more_btn = (
                f"<button onclick=\"{_expand_js}\" "
                f"class='text-cyan-400 text-[11px] mt-1 cursor-pointer hover:text-cyan-300 block'>&#8595; Show {more_count} more</button>"
            ) if more_count > 0 else ""
            header_cells = "".join(
                f"<th class='text-left py-1 pr-3 text-slate-400'>{html.escape(_label(str(col)))}</th>"
                for col in columns
            )
            return (
                "<div class='overflow-x-auto xpand'>"
                "<table class='w-full text-xs'>"
                "<thead><tr>" + header_cells + "</tr></thead>"
                f"<tbody>{''.join(body_rows)}</tbody>"
                "</table>"
                + more_btn
                + "</div>"
            )

        if isinstance(value, list) and value and all(isinstance(item, dict) for item in value):
            return render_dict_list_table(value)
        if isinstance(value, dict):
            keys = sorted(value.keys())
            cap = 8
            rows = []
            for i, key in enumerate(keys):
                extra = " xmore hidden" if i >= cap else ""
                rows.append(
                    f"<div class='flex gap-2{extra}'>"
                    f"<span class='text-slate-400'>{html.escape(_label(str(key)))}:</span>"
                    f"<span class='text-slate-100 break-all'>{html.escape(str(value.get(key)))}</span>"
                    "</div>"
                )
            more_count = len(keys) - cap
            more_btn = (
                f"<button onclick=\"{_expand_js}\" "
                f"class='text-cyan-400 text-[11px] cursor-pointer hover:text-cyan-300'>&#8595; Show {more_count} more</button>"
            ) if more_count > 0 else ""
            return "<div class='space-y-1 xpand'>" + "".join(rows) + more_btn + "</div>"
        if isinstance(value, list):
            if not value:
                return "<span class='text-slate-500'>-</span>"
            cap = 12
            items = []
            for i, entry in enumerate(value):
                extra = " xmore hidden" if i >= cap else ""
                items.append(f"<li class='break-all{extra}'>{linkify(str(entry))}</li>")
            more_count = len(value) - cap
            more_btn = (
                f"<li class='list-none'><button onclick=\"{_expand_js}\" "
                f"class='text-cyan-400 text-[11px] cursor-pointer hover:text-cyan-300'>&#8595; Show {more_count} more</button></li>"
            ) if more_count > 0 else ""
            return "<ul class='list-disc ml-4 space-y-1 xpand'>" + "".join(items) + more_btn + "</ul>"
        return linkify(str(value))

    enrichment_html = ""
    if enrichment_data.get("enabled"):
        providers = enrichment_data.get("providers", {})
        skipped = enrichment_data.get("skipped", [])
        from stealthops import views

        tab_buttons: list[str] = []
        tab_panels: list[str] = []
        tab_buttons.append(
            "<button type='button' data-enrich-tab-btn='overview' "
            "class='px-3 py-1.5 text-xs rounded-md border border-cyan-600 bg-cyan-900/40 text-cyan-200'>Overview</button>"
        )
        not_applicable = [views.display_name(str(i.get("provider", "-"))) for i in skipped
                          if str(i.get("reason", "")).startswith("unsupported_target_type")]
        other_skips = [i for i in skipped if not str(i.get("reason", "")).startswith("unsupported_target_type")]
        order = views.ordered(providers)
        overview_rows: list[str] = []
        for provider in order:
            payload = providers.get(provider, {})
            if views.is_not_applicable(payload):
                not_applicable.append(views.display_name(provider))
                continue
            text, tone = views.headline(provider, payload, query_value)
            tone_class = _VIEW_TONES.get(tone or "", "text-slate-100")
            overview_rows.append(
                "<tr class='border-t border-slate-700/60'>"
                "<td class='py-1.5 pr-3 align-top whitespace-nowrap'>"
                f"<button type='button' data-enrich-goto='{html.escape(provider)}' class='text-cyan-300 "
                f"hover:text-cyan-200 hover:underline cursor-pointer'>{html.escape(views.display_name(provider))}"
                "</button></td>"
                f"<td class='py-1.5 pr-3 align-top {tone_class}'>"
                f"{html.escape(text or '-')}</td></tr>"
            )
        skipped_lines = (
            (f"<p class='text-xs text-slate-500 mt-2'>Not applicable to this target type: "
             f"{html.escape(', '.join(sorted(set(not_applicable))))}</p>" if not_applicable else "")
            + "".join(
                "<p class='text-xs text-amber-300 mt-1'>Skipped "
                + html.escape(views.display_name(str(item.get("provider", "-"))))
                + ": " + html.escape(str(item.get("reason", "-"))) + "</p>"
                for item in other_skips
            )
        )
        from stealthops import flags as _flags
        flag_items = []
        for f in _flags.collect(providers, order):
            tone_class = _VIEW_TONES.get(f.get("tone") or "", "text-slate-100")
            when = f" ({f['date']})" if f.get("date") else ""
            flag_items.append(f"<li class='{tone_class}'>{html.escape(views.display_name(f['provider']))}: "
                              f"{html.escape(f['text'] + when)}</li>")
        flag_html = (
            "<div class='mb-3'><p class='text-xs text-slate-400 mb-1'>Provider flags: what each provider says "
            "(StealthOps does not rate indicators)</p>"
            + ("<ul class='text-xs space-y-0.5'>" + "".join(flag_items) + "</ul>" if flag_items
               else "<p class='text-xs text-slate-400'>No provider flagged it.</p>")
            + "</div>"
        )
        tab_panels.append(
            "<div data-enrich-tab-panel='overview'>"
            + flag_html
            + ("<table class='w-full text-xs'><tbody>" + "".join(overview_rows) + "</tbody></table>"
               if overview_rows else "<p class='text-xs text-slate-400'>No provider results.</p>")
            + skipped_lines
            + "</div>"
        )

        for provider in order:
            payload = providers.get(provider, {})
            name = views.display_name(provider)
            is_unsupported = views.is_not_applicable(payload)
            if is_unsupported:
                btn_class = "px-3 py-1.5 text-xs rounded-md border border-slate-700/40 bg-slate-900/20 text-slate-600 italic cursor-default"
            else:
                btn_class = "px-3 py-1.5 text-xs rounded-md border border-slate-700 bg-slate-900/60 text-slate-200"
            tab_buttons.append(
                "<button type='button' "
                f"data-enrich-tab-btn='{html.escape(provider)}' "
                f"class='{btn_class}'>"
                + html.escape(name)
                + "</button>"
            )
            # Every field the provider returned, bookkeeping included, folded away: nothing is out of
            # reach, and the view above stays the reading surface.
            raw_rows = []
            if isinstance(payload, dict):
                for key in sorted(payload.keys()):
                    if key.startswith("_"):
                        continue
                    value = payload.get(key)
                    if value in (None, "", []):
                        continue
                    is_wide_table = isinstance(value, list) and bool(value) and all(isinstance(v, dict) for v in value)
                    if is_wide_table:
                        raw_rows.append(
                            "<tr><td colspan='2' class='py-1.5 align-top text-xs'>"
                            f"<div class='text-slate-400 mb-1'>{html.escape(views.label(key))}</div>"
                            + render_enrichment_value(provider, str(key), value)
                            + "</td></tr>"
                        )
                    else:
                        raw_rows.append(
                            "<tr>"
                            f"<td class='py-1.5 pr-3 align-top text-slate-400 whitespace-nowrap'>{html.escape(views.label(key))}</td>"
                            "<td class='py-1.5 align-top text-slate-100 text-xs'>"
                            + render_enrichment_value(provider, str(key), value)
                            + "</td>"
                            "</tr>"
                        )
            if is_unsupported:
                panel_body = "<p class='text-xs text-slate-500 italic'>Not applicable for this target type.</p>"
            else:
                panel_body = render_view(provider_view(provider, payload, query_value))
                if provider == "wayback" and isinstance(payload, dict):
                    panel_body += wayback_urls_control(payload, job_id)
                if raw_rows:
                    panel_body += (
                        "<details class='mt-3 border-t border-slate-700/60 pt-2'>"
                        "<summary class='text-xs text-slate-400 cursor-pointer'>All fields</summary>"
                        "<table class='w-full text-xs mt-2'><tbody>" + "".join(raw_rows) + "</tbody></table></details>"
                    )
            tab_panels.append(
                "<div data-enrich-tab-panel='"
                + html.escape(provider)
                + "' class='hidden'>"
                "<div class='flex items-center gap-2 mb-2'>"
                f"<p class='text-sm font-semibold'>{html.escape(name)}</p>"
                "</div>"
                "<div class='p-3 rounded-lg bg-slate-900/60 border border-slate-700'>"
                + panel_body
                + "</div></div>"
            )

        enrichment_html = (
            "<section class='bg-slate-800/70 rounded-xl p-5 shadow-xl mt-4'>"
            "<h3 class='font-semibold mb-2'>Enrichment</h3>"
            "<div data-enrich-tabs class='space-y-3'>"
            "<div class='flex flex-wrap gap-2'>"
            + "".join(tab_buttons)
            + "</div>"
            "<div class='space-y-3'>"
            + "".join(tab_panels)
            + "</div></div></section>"
        )

    json_panel = ""
    if show_json:
        json_panel = (
            "<section class='bg-slate-800/70 rounded-xl p-5 shadow-xl mt-4'>"
            "<h3 class='font-semibold mb-2'>Raw JSON</h3>"
            f"<pre class='bg-slate-900 text-slate-100 p-4 rounded-lg overflow-x-auto text-xs'>{html.escape(json.dumps(results, indent=2))}</pre>"
            "</section>"
        )

    whois_cmd = html.escape(f"whois {dns_data.get('domain', '<domain>')}")
    http_cmd = html.escape(f"curl -I {header_data.get('url', '<url>')}")
    whois_missing_domain = (
        is_ip_query
        and whois_error.lower().startswith("unable to derive domain for whois from ip target")
        and not whois_record
    )

    if is_ip_query and address_data.get("reverse_dns") and not address_error:
        address_panel_html = (
            "<p class='text-slate-100 text-sm'>" + html.escape(query_value) + "</p>"
            "<p class='text-slate-300 text-sm mt-1'>No reverse DNS name: the address has no PTR record "
            "(common, and not an error).</p>"
        )
    elif ip_reverse_lookup_failed:
        address_panel_html = (
            "<p class='text-slate-100 text-sm'><span class='text-amber-300'>lookup failed</span> "
            + html.escape(query_value)
            + "</p>"
            "<p class='text-slate-300 text-sm mt-1'>Could not find a domain name corresponding to this IP address.</p>"
        )
    elif address_summary:
        address_panel_html = f"<table class='text-sm w-full'><tbody>{render_kv_rows(address_summary)}</tbody></table>"
    else:
        address_panel_html = "<p class='text-slate-400 text-sm'>Awaiting data...</p>"

    if whois_missing_domain:
        whois_panel_html = "<p class='text-slate-300 text-sm'>Don't have a domain name for which to get a record</p>"
    elif whois_record and is_ip_query and whois_summary_lines(whois_record):
        derived = address_data.get("derived_domain") or "the reverse-DNS name's domain"
        whois_panel_html = (
            "<p class='text-slate-400 text-xs mb-2'>WHOIS of " + html.escape(str(derived))
            + ", the domain of this IP's reverse-DNS name: who runs that name, rarely who holds the IP "
              "(see Network Whois record).</p>"
            + render_pre_block("\n".join(whois_summary_lines(whois_record)), compact=True)
            + "<details class='mt-2 text-sm'><summary class='cursor-pointer text-cyan-300'>Whole record</summary>"
            + render_pre_block(whois_record, compact=True) + "</details>")
    elif whois_record:
        whois_panel_html = render_pre_block(whois_record, compact=True)
    elif whois_error:
        whois_panel_html = "<p class='text-slate-300 text-sm'>No WHOIS record returned.</p>"
    elif whois_warning:
        whois_panel_html = "<p class='text-slate-300 text-sm'>Attempting WHOIS lookup...</p>"
    else:
        whois_panel_html = "<p class='text-slate-400 text-sm'>Awaiting data...</p>"

    if network_whois_record:
        network_panel_html = render_network_record(network_whois_record)
        network_panel_min_h = "min-h-[4rem]"
    elif network_notice:
        network_panel_html = "<p class='text-slate-300 text-sm'>No network WHOIS record to display.</p>"
        network_panel_min_h = "min-h-[4rem]"
    else:
        network_panel_html = "<p class='text-slate-400 text-sm'>Awaiting data...</p>"
        network_panel_min_h = "min-h-[12rem]"

    if headers_not_fetched:
        headers_section_html = (
            "<section class='bg-slate-800/70 rounded-xl px-4 py-3 shadow-xl mt-4 text-sm'>"
            f"<span class='font-semibold pr-3' title='{http_cmd}'>HTTP Headers</span>"
            f"<table class='inline'><tbody>{headers_rows}</tbody></table></section>")
    else:
        headers_section_html = f"""<section class='bg-slate-800/70 rounded-xl p-5 shadow-xl mt-4'>
  <h3 class='font-semibold mb-2' title='{http_cmd}'>HTTP Headers</h3>
  <table class='text-sm w-full'>
    <tbody>
      <tr><td class='py-1 pr-3 text-slate-400'>URL</td><td class='py-1 break-all'>{html.escape(str(header_data.get('url', '-')))}</td></tr>
      <tr><td class='py-1 pr-3 text-slate-400'>Status Code</td><td class='py-1'>{html.escape(str(header_data.get('status_code', '-')))}</td></tr>
      <tr><td class='py-1 pr-3 text-slate-400'>Final URL</td><td class='py-1 break-all'>{html.escape(str(header_data.get('final_url', '-')))}</td></tr>
      <tr><td class='py-1 pr-3 text-slate-400'>Tor Routed</td><td class='py-1'>{html.escape(str(header_data.get('tor_routed', '-')))}</td></tr>
    </tbody>
  </table>
  <table class='text-sm w-full mt-3'>
    <thead><tr><th class='text-left py-1 pr-3 text-slate-400'>Header</th><th class='text-left py-1 text-slate-400'>Value</th></tr></thead>
    <tbody>{headers_rows}</tbody>
  </table>
</section>"""

    download_bar = (
        "<div class='flex justify-end mt-4 mb-1'>"
        f"<a href='/query/report/{html.escape(job_id)}' "
        "class='px-3 py-1.5 text-xs rounded-md border border-slate-600 bg-slate-800 hover:bg-slate-700 text-slate-200'>"
        "&#8595; Download PDF</a></div>"
        if job_id else ""
    )

    if cached_at:
        age_secs = int(time.time() - cached_at)
        if age_secs < 60:
            age_str = "less than a minute"
        elif age_secs < 3600:
            m = age_secs // 60
            age_str = f"{m} minute{'s' if m != 1 else ''}"
        else:
            h = age_secs // 3600
            age_str = f"{h} hour{'s' if h != 1 else ''}"
        age_label = f"Cached {age_str} ago — "
    else:
        age_label = ""
    cache_banner = (
        "<div class='text-xs text-slate-400 mt-3 mb-1'>"
        f"{age_label}"
        "<button id='refresh-btn' type='button' "
        "class='text-cyan-400 underline hover:text-cyan-300'>Refresh</button></div>"
    )

    passive_banner = (
        "<div class='mt-2 rounded-lg border border-emerald-700 bg-emerald-900/30 px-3 py-2 text-xs "
        "text-emerald-200'>Passive only: third-party sources only. Live DNS, MX, PTR and HTTP headers "
        "were not queried, and providers that ask the target's nameservers were skipped.</div>"
        if results.get("passive_only") else ""
    )
    try:
        from stealthops.noise import report_context
        context_lines = report_context(results)
    except Exception:  # advisory only
        context_lines = []
    context_html = (
        "<section class='bg-slate-800/70 rounded-xl p-5 shadow-xl mt-2'>"
        "<h3 class='font-semibold mb-2' title='Tranco popularity and noise checks: how much a result can "
        "mean, never a verdict'>Context</h3><ul class='list-disc ml-5 space-y-1 text-sm text-amber-200'>"
        + "".join(f"<li class='break-words'>{html.escape(c.strip(' -'))}</li>" for c in context_lines)
        + "</ul></section>"
        if context_lines else ""
    )

    if results.get("asn_query"):
        # ASN targets: the engine runs only the RDAP autnum lookup (no DNS/WHOIS/headers), so show
        # that instead of empty address panels; the free ASN providers fill the enrichment tabs.
        asn_rdap = results.get("asn_rdap") or {}
        asn_rows = "".join(
            "<tr>"
            f"<td class='py-1 pr-3 text-slate-400 align-top whitespace-nowrap'>{html.escape(label)}</td>"
            f"<td class='py-1 break-all'>{linkify(str(asn_rdap.get(field)))}</td>"
            "</tr>"
            for field, label in (
                ("handle", "Handle"), ("name", "Name"), ("org_name", "Organization"), ("type", "Type"),
                ("country", "Country"), ("autnum_range", "Autnum range"), ("creation_date", "Registered"),
                ("updated_date", "Last updated"), ("abuse_email", "Abuse e-mail"), ("abuse_phone", "Abuse phone"),
                ("rdap_url", "RDAP source"),
            )
            if asn_rdap.get(field) not in (None, "")
        )
        asn_error = (f"<p class='text-amber-300 text-xs mb-2 break-words'>{html.escape(str(asn_rdap['asn_rdap_error']))}</p>"
                     if asn_rdap.get("asn_rdap_error") else "")
        asn_record = str(asn_rdap.get("asn_rdap_record") or "").strip()
        asn_html = (
            "<section class='bg-slate-800/70 rounded-xl p-5 shadow-xl mt-2'>"
            f"<h3 class='font-semibold mb-2' title='RDAP autnum/{html.escape(str(results.get('asn_query')))}'>"
            f"ASN lookup: AS{html.escape(str(results.get('asn_query')))}</h3>"
            + asn_error
            + (f"<table class='text-sm w-full'><tbody>{asn_rows}</tbody></table>" if asn_rows else "")
            + "</section>"
            + ("<section class='bg-slate-800/70 rounded-xl p-5 shadow-xl mt-4'>"
               "<h3 class='font-semibold mb-2'>ASN RDAP record</h3>"
               + render_pre_block(asn_record, compact=True) + "</section>" if asn_record else "")
        )
        return cache_banner + download_bar + passive_banner + asn_html + enrichment_html + json_panel

    return cache_banner + download_bar + passive_banner + context_html + enrichment_html + f"""
<section class='bg-slate-800/70 rounded-xl p-5 shadow-xl mt-4'>
  <h3 class='font-semibold mb-2'>Address lookup</h3>
  <div class='min-h-[4rem]'>
    {address_panel_html}
  </div>
</section>
<section class='bg-slate-800/70 rounded-xl p-5 shadow-xl mt-4'>
  <h3 class='font-semibold mb-2' title='{whois_cmd}'>Domain Whois summary</h3>
  <div class='min-h-[4rem]'>
    {("<p class='text-amber-300 text-xs mb-2 break-words'>" + html.escape(whois_warning) + "</p>") if whois_warning else ""}
    {("<p class='text-amber-300 text-xs mb-2 break-words'>" + html.escape(whois_error) + "</p>") if whois_error and not whois_missing_domain else ""}
    {whois_panel_html}
  </div>
</section>
<section class='bg-slate-800/70 rounded-xl p-5 shadow-xl mt-4'>
  <h3 class='font-semibold mb-2'>Network Whois record</h3>
  {"<p class='text-amber-300 text-xs mb-2'>" + html.escape(network_notice) + "</p>" if network_notice else ""}
  <div class='{network_panel_min_h}'>
    {network_panel_html}
  </div>
</section>
<section class='bg-slate-800/70 rounded-xl p-5 shadow-xl mt-4'>
  <h3 class='font-semibold mb-2'>DNS records</h3>
  {"".join("<p class='text-amber-300 text-xs mb-2 break-words'>" + html.escape(note) + "</p>" for note in dns_notices)}
  <table class='text-sm w-full table-auto'>
    <thead><tr><th class='text-left py-1 pr-3 text-slate-400'>Name</th><th class='text-left py-1 pr-3 text-slate-400'>Class</th><th class='text-left py-1 pr-3 text-slate-400'>Type</th><th class='text-left py-1 text-slate-400'>Data</th><th class='text-left py-1 pl-3 text-slate-400'>TTL</th></tr></thead>
    <tbody>{dns_records_html}</tbody>
  </table>
</section>
{tenant_section_html}
{mail_section_html}
{cloud_section_html}
{headers_section_html}
{json_panel}
"""


def render_enrichment_pending(enrich_selection: str) -> str:
    selected = parse_enrichment_selection(enrich_selection)
    if not selected:
        return ""
    selected_text = ", ".join(selected)
    return (
        "<section class='bg-slate-800/70 rounded-xl p-5 shadow-xl mt-4'>"
        "<h3 class='font-semibold mb-2'>Enrichment</h3>"
        "<div class='rounded-lg border border-cyan-700/60 bg-cyan-900/20 p-3'>"
        "<p class='text-cyan-200 text-sm'>Gathering enrichment data for "
        + html.escape(selected_text)
        + "...</p>"
        "</div>"
        "</section>"
    )


def _render_login(error: str = "") -> str:
    err_html = f"<p class='text-red-400 mt-3 text-sm'>{html.escape(error)}</p>" if error else ""
    return f"""<!doctype html><html>
<head><meta charset='utf-8'/><meta name='viewport' content='width=device-width,initial-scale=1'/>
<title>StealthOps — Sign In</title>{STYLESHEET_TAG}</head>
<body class='bg-slate-950 text-slate-100 min-h-screen flex items-center justify-center'>
<div class='w-full max-w-sm p-8 bg-slate-800/70 rounded-xl shadow-xl'>
  <h1 class='text-2xl font-bold mb-6'>StealthOps</h1>
  <form method='post' action='/login' class='space-y-4'>
    <div><label class='block text-sm mb-1'>Username</label>
    <input name='username' autocomplete='username' required
      class='w-full rounded-lg bg-slate-900 border border-slate-700 px-3 py-2'/></div>
    <div><label class='block text-sm mb-1'>Password</label>
    <input name='password' type='password' autocomplete='current-password' required
      class='w-full rounded-lg bg-slate-900 border border-slate-700 px-3 py-2'/></div>
    <button class='w-full px-4 py-2 rounded-lg font-semibold text-white bg-cyan-600 hover:bg-cyan-500'>Sign in</button>
  </form>
  {err_html}
</div></body></html>"""


def free_providers() -> list[str]:
    """Keyless providers that run on every web query (they cost nothing and need no account)."""
    return [n for n, spec in sorted(PROVIDER_SPECS.items())
            if not spec.env_vars and not spec.opt_in and not spec.fallback_for]


@dataclass
class PageContext:
    """What the page renderers need from build_app (all fixed once the app is built)."""

    server_mode: bool
    training_mode: bool
    tor_engine: Any
    enrichment_manager: Any
    web_state: dict
    get_tor_ok: Callable[[], bool]
    auth_module: Any = None
    settings_provider_order: list = field(default_factory=list)
    # Full key values in the settings page (Show / Copy): only for the local personal dashboard.
    reveal_keys: bool = True


_TARGET_LABELS: dict[tuple[str, ...], str] = {
    ("ip", "domain", "url"): "IP · Domain · URL",
    ("ip", "domain"): "IP · Domain",
    ("ip", "asn"): "IP · ASN",
    ("ip", "domain", "url", "asn"): "IP · Domain · URL · ASN",
    ("ip",): "IP",
    ("domain", "url"): "Domain · URL",
    ("asn",): "ASN",
}


def _settings_target_label(provider: str) -> str:
    spec = PROVIDER_SPECS.get(provider)
    if not spec:
        return ""
    return _TARGET_LABELS.get(tuple(spec.target_types), " · ".join(spec.target_types))


def render_page(
    ctx: PageContext,
    results: dict | None = None,
    target: str = "",
    route_mode: str = "public",
    error: str = "",
    notice: str = "",
    update_source: str = "",
    enrich_selection: str = "off",
    username: str = "",
    enrichment_mgr: "EnrichmentManager | None" = None,
    passive_only: bool | None = None,
    fetch_headers: bool | None = None,
) -> str:
    server_mode, training_mode, tor_engine, enrichment_manager, web_state, get_tor_ok = (
        ctx.server_mode, ctx.training_mode, ctx.tor_engine, ctx.enrichment_manager, ctx.web_state, ctx.get_tor_ok
    )
    route_mode = normalize_route_mode(route_mode, "public") or "public"
    if passive_only is None:
        passive_only = bool(web_state.get("passive_only"))
    if fetch_headers is None:
        fetch_headers = bool(web_state.get("fetch_headers"))
    stealth_ready = get_tor_ok() if route_mode != "public" else False
    tor_starting = route_mode != "public" and not stealth_ready and tor_engine.is_warming()
    if route_mode == "public":
        shield_class, shield_text = "bg-cyan-600", "PUBLIC MODE"
    elif route_mode == "stealth":
        shield_class = "bg-emerald-600" if stealth_ready else "bg-amber-600"
        shield_text = "STEALTH MODE READY" if stealth_ready else "STEALTH \u2014 TOR UNAVAILABLE (HEADERS BLOCKED)"
    else:
        shield_class = "bg-violet-600" if stealth_ready else "bg-red-600"
        shield_text = "STRICT MODE READY" if stealth_ready else "STRICT MODE UNAVAILABLE"
    if tor_starting:
        shield_class = "bg-slate-600"
        shield_text = f"{route_mode.upper()} — TOR STARTING…"
    warning = ""
    if route_mode != "public" and not stealth_ready and not tor_starting:
        warning = (
            "<p class='text-red-400 text-sm mt-2'>Warning: "
            + html.escape(str(tor_engine.last_error or "Tor unavailable"))
            + ".</p>"
        )
    runtime_note = (
        "<p class='text-slate-300 text-xs mt-2'>Runtime: "
        + html.escape(str(tor_engine.last_update_message))
        + "</p>"
        if tor_engine.last_update_message and not training_mode and not server_mode
        else ""
    )
    notice_html = f"<p class='text-cyan-300 mt-3'>{html.escape(str(notice))}</p>" if notice else ""

    result_html = render_results(results, False) if results else ""

    error_html = f"<p class='text-red-400 mt-3'>{html.escape(str(error))}</p>" if error else ""
    tor_manage = ""
    if route_mode != "public" and not stealth_ready and not tor_starting:
        tor_manage = f"""
    <section class='bg-slate-800/70 rounded-xl p-5 shadow-xl mt-4'>
      <h2 class='text-lg font-semibold'>Tor Setup</h2>
      <p class='text-sm text-slate-300 mt-1'>No verified Tor route detected for Stealth Mode. You can bootstrap or update managed Tor runtime now.</p>
      <p class='text-xs text-slate-400 mt-1'>Download can take 1-2 minutes depending on connection speed.</p>
      <p class='text-xs text-slate-400 mt-2 break-all'>{html.escape(update_source)}</p>
      <form method='post' action='/tor/manage' class='mt-3 space-y-3' onsubmit="const btn=this.querySelector('button[type=submit]'); if (btn) {{ btn.disabled=true; btn.textContent='Downloading Tor...'; btn.classList.add('opacity-70','cursor-not-allowed'); }}">
        <label class='flex items-center gap-2 text-sm'>
          <input type='checkbox' name='confirm_download' />
          Confirm download from the source above
        </label>
        <button type='submit' name='force_update' value='1' class='bg-emerald-600 hover:bg-emerald-500 px-4 py-2 rounded-lg font-semibold'>Install / Update Managed Tor</button>
      </form>
    </section>
"""
    if training_mode or server_mode:
        run_button_label = "Run Query"
        run_button_class = "bg-cyan-600 hover:bg-cyan-500"
    else:
        run_button_label = f"Run Query ({route_mode.capitalize()})"
        run_button_class = {
            "stealth": "bg-emerald-600 hover:bg-emerald-500",
            "strict": "bg-violet-600 hover:bg-violet-500",
        }.get(route_mode, "bg-cyan-600 hover:bg-cyan-500")
    parsed_selection = parse_enrichment_selection(enrich_selection)
    all_enabled_selected = parsed_selection == ["all-enabled"]
    selected_enrich = set(parsed_selection)
    providers = (enrichment_mgr or enrichment_manager).provider_status()
    if training_mode:
        enabled_names = sorted(
            name for name, item in providers.items()
            if item.get("has_key") and item.get("adapter_ready")
        )
        provider_strip = (
            "<div class='mt-3 flex flex-wrap gap-2 items-center'>"
            + "".join(
                f"<span class='px-2 py-1 rounded-md border border-emerald-700 bg-emerald-900/30 text-emerald-200 text-xs'>{html.escape(name)}</span>"
                for name in enabled_names
            )
            + (
                "<span class='text-xs text-slate-400 self-center ml-1'>All enabled providers will run automatically.</span>"
                if enabled_names else
                "<span class='text-xs text-slate-400'>No enrichment providers configured.</span>"
            )
            + "</div>"
        )
    else:
        free = free_providers()
        # The default is "all applicable"; an explicit list from the last query keeps the boxes.
        explicit = [p for p in parsed_selection if p not in ("all-enabled", "all") and p not in free]
        use_all = all_enabled_selected or not explicit
        provider_labels: list[str] = []
        for name in sorted(PROVIDER_SPECS.keys()):
            if name in free:
                continue
            item = providers.get(name, {})
            has_key = bool(item.get("has_key"))
            adapter_ready = bool(item.get("adapter_ready"))
            opt_in = bool(item.get("opt_in"))
            checked = "checked" if (use_all and has_key and adapter_ready and not opt_in) or (name in selected_enrich) else ""
            disabled = "" if has_key and adapter_ready else "disabled"
            usable = "1" if has_key and adapter_ready else "0"
            chip_class = (
                "border-emerald-500 bg-emerald-900/30 text-emerald-200"
                if has_key and adapter_ready
                else ("border-amber-500 bg-amber-900/20 text-amber-200" if has_key else "border-slate-700 bg-slate-900/50 text-slate-400")
            )
            opt_in_note = " title='On demand only: not part of All applicable'" if opt_in else ""
            provider_labels.append(
                f"<label data-provider-chip='1'{opt_in_note} class='inline-flex items-center gap-2 px-2 py-1 rounded-md border transition "
                + chip_class
                + "'>"
                + f"<input type='checkbox' name='enrich' value='{html.escape(name)}' data-usable='{usable}' "
                f"{checked} {disabled} class='accent-cyan-500' />"
                + f"<span class='text-xs'>{html.escape(name)}</span>"
                + "</label>"
            )
        provider_strip = (
            "<div class='mt-3'>"
            "<label class='inline-flex items-center gap-2 text-sm text-slate-200' title='Run every provider "
            "with a key that supports this kind of indicator (IP, domain, URL or ASN); unticked, pick "
            "providers below'>"
            f"<input type='checkbox' id='enrich-all' name='enrich_all' value='1' {'checked' if use_all else ''} "
            "class='accent-cyan-500' /> All applicable providers</label>"
            "<div id='provider-strip' class='mt-2 flex flex-wrap gap-2'>"
            + "".join(provider_labels)
            + "</div>"
            + (f"<p class='mt-2 text-xs text-slate-400'>Free providers ({html.escape(', '.join(free))}) run "
               "for every indicator they support.</p>" if free else "")
            + "</div>"
        )

    if training_mode:
        _hdr_badge = "<div class='px-4 py-2 rounded-full bg-cyan-600 text-white text-sm font-semibold'>Public Mode</div>"
        _hdr_toggle = ""
        _form_route = ""
        _route_note = ""
    else:
        _hdr_badge = f"<div class='px-4 py-2 rounded-full {shield_class} text-white text-sm font-semibold'>Privacy Shield: {shield_text}</div>"
        _mode_active = {
            "public": "bg-cyan-600 text-white",
            "stealth": "bg-emerald-600 text-white",
            "strict": "bg-violet-600 text-white",
        }
        _mode_buttons = "".join(
            f"<button name='route_mode' value='{m}' title='{html.escape(ROUTE_MODE_SUMMARY[m])}' "
            f"class='px-3 py-1 text-xs font-semibold "
            f"{_mode_active[m] if m == route_mode else 'bg-slate-700 text-slate-300 hover:bg-slate-600'}'>"
            f"{m.capitalize()}</button>"
            for m in ("public", "stealth", "strict")
        )
        _hdr_toggle = (
            f"<form method='post' action='/mode' class='inline-flex rounded-lg overflow-hidden border border-slate-600'>"
            f"{_mode_buttons}</form>"
        )
        _form_route = f"<input type='hidden' name='route_mode' value='{html.escape(route_mode)}' />"
        _route_note = html.escape(ROUTE_MODE_SUMMARY.get(route_mode, "")) + "."

    _passive_toggle = "" if training_mode else (
        "<label class='flex items-center gap-2 text-sm text-slate-300' title='Third-party sources only: skip "
        "live DNS, PTR, HTTP headers and providers that query the target&#39;s nameservers (MXToolbox; ViewDNS "
        "live lookups). Nothing reaches infrastructure the target controls.'>"
        f"<input type='checkbox' name='passive_only' value='1' {'checked' if passive_only else ''} "
        "class='rounded bg-slate-900 border-slate-600' /> Passive only "
        "<span class='text-xs text-slate-500'>(no live DNS, headers or nameserver-querying providers)</span>"
        "</label>"
    )

    _via = "through Tor" if route_mode != "public" else "directly from this machine"
    _headers_toggle = (
        "<label class='flex items-center gap-2 text-sm text-slate-300' title='Requests the target&#39;s web page "
        "to read its HTTP headers: the one step the target itself sees. Off by default, as in the console.'>"
        f"<input type='checkbox' name='fetch_headers' value='1' {'checked' if fetch_headers else ''} "
        "class='rounded bg-slate-900 border-slate-600' /> Fetch headers "
        f"<span class='text-xs text-slate-500'>(contacts the target, {_via})</span>"
        "</label>"
    )

    # Download link — always visible
    _download_nav = (
        "<a href='/download' class='text-slate-400 hover:text-slate-100 text-sm leading-none' "
        "title='Download / Install StealthOps'>&#8595; Install</a>"
    )
    _bulk_nav = (
        "<a href='/bulk' class='text-slate-400 hover:text-slate-100 text-sm leading-none' "
        "title='Bulk indicator triage'>Bulk</a>"
    )

    # Right-side nav: gear icon (personal) or user settings badge (server)
    if training_mode:
        _settings_nav = f"{_bulk_nav}{_download_nav}"
    elif server_mode and username:
        _settings_nav = (
            f"{_bulk_nav}"
            f"{_download_nav}"
            f"<a href='/settings' class='flex items-center gap-1.5 px-3 py-1.5 rounded-lg "
            f"bg-slate-800 hover:bg-slate-700 border border-slate-700 text-sm text-slate-200'>"
            f"<span class='text-slate-400 text-base leading-none'>⚙</span>"
            f"<span>{html.escape(username)}</span>"
            f"</a>"
            f"<form method='post' action='/logout' style='display:inline'>"
            f"<button class='text-sm text-slate-400 hover:text-white'>Sign out</button>"
            f"</form>"
        )
    else:
        _settings_nav = (
            f"{_bulk_nav}"
            f"{_download_nav}"
            f"<a href='/settings' class='text-slate-400 hover:text-slate-100 text-2xl leading-none' title='Settings'>⚙</a>"
        )

    return f"""
<!doctype html>
<html>
<head>
  <meta charset='utf-8' />
  <meta name='viewport' content='width=device-width, initial-scale=1' />
  <title>StealthOps</title>
  {STYLESHEET_TAG}
</head>
<body class='bg-slate-950 text-slate-100 min-h-screen'>
  <main class='max-w-6xl mx-auto p-6'>
    <header class='flex items-center justify-between mb-8'>
      <div>
        <h1 class='text-3xl font-bold tracking-tight'>StealthOps</h1>
        <p class='text-slate-400 text-xs mt-1'>Privacy-first infrastructure investigation</p>
      </div>
      <div class='flex items-center gap-3'>
        {_hdr_badge}
        {_hdr_toggle}
        {_settings_nav}
      </div>
    </header>

    {warning}
    {runtime_note}

    <section class='bg-slate-800/70 rounded-xl p-5 shadow-xl'>
      <form id='query-form' method='post' action='/query' class='space-y-4'>
        <div>
          <label class='block text-sm mb-1'>Domain, URL, IP, ASN, or file hash (MD5 / SHA-1 / SHA-256)</label>
          <input name='target' value='{html.escape(target)}' required placeholder='example.com, 192.0.2.1, AS64500, or a file hash' class='w-full rounded-lg bg-slate-900 border border-slate-700 px-3 py-2' />
        </div>
        {provider_strip}
        {_form_route}
        {_headers_toggle}
        {_passive_toggle}
        <div class='flex gap-3'>
          <button class='px-4 py-2 rounded-lg font-semibold text-white {run_button_class}'>{html.escape(run_button_label)}</button>
          <span class='self-center text-xs text-slate-400'>{_route_note}</span>
        </div>
      </form>
      {error_html}
      {notice_html}
    </section>

    {tor_manage}

    <section class='mt-2'>
      <div id='results-panel'>{result_html}</div>
    </section>
  </main>
  <script>
    (function() {{
      const form = document.getElementById('query-form');
      const panel = document.getElementById('results-panel');
      if (!form || !panel) return;

      function initEnrichmentTabs(root) {{
        const scope = root || document;
        const groups = scope.querySelectorAll('[data-enrich-tabs]');
        groups.forEach(function(group) {{
          const buttons = Array.from(group.querySelectorAll('[data-enrich-tab-btn]'));
          const panels = Array.from(group.querySelectorAll('[data-enrich-tab-panel]'));
          if (!buttons.length || !panels.length) return;

          function activate(name) {{
            buttons.forEach(function(btn) {{
              const active = btn.getAttribute('data-enrich-tab-btn') === name;
              if (active) {{
                btn.classList.remove('border-slate-700', 'bg-slate-900/60', 'text-slate-200');
                btn.classList.add('border-cyan-600', 'bg-cyan-900/40', 'text-cyan-200');
              }} else {{
                btn.classList.remove('border-cyan-600', 'bg-cyan-900/40', 'text-cyan-200');
                btn.classList.add('border-slate-700', 'bg-slate-900/60', 'text-slate-200');
              }}
            }});
            panels.forEach(function(p) {{
              const show = p.getAttribute('data-enrich-tab-panel') === name;
              p.classList.toggle('hidden', !show);
            }});
          }}

          group.querySelectorAll('[data-enrich-goto]').forEach(function(link) {{
            link.addEventListener('click', function() {{ activate(link.getAttribute('data-enrich-goto') || ''); }});
          }});

          let active = '';
          buttons.forEach(function(btn) {{
            btn.addEventListener('click', function() {{
              const name = btn.getAttribute('data-enrich-tab-btn') || '';
              activate(name);
            }});
            if (!active) active = btn.getAttribute('data-enrich-tab-btn') || '';
          }});
          if (active) activate(active);
        }});
      }}

      async function pollJob(jobId) {{
        while (true) {{
          const res = await fetch(`/query/status/${{jobId}}`);
          if (!res.ok) {{
            panel.innerHTML = "<p class='text-red-400'>Failed to load query status.</p>";
            return;
          }}
          const data = await res.json();
          if (typeof data.html === 'string') {{
            panel.innerHTML = data.html;
            initEnrichmentTabs(panel);
          }}
          if (data.done) {{
            return;
          }}
          await new Promise(r => setTimeout(r, 400));
        }}
      }}

      async function runQuery(forceRefresh) {{
        const selectedEnrich = Array.from(form.querySelectorAll('input[name="enrich"]:checked')).map(function(i) {{ return i.value; }});
        const pendingEnrichment = selectedEnrich.length
          ? "<section class='bg-slate-800/70 rounded-xl p-5 shadow-xl mt-4'><h3 class='font-semibold mb-2'>Enrichment</h3><div class='rounded-lg border border-cyan-700/60 bg-cyan-900/20 p-3'><p class='text-cyan-200 text-sm'>Gathering enrichment data for "
            + selectedEnrich.join(", ")
            + "...</p></div></section>"
          : "";
        panel.innerHTML = ""
          + "<section class='bg-slate-800/70 rounded-xl p-5 shadow-xl mt-6'><h3 class='font-semibold mb-2'>Address lookup</h3><div class='min-h-[9rem] text-slate-400 text-sm'>Collecting...</div></section>"
          + "<section class='bg-slate-800/70 rounded-xl p-5 shadow-xl mt-4'><h3 class='font-semibold mb-2'>Domain Whois summary</h3><div class='min-h-[18rem] text-slate-400 text-sm'>Collecting...</div></section>"
          + "<section class='bg-slate-800/70 rounded-xl p-5 shadow-xl mt-4'><h3 class='font-semibold mb-2'>Network Whois record</h3><div class='min-h-[12rem] text-slate-400 text-sm'>Collecting...</div></section>"
          + pendingEnrichment;
        const body = new FormData(form);
        if (forceRefresh) body.set('force_refresh', '1');
        const res = await fetch('/query/start', {{ method: 'POST', body, headers: {{ 'X-CSRF-Token': (document.querySelector('meta[name=csrf-token]') || {{}}).content || '' }} }});
        if (!res.ok) {{
          let msg = "Failed to start query.";
          try {{
            const errData = await res.json();
            if (errData && errData.error) msg = errData.error;
          }} catch (_) {{}}
          panel.innerHTML = "<p class='text-red-400'>" + msg + "</p>";
          return;
        }}
        const data = await res.json();
        if (!data.job_id) {{
          panel.innerHTML = "<p class='text-red-400'>Query did not return a job id.</p>";
          return;
        }}
        pollJob(data.job_id);
      }}

      const allBox = document.getElementById('enrich-all');
      function syncProviderStrip() {{
        if (!allBox) return;
        const strip = document.getElementById('provider-strip');
        form.querySelectorAll('input[name="enrich"]').forEach(function(box) {{
          box.disabled = allBox.checked || box.getAttribute('data-usable') !== '1';
        }});
        if (strip) strip.classList.toggle('opacity-40', allBox.checked);
      }}
      if (allBox) {{
        allBox.addEventListener('change', syncProviderStrip);
        syncProviderStrip();
      }}

      async function retryHeaders(btn) {{
        const jobId = btn.getAttribute('data-headers-retry');
        btn.disabled = true;
        btn.textContent = 'Fetching...';
        try {{
          const res = await fetch(`/query/headers/${{jobId}}`, {{ method: 'POST', headers: {{ 'X-CSRF-Token': (document.querySelector('meta[name=csrf-token]') || {{}}).content || '' }} }});
          const data = await res.json();
          if (res.ok && typeof data.html === 'string') {{
            panel.innerHTML = data.html;
            initEnrichmentTabs(panel);
            return;
          }}
          btn.textContent = (data && data.error) ? ('Retry failed: ' + data.error) : 'Retry failed';
        }} catch (_) {{
          btn.textContent = 'Retry failed';
        }}
        btn.disabled = false;
      }}

      function showWayback(html) {{
        panel.innerHTML = html;
        initEnrichmentTabs(panel);
        const tab = panel.querySelector("[data-enrich-tab-btn='wayback']");
        if (tab) tab.click();
        const poll = panel.querySelector('[data-wayback-poll]');
        if (poll) setTimeout(function() {{ pollWayback(poll.getAttribute('data-wayback-poll')); }}, 2500);
      }}

      async function pollWayback(jobId) {{
        try {{
          const res = await fetch(`/query/wayback-urls/${{jobId}}`);
          const data = await res.json();
          if (res.ok && typeof data.html === 'string') {{
            if (data.done) {{ showWayback(data.html); return; }}
          }} else {{
            return;
          }}
        }} catch (_) {{}}
        setTimeout(function() {{ pollWayback(jobId); }}, 2500);
      }}

      async function loadWaybackUrls(btn) {{
        const jobId = btn.getAttribute('data-wayback-urls');
        btn.disabled = true;
        btn.textContent = 'Starting...';
        try {{
          const res = await fetch(`/query/wayback-urls/${{jobId}}`, {{ method: 'POST', headers: {{ 'X-CSRF-Token': (document.querySelector('meta[name=csrf-token]') || {{}}).content || '' }} }});
          const data = await res.json();
          if (res.ok && typeof data.html === 'string') {{ showWayback(data.html); return; }}
          btn.textContent = (data && data.error) ? ('Failed: ' + data.error) : 'Failed';
        }} catch (_) {{
          btn.textContent = 'Failed';
        }}
        btn.disabled = false;
      }}

      panel.addEventListener('click', function(ev) {{
        if (ev.target && ev.target.id === 'refresh-btn') runQuery(true);
        const retry = ev.target && ev.target.closest ? ev.target.closest('[data-headers-retry]') : null;
        if (retry) retryHeaders(retry);
        const wb = ev.target && ev.target.closest ? ev.target.closest('[data-wayback-urls]') : null;
        if (wb) loadWaybackUrls(wb);
      }});

      form.addEventListener('submit', function(ev) {{
        ev.preventDefault();
        runQuery(false);
      }});

      initEnrichmentTabs(document);
    }})();
  </script>
</body>
</html>
"""


def _render_settings_page(
    ctx: PageContext,
    request: Request,
    error: str = "",
    notice: str = "",
    section: str = "api-keys",
) -> str:
    server_mode, _auth_module, _SETTINGS_PROVIDER_ORDER = (
        ctx.server_mode, ctx.auth_module, ctx.settings_provider_order
    )
    username = getattr(request.state, "username", "") if server_mode else ""

    # Build key rows
    _copy_icon = ("<svg xmlns='http://www.w3.org/2000/svg' width='13' height='13' viewBox='0 0 16 16' fill='currentColor'>"
                  "<path d='M4 1.5H3a2 2 0 0 0-2 2V14a2 2 0 0 0 2 2h10a2 2 0 0 0 2-2V3.5a2 2 0 0 0-2-2h-1v1h1"
                  "a1 1 0 0 1 1 1V14a1 1 0 0 1-1 1H3a1 1 0 0 1-1-1V3.5a1 1 0 0 1 1-1h1v-1z'/>"
                  "<path d='M9.5 1a.5.5 0 0 1 .5.5v1a.5.5 0 0 1-.5.5h-3a.5.5 0 0 1-.5-.5v-1a.5.5 0 0 1 .5-.5h3z"
                  "m-3-1A1.5 1.5 0 0 0 5 1.5H3.5A1.5 1.5 0 0 0 2 3v.5a1 1 0 0 0 1 1h10a1 1 0 0 0 1-1V3"
                  "A1.5 1.5 0 0 0 12.5 1.5H11A1.5 1.5 0 0 0 9.5 0h-3z'/></svg>")
    key_rows_html = ""
    if server_mode and username:
        user_keys = _auth_module.get_keys(username)
        for provider in _SETTINGS_PROVIDER_ORDER:
            spec = PROVIDER_SPECS.get(provider)
            if not spec or not spec.env_vars:
                continue
            current = user_keys.get(provider, "")
            masked = ("••••" + current[-4:]) if len(current) > 4 else ("••••" if current else "")
            placeholder = f"{masked} (leave blank to keep)" if current else "No key configured"
            input_id = f"ki_{provider}"
            clear_btn = (
                f"<button type='submit' name='clear_{html.escape(provider)}' value='1' "
                f"class='text-xs text-red-400 hover:text-red-300 px-2 py-1.5 rounded "
                f"border border-red-900/50 shrink-0'>Clear</button>"
            ) if current else ""
            # Server mode never sends a stored key back to the browser: masked placeholder only.
            key_rows_html += (
                f"<tr class='border-b border-slate-700/40 last:border-0'>"
                f"<td class='py-3 pr-4 align-top w-40'>"
                f"<div class='text-sm font-medium text-slate-200'>{html.escape(spec.display_name)}</div>"
                f"<div class='text-xs text-slate-500 mt-0.5'>{html.escape(_settings_target_label(provider))}</div>"
                f"</td>"
                f"<td class='py-3'>"
                f"<div class='flex items-center gap-2'>"
                f"<input id='{input_id}' name='key_{html.escape(provider)}' type='password' "
                f"value='' placeholder='{html.escape(placeholder)}' "
                f"autocomplete='off' "
                f"class='flex-1 min-w-0 rounded-lg bg-slate-900 border border-slate-700 px-3 py-1.5 text-sm font-mono'/>"
                f"{clear_btn}"
                f"</div>"
                f"</td></tr>"
            )
    else:
        # Personal mode — read from keystore
        try:
            from stealthops.keystore import get_all as _ks_all, _CONFIG_BEFORE as _KS_CFG_BEFORE, get_config as _ks_get_cfg
            all_keys = _ks_all()
        except ImportError:
            all_keys = {}
            _KS_CFG_BEFORE = {}
            def _ks_get_cfg(name: str) -> dict: return {}  # type: ignore[misc]
        for provider in _SETTINGS_PROVIDER_ORDER:
            # Config entries that appear before this provider's key row
            for cfg_entry in _KS_CFG_BEFORE.get(provider, []):
                cfg_info = _ks_get_cfg(cfg_entry["name"])
                cfg_source = cfg_info.get("source")
                cfg_value = cfg_info.get("value", "")
                cfg_display = cfg_entry["display_name"]
                cfg_desc = cfg_entry.get("description", "")
                cfg_input_id = f"ci_{cfg_entry['name']}"
                cfg_field = f"cfg_{cfg_entry['name']}"
                if cfg_source == "env":
                    key_rows_html += (
                        f"<tr class='border-b border-slate-700/40 last:border-0'>"
                        f"<td class='py-3 pr-4 align-top w-40'>"
                        f"<div class='text-sm font-medium text-slate-200'>{html.escape(cfg_display)}</div>"
                        f"<div class='text-xs text-slate-500 mt-0.5'>{html.escape(cfg_entry['env_var'])}</div>"
                        f"</td>"
                        f"<td class='py-3'>"
                        f"<div class='flex items-center gap-2'>"
                        f"<code class='text-sm font-mono text-slate-400'>{html.escape(cfg_value)}</code>"
                        f"<span class='text-xs px-1.5 py-0.5 rounded bg-slate-700 text-slate-400 border border-slate-600'>env</span>"
                        f"</div>"
                        f"<div class='text-xs text-slate-500 mt-1'>From the environment (keys.env has no value for it; a value saved here would take precedence)</div>"
                        f"</td></tr>"
                    )
                else:
                    placeholder = "Leave blank to keep current" if cfg_value else "Leave blank for default endpoint"
                    clear_btn = (
                        f"<button type='submit' name='clear_{html.escape(cfg_field)}' value='1' "
                        f"class='text-xs text-red-400 hover:text-red-300 px-2 py-1.5 rounded "
                        f"border border-red-900/50 shrink-0'>Clear</button>"
                    ) if cfg_value else ""
                    stored_note = "<div class='text-xs text-slate-500 mt-1'>saved in keys file</div>" if cfg_source == "file" else ""
                    key_rows_html += (
                        f"<tr class='border-b border-slate-700/40 last:border-0'>"
                        f"<td class='py-3 pr-4 align-top w-40'>"
                        f"<div class='text-sm font-medium text-slate-200'>{html.escape(cfg_display)}</div>"
                        f"<div class='text-xs text-slate-500 mt-0.5'>{html.escape(cfg_entry['env_var'])}</div>"
                        f"</td>"
                        f"<td class='py-3'>"
                        f"<div class='flex items-center gap-2'>"
                        f"<input id='{cfg_input_id}' name='{html.escape(cfg_field)}' type='text' "
                        f"value='{html.escape(cfg_value)}' placeholder='{html.escape(placeholder)}' "
                        f"autocomplete='off' spellcheck='false' "
                        f"class='flex-1 min-w-0 rounded-lg bg-slate-900 border border-slate-700 px-3 py-1.5 text-sm font-mono'/>"
                        f"{clear_btn}"
                        f"</div>"
                        f"<div class='text-xs text-slate-500 mt-1'>{html.escape(cfg_desc)}</div>"
                        f"{stored_note}"
                        f"</td></tr>"
                    )
        for provider in _SETTINGS_PROVIDER_ORDER:
            spec = PROVIDER_SPECS.get(provider)
            info = all_keys.get(provider, {})
            if not spec or not info.get("env_var"):
                continue
            source = info.get("source")
            current = info.get("value", "")
            masked_val = info.get("masked", "")
            display = spec.display_name
            tgt = f"{_settings_target_label(provider)} · {info.get('env_var')}" + (" · optional" if info.get("optional") else "")
            input_id = f"ki_{provider}"

            if source == "env":
                key_rows_html += (
                    f"<tr class='border-b border-slate-700/40 last:border-0'>"
                    f"<td class='py-3 pr-4 align-top w-40'>"
                    f"<div class='text-sm font-medium text-slate-200'>{html.escape(display)}</div>"
                    f"<div class='text-xs text-slate-500 mt-0.5'>{html.escape(tgt)}</div>"
                    f"</td>"
                    f"<td class='py-3'>"
                    f"<div class='flex items-center gap-2'>"
                    f"<code class='text-sm font-mono text-slate-400'>{html.escape(masked_val)}</code>"
                    f"<span class='text-xs px-1.5 py-0.5 rounded bg-slate-700 text-slate-400 border border-slate-600'>env</span>"
                    f"<button type='button' disabled title='Key set via env — copy from your environment' "
                    f"class='text-slate-600 px-2 py-1.5 rounded "
                    f"border border-slate-700/40 shrink-0 cursor-not-allowed opacity-40'>{_copy_icon}</button>"
                    f"</div>"
                    f"<div class='text-xs text-slate-500 mt-1'>From the {html.escape(str(info.get('env_var') or ''))} environment variable "
                    f"(keys.env has no value for it; a key saved to keys.env would take precedence)</div>"
                    f"</td></tr>"
                )
            else:
                reveal = ctx.reveal_keys
                if current and not reveal:
                    placeholder = f"{masked_val or '••••'} (leave blank to keep)"
                else:
                    placeholder = "Leave blank to keep current" if current else "No key configured"
                show_btn = (
                    f"<button type='button' onclick='toggleShow(\"{input_id}\",this)' "
                    f"class='text-xs text-slate-400 hover:text-slate-200 px-2 py-1.5 rounded "
                    f"border border-slate-700 shrink-0'>Show</button>"
                ) if current and reveal else ""
                clear_btn = (
                    f"<button type='submit' name='clear_{html.escape(provider)}' value='1' "
                    f"class='text-xs text-red-400 hover:text-red-300 px-2 py-1.5 rounded "
                    f"border border-red-900/50 shrink-0'>Clear</button>"
                ) if current else ""
                copy_btn = "" if not reveal else (
                    f"<button type='button' onclick='copyKey(\"{input_id}\",this)' title='Copy API key' "
                    f"class='text-slate-400 hover:text-slate-200 px-2 py-1.5 rounded "
                    f"border border-slate-700 shrink-0'>{_copy_icon}</button>"
                    if current else
                    f"<button type='button' disabled title='No key to copy' "
                    f"class='text-slate-600 px-2 py-1.5 rounded "
                    f"border border-slate-700/40 shrink-0 cursor-not-allowed opacity-40'>{_copy_icon}</button>"
                )
                stored_note = (
                    "<div class='text-xs text-slate-500 mt-1'>saved in keys file</div>"
                ) if source == "file" else ""
                key_rows_html += (
                    f"<tr class='border-b border-slate-700/40 last:border-0'>"
                    f"<td class='py-3 pr-4 align-top w-40'>"
                    f"<div class='text-sm font-medium text-slate-200'>{html.escape(display)}</div>"
                    f"<div class='text-xs text-slate-500 mt-0.5'>{html.escape(tgt)}</div>"
                    f"</td>"
                    f"<td class='py-3'>"
                    f"<div class='flex items-center gap-2'>"
                    f"<input id='{input_id}' name='key_{html.escape(provider)}' type='password' "
                    f"value='{html.escape(current if reveal else '')}' placeholder='{html.escape(placeholder)}' "
                    f"autocomplete='off' "
                    f"class='flex-1 min-w-0 rounded-lg bg-slate-900 border border-slate-700 px-3 py-1.5 text-sm font-mono'/>"
                    f"{show_btn}{copy_btn}{clear_btn}"
                    f"</div>"
                    f"{stored_note}"
                    f"</td></tr>"
                )

    err_html = f"<div class='mb-4 p-3 rounded-lg bg-red-900/30 border border-red-700 text-red-300 text-sm'>{html.escape(error)}</div>" if error else ""
    notice_html = f"<div class='mb-4 p-3 rounded-lg bg-cyan-900/30 border border-cyan-700 text-cyan-300 text-sm'>{html.escape(notice)}</div>" if notice else ""

    keys_desc = (
        "Keys are encrypted at rest in your user profile. "
        "Leave a field blank to keep the current value. "
        "Clearing a key removes it from storage."
    ) if server_mode else (
        "Keys are saved in your local keys file. "
        "Leave a field blank to keep the current value. "
        "Keys set via environment variables are shown but cannot be changed here."
    )

    password_section = ""
    if server_mode:
        password_section = """
<div data-section='password' class='hidden'>
  <section class='bg-slate-800/70 rounded-xl p-5 shadow-xl'>
    <h2 class='text-lg font-semibold mb-3'>Change Password</h2>
    <form method='post' action='/account/password' class='space-y-3 max-w-sm'>
      <input name='old_password' type='password' placeholder='Current password'
        class='w-full rounded-lg bg-slate-900 border border-slate-700 px-3 py-2 text-sm'/>
      <input name='new_password' type='password' placeholder='New password'
        class='w-full rounded-lg bg-slate-900 border border-slate-700 px-3 py-2 text-sm'/>
      <input name='confirm_password' type='password' placeholder='Confirm new password'
        class='w-full rounded-lg bg-slate-900 border border-slate-700 px-3 py-2 text-sm'/>
      <button class='px-4 py-2 rounded-lg font-semibold text-white bg-cyan-600 hover:bg-cyan-500 text-sm'>Update Password</button>
    </form>
  </section>
</div>"""

    password_nav_item = ""
    if server_mode:
        password_nav_item = (
            "<li><a href='#' onclick='showSection(\"password\");return false;' "
            "data-nav-item='password' "
            "class='block px-3 py-2 rounded-lg text-sm text-slate-400 hover:text-white hover:bg-slate-800/50 transition'>"
            "Password</a></li>"
        )

    page_title = f"Settings — {html.escape(username)}" if username else "Settings"

    return f"""<!doctype html><html>
<head><meta charset='utf-8'/><meta name='viewport' content='width=device-width,initial-scale=1'/>
<title>StealthOps — Settings</title>{STYLESHEET_TAG}</head>
<body class='bg-slate-950 text-slate-100 min-h-screen'>
<main class='max-w-4xl mx-auto p-6'>
  <header class='flex items-center justify-between mb-8'>
    <h1 class='text-2xl font-bold'>{page_title}</h1>
    <a href='/' class='text-sm text-slate-400 hover:text-white'>← Back to StealthOps</a>
  </header>

  <div class='flex gap-6'>
    <nav class='w-44 shrink-0'>
      <p class='text-xs text-slate-500 uppercase tracking-wider mb-3 px-3'>Settings</p>
      <ul class='space-y-1'>
        <li><a href='#' onclick='showSection("api-keys");return false;'
          data-nav-item='api-keys'
          class='block px-3 py-2 rounded-lg text-sm transition'>API Keys</a></li>
        {password_nav_item}
      </ul>
    </nav>

    <div class='flex-1 min-w-0'>
      {err_html}{notice_html}

      <div data-section='api-keys'>
        <section class='bg-slate-800/70 rounded-xl p-5 shadow-xl'>
          <h2 class='text-lg font-semibold mb-1'>API Keys</h2>
          <p class='text-slate-400 text-xs mb-4'>{html.escape(keys_desc)}</p>
          <form method='post' action='/settings'>
            <table class='w-full'><tbody>{key_rows_html}</tbody></table>
            <button type='submit' class='mt-5 px-4 py-2 rounded-lg font-semibold text-white bg-cyan-600 hover:bg-cyan-500 text-sm'>Save Keys</button>
          </form>
        </section>
      </div>

      {password_section}
    </div>
  </div>
</main>
<script>
function toggleShow(id, btn) {{
  var inp = document.getElementById(id);
  if (!inp) return;
  inp.type = inp.type === 'password' ? 'text' : 'password';
  btn.textContent = inp.type === 'password' ? 'Show' : 'Hide';
}}
function copyKey(id, btn) {{
  var inp = document.getElementById(id);
  if (!inp || !inp.value) return;
  navigator.clipboard.writeText(inp.value).then(function() {{
    var orig = btn.innerHTML;
    btn.innerHTML = '&#10003;';
    btn.classList.add('text-green-400');
    setTimeout(function() {{ btn.innerHTML = orig; btn.classList.remove('text-green-400'); }}, 1500);
  }});
}}
function showSection(name) {{
  document.querySelectorAll('[data-section]').forEach(function(el) {{
    el.classList.toggle('hidden', el.dataset.section !== name);
  }});
  document.querySelectorAll('[data-nav-item]').forEach(function(a) {{
    var active = a.dataset.navItem === name;
    a.classList.toggle('bg-slate-800', active);
    a.classList.toggle('text-slate-100', active);
    a.classList.toggle('text-slate-400', !active);
  }});
}}
document.addEventListener('DOMContentLoaded', function() {{ showSection('{html.escape(section)}'); }});
</script>
</body></html>"""
