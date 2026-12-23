"""Bulk indicator triage — flatten query results to CSV rows."""

from __future__ import annotations

import csv
import io
from pathlib import Path
from typing import Callable

from stealthops import cache as _cache_module
from stealthops.enrichment import parse_enrichment_selection
from stealthops.enrichment.providers._shared import classify_target


TRIAGE_COLUMNS = [
    "Target",
    "Type",
    "PTR / Hostname",
    "Resolved IPs",
    "ASN",
    "Organization",
    "Country",
    "CIDR",
    "City",
    "Registrar",
    "Created",
    "Expires",
    "Domain Status",
    "Nameservers",
    "MX Hosts",
    "M365 Tenant",
    "M365 Auth",
    "VT Malicious",
    "VT Reputation",
    "AbuseIPDB Score",
    "AbuseIPDB Categories",
    "GreyNoise",
    "Spur",
    "Shodan",
    "OTX Pulses",
    "IPv4 Prefixes",
    "MXToolbox",
    "Provider Flags",
    "Notes",
]

# Pre-checked provider set on the web UI triage form
TRIAGE_PRESET_PROVIDERS = {"virustotal", "abuseipdb", "greynoise", "otx", "ipinfo", "spur"}


def _safe(value: object) -> str:
    if value is None:
        return ""
    return str(value).strip()


def _join(values: list | None, limit: int = 2) -> str:
    if not values:
        return ""
    items = [str(v) for v in values if v is not None and str(v).strip()][:limit]
    return ", ".join(items)


def flatten_result(target: str, result: dict) -> dict[str, str]:
    """Extract triage fields from a single query result into a flat row dict."""
    target_type, normalized = classify_target(target)

    row: dict[str, str] = {col: "" for col in TRIAGE_COLUMNS}
    row["Target"] = target
    row["Type"] = target_type

    address = result.get("address") or {}
    dns = result.get("dns") or {}
    mx_data = result.get("mx") or {}
    whois_data = result.get("whois") or {}
    nw = result.get("network_whois") or {}
    providers = (result.get("enrichment") or {}).get("providers") or {}

    errors: list[str] = []
    for key, section in [
        ("address_lookup_error", address),
        ("whois_error", whois_data),
        ("network_whois_error", nw),
        ("mx_error", mx_data),
    ]:
        val = _safe(section.get(key))
        if val:
            errors.append(val)

    if target_type == "ip":
        ptr = dns.get("ptr") or []
        row["PTR / Hostname"] = _safe(
            address.get("canonical_name") or (ptr[0] if ptr else "")
        )
        row["ASN"] = _safe(nw.get("asn"))
        row["Organization"] = _safe(nw.get("organization"))
        row["Country"] = _safe(nw.get("country"))
        row["CIDR"] = _safe(nw.get("cidr"))
        # Registration fields don't apply to IP targets
        for col in ("Registrar", "Created", "Expires", "Domain Status", "Nameservers", "MX Hosts", "M365 Tenant", "M365 Auth"):
            row[col] = "N/A"

    elif target_type == "domain":
        a_records = dns.get("a") or []
        aaaa_records = dns.get("aaaa") or []
        row["Resolved IPs"] = _join(a_records + aaaa_records, 3)
        row["Registrar"] = _safe(whois_data.get("registrar"))
        row["Created"] = _safe(whois_data.get("creation_date"))
        row["Expires"] = _safe(whois_data.get("expiration_date"))
        status_list = whois_data.get("status") or []
        if isinstance(status_list, str):
            status_list = [status_list]
        row["Domain Status"] = _join(status_list, 3)
        ns = dns.get("ns") or whois_data.get("name_servers") or []
        row["Nameservers"] = _join(ns, 2)
        mx_list = mx_data.get("mx") or []
        hosts = [str(m.get("host", "")) for m in mx_list if isinstance(m, dict)]
        row["MX Hosts"] = "null MX (no mail)" if mx_data.get("null_mx") else _join(hosts, 2)
        ms = (result.get("tenant") or {}).get("microsoft") or {}
        if ms.get("found"):
            row["M365 Tenant"] = _safe(ms.get("tenant_id")) or "yes (no tenant ID)"
            auth = _safe(ms.get("auth_type"))
            if ms.get("auth_host"):
                auth += f" -> {_safe(ms.get('auth_host'))}"
            row["M365 Auth"] = auth
        elif ms.get("consumer"):
            row["M365 Tenant"] = "consumer (MSA)"
        elif ms.get("error"):
            row["M365 Tenant"] = "lookup failed"
        elif ms:
            row["M365 Tenant"] = "none"
        # Network data is available for domains via the resolved A record
        if nw and not nw.get("network_whois_error"):
            row["ASN"] = _safe(nw.get("asn"))
            row["Organization"] = _safe(nw.get("organization"))
            row["Country"] = _safe(nw.get("country"))
            row["CIDR"] = _safe(nw.get("cidr"))
        else:
            row["ASN"] = "N/A"
            row["CIDR"] = "N/A"

    elif target_type == "asn":
        row["ASN"] = f"AS{normalized}"
        row["Organization"] = _safe(nw.get("organization"))

    # VirusTotal (IP + domain)
    vt = providers.get("virustotal") or {}
    if vt and not vt.get("error") and not vt.get("unsupported_target_type"):
        stats = vt.get("last_analysis_stats") or {}
        mal = stats.get("malicious")
        if mal is not None:
            row["VT Malicious"] = str(mal)
        rep = vt.get("reputation")
        if rep is not None:
            row["VT Reputation"] = str(rep)

    # AbuseIPDB (IP only)
    abuse = providers.get("abuseipdb") or {}
    if abuse and not abuse.get("error") and not abuse.get("unsupported_target_type"):
        score = abuse.get("abuse_confidence_score")
        if score is not None:
            row["AbuseIPDB Score"] = str(score)
        cats = abuse.get("category_counts") or {}
        if isinstance(cats, dict) and cats:
            row["AbuseIPDB Categories"] = ", ".join(f"{name} x{count}" for name, count in list(cats.items())[:4])

    # MXToolbox: its verdict line (blocklist listings first)
    mxt = providers.get("mxtoolbox") or {}
    if mxt and not mxt.get("unsupported_target_type") and (mxt.get("verdict") or mxt.get("error")):
        row["MXToolbox"] = _safe(mxt.get("verdict") or f"error: {mxt['error']}")

    # GreyNoise (IP: its classification, ASN: total host count)
    gn = providers.get("greynoise") or {}
    if gn and not gn.get("error") and not gn.get("unsupported_target_type"):
        if target_type == "asn":
            total = gn.get("total")
            row["GreyNoise"] = f"{total} hosts" if total is not None else ""
        else:
            row["GreyNoise"] = _safe(gn.get("classification"))

    # Spur: tunnels exiting here, proxy networks on its devices, infrastructure type
    sp = providers.get("spur") or {}
    if sp and not sp.get("error") and not sp.get("unsupported_target_type"):
        names = {str(x.get("tag") or "").upper(): str(x.get("name") or "")
                 for x in sp.get("service_profiles") or [] if isinstance(x, dict) and x.get("name")}

        def _nm(tag: object) -> str:
            return names.get(str(tag or "").upper()) or str(tag or "").replace("_", " ")
        bits = [f"{t.get('type') or 'tunnel'}: {_nm(t.get('operator'))}" if t.get("operator") else str(t.get("type"))
                for t in sp.get("tunnels") or [] if isinstance(t, dict) and (t.get("type") or t.get("operator"))]
        if sp.get("client_proxies"):
            bits.append("proxy networks: " + ", ".join(_nm(x) for x in sp["client_proxies"]))
        if sp.get("infrastructure"):
            bits.append(str(sp["infrastructure"]).lower().replace("_", " "))
        row["Spur"] = _safe("; ".join(dict.fromkeys(bits)) or "nothing seen")

    # Shodan (IP: open port count, ASN: total host count)
    shodan = providers.get("shodan") or {}
    if shodan and not shodan.get("error") and not shodan.get("unsupported_target_type"):
        if target_type == "asn":
            total = shodan.get("total_matches")
            row["Shodan"] = f"{total} hosts" if total is not None else ""
        else:
            ports = shodan.get("open_port_count")
            row["Shodan"] = f"{ports} open ports" if ports is not None else ""

    # ipinfo (IP only — city, and ASN/Org fallback for RIPE/APNIC/LACNIC ranges
    # where RDAP omits origin ASN)
    ipinfo = providers.get("ipinfo") or {}
    if ipinfo and not ipinfo.get("error") and not ipinfo.get("unsupported_target_type"):
        row["City"] = _safe(ipinfo.get("city"))
        if target_type == "ip":
            if not row["ASN"]:
                row["ASN"] = _safe(ipinfo.get("asn"))
            if not row["Organization"]:
                row["Organization"] = _safe(ipinfo.get("org"))

    # AlienVault OTX (IP + domain — threat feed pulse count)
    otx = providers.get("otx") or {}
    if otx and not otx.get("error") and not otx.get("unsupported_target_type"):
        count = otx.get("pulse_count_display") or otx.get("pulse_count")
        if count is not None:
            curated = otx.get("curated_pulse_count")
            row["OTX Pulses"] = f"{count} ({curated} curated)" if curated is not None else str(count)

    # RIPEstat (ASN only — prefix count signals network size; BGPView, the old source, shut down)
    ripestat = providers.get("ripestat") or {}
    if ripestat and not ripestat.get("error") and not ripestat.get("unsupported_target_type"):
        pfx = ripestat.get("ipv4_prefix_count")
        if pfx is not None:
            row["IPv4 Prefixes"] = str(pfx)

    from stealthops import flags as _flags
    row["Provider Flags"] = _safe("; ".join(f"{f['provider']}: {f['text']}" for f in _flags.collect(providers)))
    row["Notes"] = "; ".join(errors)
    return row


def write_csv(rows: list[dict], filepath: Path) -> Path:
    """Write triage rows to a CSV file (UTF-8 with BOM for Excel). Returns path written."""
    filepath = Path(filepath)
    with filepath.open("w", newline="", encoding="utf-8-sig") as f:
        writer = csv.DictWriter(f, fieldnames=TRIAGE_COLUMNS, extrasaction="ignore")
        writer.writeheader()
        writer.writerows(rows)
    return filepath


def write_csv_bytes(rows: list[dict]) -> bytes:
    """Return CSV content as UTF-8 bytes (for in-memory download)."""
    buf = io.StringIO()
    writer = csv.DictWriter(buf, fieldnames=TRIAGE_COLUMNS, extrasaction="ignore")
    writer.writeheader()
    writer.writerows(rows)
    return buf.getvalue().encode("utf-8-sig")


def bulk_query(
    targets: list[str],
    query_engine: object,
    enrich_mgr: object,
    enrich_selection: str = "off",
    force_refresh: bool = False,
    on_progress: Callable[[int, int], None] | None = None,
) -> list[dict]:
    """Run a core query (+ optional enrichment) per target sequentially.

    Uses the existing cache layer for both core results and per-provider enrichment.
    Returns a list of flat triage row dicts matching TRIAGE_COLUMNS.
    """
    CACHE_TTL = _cache_module._TTL_DEFAULT
    rows: list[dict] = []
    total = len(targets)

    passive = bool(getattr(getattr(query_engine, "config", None), "passive_only", False))
    scope = _cache_module.core_scope(passive)

    for i, target in enumerate(targets, 1):
        try:
            cached_core = (
                None if force_refresh
                else _cache_module.get(target, scope, ttl=CACHE_TTL)
            )
            if cached_core is not None:
                result: dict = dict(cached_core[0])
            else:
                result = query_engine.run_all(target, include_headers=False)
                _cache_module.put(target, scope, {k: v for k, v in result.items() if k != "enrichment"})

            if parse_enrichment_selection(enrich_selection):
                # Per-provider cache (errors never cached); on-demand (scarce-quota)
                # providers never run in bulk; budgets are enforced by the manager.
                enrichment = enrich_mgr.run_cached(target, enrich_selection, passive_only=passive,
                                                   fresh=force_refresh, exclude_opt_in=True)
                if enrichment.get("providers"):
                    result["enrichment"] = {"enabled": True, "providers": enrichment["providers"]}

            rows.append(flatten_result(target, result))

        except Exception as exc:
            error_row: dict = {col: "" for col in TRIAGE_COLUMNS}
            error_row["Target"] = target
            error_row["Notes"] = f"error: {exc}"
            rows.append(error_row)

        if on_progress:
            on_progress(i, total)

    return rows
