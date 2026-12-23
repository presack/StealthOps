"""Spur enrichment adapter: IP context (VPN / proxy / Tor / residential-proxy profiling).

Calls (checked live 2026-12-23):
- GET /v2/context/<ip>: 1 query. `x-result-dt` = date of the data.
- GET /v2/metadata/tags/<TAG>: 1 query per tag. Profiles the VPN or proxy service named in
  `tunnels[].operator` / `client.proxies` (category, callback proxy, no-log, size). Kept per
  process for a week so a tag is paid for once.
- GET /status: free. Balance and tier (`status()`, used by `providers`).
- `?dt=YYYYMMDD` (historical context) needs a Pro plan with the historical permission:
  not used (401 on keys without it).
"""

from __future__ import annotations

import threading
import time
from typing import Any

import requests

from ._shared import ENRICHMENT_TIMEOUT_SECONDS, classify_target, short_http_error

API_ROOT = "https://api.spur.us"
TAG_LIMIT = 4                  # tag profiles fetched per lookup (1 query each)
TAG_TTL = 7 * 24 * 3600
ENTRY_LIMIT = 50               # VPN entry IPs kept per tunnel
_TAG_CACHE: dict[str, tuple[float, dict[str, Any]]] = {}
_TAG_LOCK = threading.Lock()
_TAG_FIELDS = ("tag", "name", "description", "categories", "protocols", "platforms", "targetingTypes",
               "isAnonymous", "isCallbackProxy", "isNoLog", "isEnterprise", "isInactive", "allowsFreeAccess",
               "allowsCrypto", "allowsMultiHop", "maxAgeDays", "resoldBy", "aliasOf", "website")
_METRIC_FIELDS = ("distinctIPs", "distinctASNs", "distinctCountries", "distinctISPs", "averageDeviceCount", "churnRate")


def _headers(key: str) -> dict[str, str]:
    return {"token": key, "accept": "application/json"}


def _tunnel_records(value: Any) -> list[dict[str, Any]]:
    if isinstance(value, dict):
        return [value]
    if isinstance(value, list):
        return [item for item in value if isinstance(item, dict)]
    return []


def _unique_tunnel_values(tunnels: list[dict[str, Any]], key: str) -> list[Any]:
    values: list[Any] = []
    for tunnel in tunnels:
        value = tunnel.get(key)
        if value in (None, "") or value in values:
            continue
        values.append(value)
    return values


def _clean_tunnel(t: dict[str, Any]) -> dict[str, Any]:
    out = {k: t.get(k) for k in ("type", "operator", "anonymous") if t.get(k) is not None}
    for key in ("entries", "exits"):
        raw = t.get(key) if isinstance(t.get(key), list) else []
        ips = [str(x) for x in raw if isinstance(x, str)]
        if ips:
            out[key] = ips[:ENTRY_LIMIT]
            if len(ips) > ENTRY_LIMIT:
                out[f"{key}_total"] = len(ips)
    return out


def tag_profile(raw: Any) -> dict[str, Any] | None:
    """The useful part of a tag metadata object (None when it isn't one)."""
    if not isinstance(raw, dict) or not raw.get("tag") or not (raw.get("name") or raw.get("categories")):
        return None
    out = {k: raw[k] for k in _TAG_FIELDS if raw.get(k) not in (None, "", [])}
    metrics = raw.get("metrics") if isinstance(raw.get("metrics"), dict) else {}
    for k in _METRIC_FIELDS:
        v = metrics.get(k)
        if isinstance(v, bool):
            continue
        if isinstance(v, (int, float)):
            out[k] = round(v, 3) if isinstance(v, float) else v
    return out


def tag_info(tag: str, key: str, *, use_cache: bool = True) -> tuple[dict[str, Any] | None, str | None, bool]:
    """(profile, error, called): one tag's metadata; `called` = a query was spent."""
    tag = str(tag or "").strip().upper()
    if not tag or not all(c.isalnum() or c in "_-" for c in tag):
        return None, "invalid_tag", False
    now = time.time()
    if use_cache:
        with _TAG_LOCK:
            hit = _TAG_CACHE.get(tag)
        if hit and now - hit[0] < TAG_TTL:
            return hit[1], None, False
    try:
        r = requests.get(f"{API_ROOT}/v2/metadata/tags/{tag}", headers=_headers(key),
                         timeout=ENRICHMENT_TIMEOUT_SECONDS)
    except requests.RequestException as exc:
        return None, type(exc).__name__, True
    if r.status_code == 404:
        return None, "unknown_tag", True
    if r.status_code >= 400:
        return None, short_http_error(r), True
    try:
        profile = tag_profile(r.json())
    except ValueError:
        profile = None
    if profile is None:
        return None, "unexpected_answer", True
    with _TAG_LOCK:
        _TAG_CACHE[tag] = (now, profile)
    return profile, None, True


def status(key: str) -> dict[str, Any]:
    """Free account read: {active, queries_remaining, tier} or {error}."""
    try:
        r = requests.get(f"{API_ROOT}/status", headers=_headers(key), timeout=ENRICHMENT_TIMEOUT_SECONDS)
    except requests.RequestException as exc:
        return {"error": type(exc).__name__}
    if r.status_code >= 400:
        return {"error": short_http_error(r)}
    try:
        data = r.json()
    except ValueError:
        return {"error": "unexpected_answer"}
    if not isinstance(data, dict):
        return {"error": "unexpected_answer"}
    return {"active": data.get("active"), "queries_remaining": data.get("queriesRemaining"),
            "tier": data.get("serviceTier")}


def run(target: str, key: str, tags: bool = True) -> dict[str, Any]:
    target_type, normalized = classify_target(target)
    if target_type != "ip":
        return {"source": "spur", "target_type": target_type, "error": "spur_context_lookup_requires_ip_target"}

    url = f"{API_ROOT}/v2/context/{normalized}"
    response = requests.get(url, headers=_headers(key), timeout=ENRICHMENT_TIMEOUT_SECONDS)
    if response.status_code >= 400:
        return {"source": "spur", "target_type": target_type, "error": short_http_error(response)}
    payload = response.json()
    if not isinstance(payload, dict):
        payload = {}
    headers = getattr(response, "headers", None)
    result_dt = headers.get("x-result-dt") if isinstance(headers, dict) or hasattr(headers, "items") else None

    tunnels = [_clean_tunnel(t) for t in _tunnel_records(payload.get("tunnels"))]
    tunnel_operators = _unique_tunnel_values(tunnels, "operator")
    tunnel_types = _unique_tunnel_values(tunnels, "type")
    client = payload.get("client") if isinstance(payload.get("client"), dict) else {}
    asn = payload.get("as") if isinstance(payload.get("as"), dict) else {}
    location = payload.get("location") if isinstance(payload.get("location"), dict) else {}
    risks = payload.get("risks") if isinstance(payload.get("risks"), list) else []
    proxies = client.get("proxies") if isinstance(client.get("proxies"), list) else []
    services = payload.get("services") if isinstance(payload.get("services"), list) else []
    concentration = client.get("concentration") if isinstance(client.get("concentration"), dict) else None
    entries = list(dict.fromkeys(ip for t in tunnels for ip in t.get("entries") or []))
    exits = list(dict.fromkeys(ip for t in tunnels for ip in t.get("exits") or []))

    out: dict[str, Any] = {
        "source": "spur",
        "target_type": target_type,
        "ip": payload.get("ip") or normalized,
        # Spur's "organization" is the WHOIS/RDAP name on the IP block, often a
        # reassignment to a customer or individual, not necessarily the operator.
        "whois_organization": payload.get("organization"),
        "as": asn or None,
        "as_number": asn.get("number"),
        "as_organization": asn.get("organization"),
        "location": location or None,
        "location_city": location.get("city"),
        "location_state": location.get("state"),
        "location_country": location.get("country"),
        "client": client or None,
        "client_count": client.get("count"),
        "client_countries": client.get("countries"),
        "client_spread": client.get("spread"),
        "client_concentration": concentration,
        "client_types": client.get("types"),
        "infrastructure": payload.get("infrastructure"),
        "client_proxies": proxies,
        "client_behaviors": client.get("behaviors"),
        "services": services,
        "tunnels": tunnels,
        "tunnel_operator": tunnel_operators[0] if tunnel_operators else None,
        "tunnel_operators": tunnel_operators,
        "tunnel_type": tunnel_types[0] if tunnel_types else None,
        "tunnel_types": tunnel_types,
        "tunnel_entries": entries,
        "tunnel_exits": exits,
        "anonymous": True if any(t.get("anonymous") for t in tunnels) else None,
        "risks": risks,
        "calls_made": 1,
    }
    if isinstance(payload.get("ai"), dict) and payload["ai"]:
        out["ai"] = payload["ai"]
    if isinstance(result_dt, str) and result_dt:
        out["data_date"] = (f"{result_dt[:4]}-{result_dt[4:6]}-{result_dt[6:8]}"
                            if len(result_dt) == 8 and result_dt.isdigit() else result_dt)

    # Profiles of the services named (VPN operator, residential proxy networks seen on clients).
    if tags:
        operators = {str(o).upper() for o in tunnel_operators}
        names = list(dict.fromkeys(str(x).upper() for x in [*tunnel_operators, *proxies] if x))
        profiles, errors = [], []
        for name in names[:TAG_LIMIT]:
            profile, error, called = tag_info(name, key)
            if called:
                out["calls_made"] += 1
            if profile:
                profile = dict(profile)
                profile["seen_as"] = "tunnel operator" if name in operators else "proxy used by clients"
                profiles.append(profile)
            elif error and error != "unknown_tag":
                errors.append(f"{name}: {error}")
        if profiles:
            out["service_profiles"] = profiles
        if len(names) > TAG_LIMIT:
            out["service_profiles_skipped"] = names[TAG_LIMIT:]
        if errors:
            out["service_profiles_error"] = "partial: " + "; ".join(errors)
    return out


def summary(payload: dict[str, Any]) -> str:
    from stealthops.flags import spur_names, spur_tunnel_text
    names = spur_names(payload)
    bits = [spur_tunnel_text(t, names) for t in payload.get("tunnels") or [] if isinstance(t, dict)]
    if payload.get("client_proxies"):
        bits.append("proxy networks seen")
    count = len(payload.get("risks", [])) if isinstance(payload.get("risks"), list) else 0
    return f"spur {'; '.join(bits) or 'no VPN, proxy or Tor'} risk_tags={count}"
