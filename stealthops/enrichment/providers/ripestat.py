"""RIPEstat enrichment adapter (free, keyless; covers every RIR's address space).

ASN: holder, abuse contact, routing status, announced prefixes.
IP: registration (most specific network first), abuse contact, IRR route objects, origin-AS
history per covering prefix, GeoLite country, and a leased/re-routed-space heuristic.  Never
contacts the IP; a geofeed URL found in the registry record is reported, not fetched (it is the
address holder's server)."""

from __future__ import annotations

from typing import Any

import requests

from ._shared import classify_target, short_http_error


def run(target: str, key: str | None = None) -> dict[str, Any]:
    target_type, normalized = classify_target(target)
    if target_type == "ip":
        return _ip(normalized)
    if target_type != "asn":
        return {"source": "ripestat", "target_type": target_type, "error": f"unsupported_target_type:{target_type}"}

    resource = f"AS{normalized}"
    out: dict[str, Any] = {
        "source": "ripestat",
        "target_type": target_type,
        "asn": int(normalized),
        "resource": resource,
    }

    overview, overview_err = _get("as-overview", resource)
    if overview_err:
        out["error"] = overview_err
        return out
    out["holder"] = overview.get("holder")
    out["country"] = overview.get("country")
    out["rir"] = overview.get("rir")

    abuse_data, abuse_err = _get("abuse-contact-finder", resource)
    if not abuse_err:
        emails = abuse_data.get("abuse_contacts")
        if isinstance(emails, list):
            out["abuse_contacts"] = [str(v).strip() for v in emails if str(v).strip()][:15]
    else:
        out["abuse_contacts_error"] = abuse_err

    routing_data, routing_err = _get("routing-status", resource)
    if not routing_err:
        for rkey in ("is_announced", "is_visible", "originating", "observed_upstreams"):
            value = routing_data.get(rkey)
            if value not in (None, "", []):
                out[rkey] = value
        if routing_data.get("less_specifics") not in (None, "", []):
            out["less_specifics"] = routing_data.get("less_specifics")
        if routing_data.get("more_specifics") not in (None, "", []):
            out["more_specifics"] = routing_data.get("more_specifics")
    else:
        out["routing_status_error"] = routing_err

    prefixes_data, prefixes_err = _get("announced-prefixes", resource)
    if not prefixes_err:
        prefixes = prefixes_data.get("prefixes")
        if isinstance(prefixes, list):
            prefix_rows: list[dict[str, Any]] = []
            for item in prefixes[:40]:
                if not isinstance(item, dict):
                    continue
                timelines = item.get("timelines")
                first_seen = None
                last_seen = None
                events = 0
                if isinstance(timelines, list):
                    starts: list[str] = []
                    ends: list[str] = []
                    for t in timelines:
                        if not isinstance(t, dict):
                            continue
                        start = str(t.get("starttime") or "").strip()
                        end = str(t.get("endtime") or "").strip()
                        if start:
                            starts.append(start)
                        if end:
                            ends.append(end)
                    events = len(timelines)
                    if starts:
                        first_seen = min(starts)
                    if ends:
                        last_seen = max(ends)
                    elif starts:
                        last_seen = max(starts)
                prefix_rows.append({
                    "prefix": item.get("prefix"),
                    "first_seen": first_seen,
                    "last_seen": last_seen,
                    "events": events if events else None,
                })
            out["announced_prefix_count"] = len(prefixes)
            out["ipv4_prefix_count"] = sum(1 for p in prefixes if isinstance(p, dict) and ":" not in str(p.get("prefix") or ""))
            out["announced_prefixes"] = prefix_rows
    else:
        out["announced_prefixes_error"] = prefixes_err

    from concurrent.futures import ThreadPoolExecutor
    with ThreadPoolExecutor(max_workers=2) as pool:
        neigh_f = pool.submit(_get, "asn-neighbours", resource)
        transfer_f = pool.submit(_get, "transfer-history", resource, SLOW_TIMEOUT)
        (neigh, neigh_err), (transfers, transfer_err) = neigh_f.result(), transfer_f.result()
    out["calls_made"] = 6
    if neigh_err:
        out["neighbours_error"] = neigh_err
    else:
        out.update(_neighbours(neigh))
    if transfer_err:
        out["transfers_error"] = transfer_err
    else:
        rows = _transfers(transfers)
        if rows:
            out["transfers"] = rows

    if not str(out.get("holder") or "").strip():
        # A deleted aut-num: as-overview has no holder and the RIPE database no versions.
        from stealthops.enrichment.providers import ripedb
        out["former_holder_hints"] = ripedb.holder_hints(int(normalized), lead_fn=lambda: asn_leads(int(normalized)))
    return out


LEAD_PREFIXES = 3   # longest-announced prefixes of a deleted ASN whose registration gives leads


def ip_leads(parsed: dict[str, Any], asn: Any, where: str = "") -> list[dict[str, Any]]:
    """Leads to a deleted ASN's holder from an address block's registration (RIPEstat whois parsed):
    maintainers of route objects with that origin, then the networks' maintainers (most specific
    first), then the registrant name.  Registry maintainers are dropped by ripedb."""
    asn_text = str(asn).upper().removeprefix("AS")
    leads: list[dict[str, Any]] = []
    for route in parsed.get("route_objects") or []:
        if str(route.get("origin") or "").upper().removeprefix("AS") == asn_text:
            for mnt in str(route.get("maintainer") or "").split(","):
                if mnt.strip():
                    leads.append({"value": mnt.strip(),
                                  "basis": f"maintainer of route {route.get('route')} (origin AS{asn_text}){where}"})
    for net in parsed.get("networks") or []:
        for mnt in str(net.get("maintainers") or "").split(","):
            if mnt.strip():
                leads.append({"value": mnt.strip(), "basis": f"maintainer of {net.get('range')}{where}"})
    if parsed.get("registrant"):
        leads.append({"value": parsed["registrant"], "basis": f"registrant name{where}"})
    return leads


def _span_days(timelines: list[Any]) -> int:
    from datetime import datetime
    total = 0
    for t in timelines or []:
        try:
            start = datetime.fromisoformat(str(t.get("starttime"))[:19])
            end = datetime.fromisoformat(str(t.get("endtime"))[:19])
        except (TypeError, ValueError, AttributeError):
            continue
        total += max(0, (end - start).days)
    return total


def asn_leads(asn: int) -> list[dict[str, Any]]:
    """Leads for a deleted ASN with no address to start from: the prefixes it announced longest
    (RIPEstat routing history; brief announcements are often leaks) and their CURRENT registration."""
    data, err = _get("routing-history", f"AS{int(asn)}", SLOW_TIMEOUT)
    if err:
        return []
    prefixes: list[tuple[int, str, str]] = []
    for origin in data.get("by_origin") or []:
        for row in origin.get("prefixes") or []:
            if not isinstance(row, dict) or not row.get("prefix") or _too_broad(str(row["prefix"])):
                continue
            timelines = row.get("timelines") or []
            last = max((str(t.get("endtime") or "") for t in timelines if isinstance(t, dict)), default="")
            prefixes.append((_span_days(timelines), last, str(row["prefix"])))
    prefixes.sort(reverse=True)
    picked = [p for _days, _last, p in prefixes[:LEAD_PREFIXES]]
    from concurrent.futures import ThreadPoolExecutor
    with ThreadPoolExecutor(max_workers=3) as pool:
        answers = list(pool.map(lambda pfx: _get("whois", pfx), picked))
    leads: list[dict[str, Any]] = []
    for prefix, (whois, whois_err) in zip(picked, answers):
        if not whois_err:
            leads += ip_leads(_parse_whois(whois), asn, f", {prefix} announced by AS{int(asn)} (current registration)")
    return leads


ORIGIN_HOLDER_LOOKUPS = 4   # distinct past origins checked with as-overview
ORIGIN_HINT_LOOKUPS = 2     # of those without a holder, how many get RIPE database hints


def _annotate_origins(out: dict[str, Any]) -> None:
    """origin_history rows get origin_holder (RIPEstat as-overview); an origin with no holder (deleted
    aut-num) gets origin_holder_hints: the as-sets that listed it during that row's period."""
    rows = out.get("origin_history") or []
    if not rows:
        return
    known: dict[str, str] = {}
    current = [str(o) for o in out.get("current_origins") or []]
    holders = out.get("current_origin_holders") or []
    if len(current) == len(holders):
        known.update(zip(current, holders))
    todo = []
    for row in rows:
        origin = str(row.get("origin") or "")
        if origin.isdigit() and origin not in known and origin not in todo:
            todo.append(origin)
    from concurrent.futures import ThreadPoolExecutor
    with ThreadPoolExecutor(max_workers=4) as pool:
        answers = dict(zip(todo[:ORIGIN_HOLDER_LOOKUPS],
                           pool.map(lambda o: _get("as-overview", f"AS{o}"), todo[:ORIGIN_HOLDER_LOOKUPS])))
    if answers:
        out["calls_made"] = int(out.get("calls_made") or 0) + len(answers)
    empty: list[str] = []
    for origin, (data, err) in answers.items():
        if err:
            continue
        holder = str(data.get("holder") or "").strip()
        known[origin] = holder
        if not holder:
            empty.append(origin)
    hints: dict[str, dict[str, Any]] = {}
    if empty:
        from stealthops.enrichment.providers import ripedb
        def leads_for(origin: str) -> Any:
            def fn() -> list[dict[str, Any]]:
                own = ip_leads(out, origin, f" of {out.get('ip') or 'this address'}")
                return own if len(own) >= ripedb.MAX_LEADS else own + asn_leads(int(origin))
            return fn
        for origin in empty[:ORIGIN_HINT_LOOKUPS]:
            hints[origin] = ripedb.holder_hints(int(origin), lead_fn=leads_for(origin))
    for row in rows:
        origin = str(row.get("origin") or "")
        if known.get(origin):
            row["origin_holder"] = known[origin]
        elif origin in hints:
            from stealthops.enrichment.providers import ripedb
            row["origin_holder"] = None
            found = ripedb.hint_for_period(hints[origin], row.get("first_seen"), row.get("last_seen"))
            row["origin_holder_hints"] = found or [ripedb.no_hint_text(hints[origin])]
    if hints:
        out["origin_holder_hints"] = hints


def summary(payload: dict[str, Any]) -> str:
    if payload.get("target_type") == "ip":
        reg = (payload.get("networks") or [{}])[0]
        origin = payload.get("current_origins") or ["-"]
        flag = " possible_leased_space" if payload.get("possible_leased_space") else ""
        return (f"ripestat ip={payload.get('ip')} network={reg.get('range') or '-'} "
                f"org={payload.get('registrant') or '-'} origin=AS{','.join(map(str, origin))}"
                f" geolite={payload.get('geolite_country') or '-'}{flag}")
    asn = payload.get("asn")
    holder = payload.get("holder") or payload.get("resource")
    cc = payload.get("country") or "-"
    return f"ripestat asn=AS{asn} holder={holder} country={cc}"


# routing-status / announced-prefixes for a large network (thousands of prefixes) take longer than
# the 8 s default to build server-side; the very largest (AS13335) still time out and come back partial.
RIPESTAT_TIMEOUT = (6, 15)


SLOW_TIMEOUT = (6, 30)  # transfer-history / historical-whois build slowly for large blocks


def _get(endpoint: str, resource: str, timeout: Any = None, **extra: Any) -> tuple[dict[str, Any], str]:
    url = f"https://stat.ripe.net/data/{endpoint}/data.json"
    try:
        response = requests.get(
            url,
            params={"resource": resource, "sourceapp": "stealthops", **extra},
            headers={"accept": "application/json"},
            timeout=timeout or RIPESTAT_TIMEOUT,
        )
        if response.status_code >= 400:
            return {}, short_http_error(response)
        payload = response.json()
        data = payload.get("data", {}) if isinstance(payload, dict) else {}
        if isinstance(data, dict):
            return data, ""
        return {}, "unexpected_non_json_response"
    except Exception as exc:
        return {}, str(exc)


# ---------------------------------------------------------------------------
# IP addresses

NETWORK_KEYS = ("inetnum", "inet6num", "netrange", "cidr")
ROUTE_OBJECT_CAP = 10
ORIGIN_HISTORY_CAP = 15
RECENT_DAYS = 365


def _record_dict(record: list[Any]) -> dict[str, list[str]]:
    out: dict[str, list[str]] = {}
    for item in record if isinstance(record, list) else []:
        if isinstance(item, dict) and item.get("key"):
            out.setdefault(str(item["key"]).strip().lower(), []).append(str(item.get("value") or "").strip())
    return out


def _first(rec: dict[str, list[str]], *keys: str) -> str | None:
    for k in keys:
        for v in rec.get(k) or []:
            if v:
                return v
    return None


def _range_size(text: str) -> int:
    """Addresses in 'a - b' or a CIDR (smaller = more specific); unknown = huge."""
    import ipaddress
    try:
        if "-" in text:
            lo, hi = (ipaddress.ip_address(x.strip()) for x in text.split("-", 1))
            return int(hi) - int(lo) + 1
        return ipaddress.ip_network(text.split(",")[0].strip(), strict=False).num_addresses
    except ValueError:
        return 1 << 130


def _parse_whois(data: dict[str, Any]) -> dict[str, Any]:
    networks: list[dict[str, Any]] = []
    orgs: list[str] = []
    geofeed = None
    for raw in data.get("records") or []:
        rec = _record_dict(raw)
        for value in rec.get("geofeed") or []:
            geofeed = geofeed or value
        for value in rec.get("remarks", []) + rec.get("comment", []):
            if value.lower().startswith("geofeed") and "http" in value:
                geofeed = geofeed or value.split(None, 1)[-1].strip()
        org = _first(rec, "orgname", "org-name")
        if org:
            orgs.append(org)
        rng = _first(rec, *NETWORK_KEYS)
        if not rng:
            continue
        networks.append({k: v for k, v in {
            "range": rng,
            "name": _first(rec, "netname"),
            "descr": _first(rec, "descr"),
            "org": _first(rec, "organization", "org"),
            "status": _first(rec, "status", "nettype"),
            "country": _first(rec, "country"),
            "maintainers": ", ".join(rec.get("mnt-by") or []) or None,
            "created": _first(rec, "created", "regdate"),
            "last_modified": _first(rec, "last-modified", "updated"),
            "source": _first(rec, "source"),
        }.items() if v})
    networks.sort(key=lambda n: _range_size(n["range"]))
    if not orgs:  # RIPE/APNIC-style records name an org by handle (ORG-XXXX-AP): prefer words
        for n in networks:
            for value in (n.get("org"), n.get("descr"), n.get("name")):
                if value and not _is_handle(value):
                    orgs.append(value)
                    break
            if orgs:
                break
    routes: list[dict[str, Any]] = []
    for raw in data.get("irr_records") or []:
        rec = _record_dict(raw)
        route = _first(rec, "route", "route6")
        if not route:
            continue
        descr = " ".join(rec.get("descr") or [])
        routes.append({k: v for k, v in {
            "route": route,
            "origin": _first(rec, "origin"),
            "maintainer": ", ".join(rec.get("mnt-by") or []) or None,
            "source": _first(rec, "source"),
            "created": _first(rec, "created"),
            "last_modified": _first(rec, "last-modified"),
            "descr": descr[:120] or None,
            # Some IRRs mirror routes they saw announced ("proxy-registered"): not the holder's own object.
            "proxy_registered": True if "proxy-registered" in (descr + " ".join(rec.get("remarks") or [])).lower() else None,
        }.items() if v})
    routes.sort(key=lambda r: str(r.get("created") or r.get("last_modified") or ""), reverse=True)
    return {"networks": networks, "registrant": orgs[0] if orgs else None,
            "route_objects": routes[:ROUTE_OBJECT_CAP], "route_object_count": len(routes),
            "geofeed_url": geofeed, "authorities": data.get("authorities")}


def _is_handle(value: str) -> bool:
    import re
    return bool(re.fullmatch(r"[A-Z0-9]+(?:-[A-Z0-9]+)+", str(value).strip()))


def _too_broad(prefix: str) -> bool:
    """A /0-/7 (IPv4) or /0-/11 (IPv6) announcement is a route leak, not someone using the space."""
    try:
        length = int(str(prefix).rsplit("/", 1)[1])
    except (IndexError, ValueError):
        return False
    return length < (12 if ":" in str(prefix) else 8)


def _origin_history(data: dict[str, Any]) -> list[dict[str, Any]]:
    end_of_query = str(data.get("query_endtime") or "")
    rows: list[dict[str, Any]] = []
    for origin in data.get("by_origin") or []:
        for pfx in origin.get("prefixes") or [] if isinstance(origin, dict) else []:
            spans = [t for t in pfx.get("timelines") or [] if isinstance(t, dict)]
            if not spans or _too_broad(pfx.get("prefix")):
                continue
            first = min(str(t.get("starttime") or "") for t in spans)
            last = max(str(t.get("endtime") or "") for t in spans)
            rows.append({"origin": origin.get("origin"), "prefix": pfx.get("prefix"), "first_seen": first,
                         "last_seen": last, "periods": len(spans),
                         "current": bool(end_of_query) and last[:10] >= end_of_query[:10]})
    rows.sort(key=lambda r: r["last_seen"], reverse=True)  # newest first
    rows.sort(key=lambda r: not r["current"])              # current origins on top (stable)
    return rows


def _days_ago(stamp: str | None) -> int | None:
    from datetime import datetime, timezone
    if not stamp:
        return None
    try:
        when = datetime.fromisoformat(str(stamp).replace("Z", "+00:00")[:25])
    except ValueError:
        return None
    if when.tzinfo is None:
        when = when.replace(tzinfo=timezone.utc)
    return (datetime.now(timezone.utc) - when).days


def _tokens(text: str | None) -> set[str]:
    import re
    stop = {"inc", "llc", "ltd", "limited", "gmbh", "corp", "corporation", "co", "the", "as", "net", "network",
            "networks", "sa", "bv", "srl", "plc", "company", "communications", "telecom", "group", "holding", "ag"}
    return {t for t in re.findall(r"[a-z0-9]{3,}", str(text or "").lower()) if t not in stop}


def leasing_signals(out: dict[str, Any]) -> list[str]:
    """Reasons the address may be leased, sub-delegated or brought by a customer (BYOIP): the
    registered holder then is not the party using it.  Heuristic, no list of broker names."""
    reasons: list[str] = []
    holders = out.get("current_origin_holders") or []
    registrant = " ".join(filter(None, [out.get("registrant")] + [
        " ".join(filter(None, (n.get("org"), n.get("descr"), n.get("name")))) for n in (out.get("networks") or [])[:2]]))
    if holders and registrant and not any(_tokens(h) & _tokens(registrant) for h in holders):
        reasons.append("announced by an AS whose holder does not match the registered organization")
    current = [r for r in out.get("origin_history") or [] if r.get("current")]
    if current:
        age = _days_ago(min(r["first_seen"] for r in current))
        if age is not None and age <= RECENT_DAYS:
            reasons.append(f"current origin AS first seen {age} days ago")
        previous = [r for r in out.get("origin_history") or []
                    if not r.get("current") and r.get("origin") not in {c.get("origin") for c in current}
                    and (_days_ago(r.get("last_seen")) or 10**6) <= 2 * RECENT_DAYS and (r.get("periods") or 0) > 1]
        if previous:
            reasons.append("a different origin AS announced it within the last two years")
    fresh = [r for r in out.get("route_objects") or [] if not r.get("proxy_registered")
             and (_days_ago(r.get("created")) or 10**6) <= RECENT_DAYS]
    if fresh:
        reasons.append(f"route object created {_days_ago(fresh[0]['created'])} days ago")
    return reasons


def _ip(ip: str) -> dict[str, Any]:
    from concurrent.futures import ThreadPoolExecutor
    out: dict[str, Any] = {"source": "ripestat", "target_type": "ip", "ip": ip, "calls_made": 5}
    endpoints = ("prefix-overview", "whois", "routing-history", "maxmind-geo-lite", "abuse-contact-finder")
    # Round two (transfers, RPKI, RIPE object history) starts as soon as the answer it needs is in, not
    # after the slowest first-round call (GeoLite took 8 s live while prefix-overview took 0.8 s).
    with ThreadPoolExecutor(max_workers=len(endpoints) + 4) as pool:
        futures = {ep: pool.submit(_get, ep, ip) for ep in endpoints}
        jobs: dict[str, Any] = {"transfer": pool.submit(_get, "transfer-history", ip, SLOW_TIMEOUT)}
        overview_answer = futures["prefix-overview"].result()
        prefix = overview_answer[0].get("resource") if not overview_answer[1] else None
        origins = [a.get("asn") for a in overview_answer[0].get("asns") or []
                   if isinstance(a, dict) and a.get("asn")][:2] if prefix else []
        for origin in origins:
            jobs[f"rpki:{origin}"] = pool.submit(_get, "rpki-validation", f"AS{origin}", prefix=prefix)
        whois_answer = futures["whois"].result()
        if not whois_answer[1] and any(str(n.get("source") or "").upper().startswith("RIPE")
                                       for n in _parse_whois(whois_answer[0]).get("networks") or []):
            # Only the RIPE database keeps object history; other space gets a RIPE placeholder object.
            jobs["history"] = pool.submit(_get, "historical-whois", ip, SLOW_TIMEOUT)
        answers = {ep: f.result() for ep, f in futures.items()}
        round_two = {k: f.result() for k, f in jobs.items()}

    overview, err = answers["prefix-overview"]
    if err:
        out["prefix_overview_error"] = err
    else:
        out["announced_prefix"] = overview.get("resource")
        out["announced"] = overview.get("announced")
        asns = [a for a in overview.get("asns") or [] if isinstance(a, dict)]
        out["current_origins"] = [a.get("asn") for a in asns]
        out["current_origin_holders"] = [a.get("holder") for a in asns if a.get("holder")]

    whois, err = answers["whois"]
    if err:
        out["whois_error"] = err
    else:
        out.update({k: v for k, v in _parse_whois(whois).items() if v not in (None, [], "")})

    history, err = answers["routing-history"]
    if err:
        out["origin_history_error"] = err
    else:
        rows = _origin_history(history)
        out["origin_history"] = rows[:ORIGIN_HISTORY_CAP]
        if len(rows) > ORIGIN_HISTORY_CAP:
            out["origin_history_total"] = len(rows)

    geo, err = answers["maxmind-geo-lite"]
    if err:
        out["geolite_error"] = err
    else:
        for res in geo.get("located_resources") or []:
            for loc in res.get("locations") or [] if isinstance(res, dict) else []:
                if isinstance(loc, dict) and loc.get("country") not in (None, "", "?"):
                    out["geolite_country"] = loc["country"]
                    if loc.get("city"):
                        out["geolite_city"] = loc["city"]
                    break
            if out.get("geolite_country"):
                break

    abuse, err = answers["abuse-contact-finder"]
    if err:
        out["abuse_contacts_error"] = err
    elif abuse.get("abuse_contacts"):
        out["abuse_contacts"] = [str(v) for v in abuse["abuse_contacts"]][:10]

    _apply_phase_two(ip, out, prefix, origins, round_two)
    _annotate_origins(out)

    reasons = leasing_signals(out)
    if len(reasons) >= 2 or (reasons and reasons[0].startswith("announced by an AS")):
        out["possible_leased_space"] = True
        out["leasing_signals"] = reasons
        out["leasing_note"] = ("This address may be leased, sub-delegated or brought by a customer (BYOIP): "
                               "the registered organization is usually not the party using it, and the actual "
                               "lessee rarely appears in registration data. Date its arrival with origin_history "
                               "and route_objects.")
    elif reasons:
        out["leasing_signals"] = reasons
    countries = {n.get("country") for n in out.get("networks") or [] if n.get("country")}
    if out.get("geolite_country") and countries and out["geolite_country"] not in countries:
        out["country_disagreement"] = (f"GeoLite says {out['geolite_country']}, registration says "
                                       f"{', '.join(sorted(countries))}" + (" (a geofeed is published: geofeed_url)"
                                                                            if out.get("geofeed_url") else ""))
    return out


# ---------------------------------------------------------------------------
# v1.1.63: transfers, RPKI, registry object history (IP) and neighbours (ASN)

NEIGHBOUR_CAP = 15
TRANSFER_CAP = 20
HISTORY_FIELDS = ("netname", "descr", "org", "country", "status", "mnt-by", "admin-c", "tech-c")


def _transfers(data: dict[str, Any]) -> list[dict[str, Any]]:
    """transfer-history: resources moved between holders / registries (all five RIRs publish them).
    Rows that are only the original delegation (no transfer time) are dropped; newest first."""
    rows = []
    for t in data.get("transfers") or []:
        if not isinstance(t, dict) or not t.get("transferTime"):
            continue
        rows.append({k: v for k, v in {
            "resource": t.get("recipientResource") or t.get("sourceResource"),
            "from_holder": t.get("sourceHolderName"), "to_holder": t.get("recipientHolderName"),
            "from_registry": t.get("sourceRegistry"), "to_registry": t.get("recipientRegistry"),
            "from_country": t.get("sourceCountryCode"), "to_country": t.get("recipientCountryCode"),
            "type": t.get("transferType"), "transferred": str(t["transferTime"])[:10],
            "source_resource": t.get("sourceResource"),
        }.items() if v not in (None, "")})
    rows.sort(key=lambda r: r.get("transferred") or "", reverse=True)
    for r in rows:
        if not r.get("from_holder") and not r.get("to_holder"):
            r["holders_published"] = False  # registry-side split/merge, or a transfer without published names
    return rows[:TRANSFER_CAP]


def _rpki(data: dict[str, Any], origin: Any, prefix: str) -> dict[str, Any]:
    roas = [{k: r.get(k) for k in ("origin", "prefix", "max_length", "validity")}
            for r in data.get("validating_roas") or [] if isinstance(r, dict)]
    row: dict[str, Any] = {"origin": origin, "prefix": prefix, "status": data.get("status")}
    if roas:
        row["roas"] = roas[:10]
    return row


def _attrs(obj: dict[str, Any]) -> dict[str, str]:
    out: dict[str, list[str]] = {}
    for a in obj.get("attributes") or []:
        if isinstance(a, dict) and a.get("attribute") in HISTORY_FIELDS and str(a.get("value") or "").strip():
            out.setdefault(a["attribute"], []).append(str(a["value"]).strip())
    return {k: " | ".join(v) for k, v in out.items()}


def _registration_history(ip: str, base: dict[str, Any]) -> tuple[dict[str, Any] | None, int, str]:
    """historical-whois of the registry object holding the IP (RIPE database only): edit count and
    dates, and the oldest kept version next to the current one.  Returns (history, calls, error)."""
    if str(base.get("database") or "").upper() != "RIPE" or not base.get("num_versions"):
        return None, 0, ""
    current = next((o for o in base.get("objects") or [] if isinstance(o, dict)), {})
    versions = sorted((v for v in base.get("versions") or [] if isinstance(v, dict) and v.get("version")),
                      key=lambda v: int(v["version"]))
    if not versions:
        return None, 0, ""
    hist: dict[str, Any] = {
        "object": current.get("key"), "type": base.get("type") or current.get("type"),
        "versions_kept": len(versions), "first_version_at": str(versions[0].get("from_time") or "")[:10],
        "last_changed_at": str(versions[-1].get("from_time") or "")[:10],
        "edits": [{"version": v["version"], "from": str(v.get("from_time") or "")[:10]}
                  for v in reversed(versions[-10:])],
        "current": _attrs(current),
        "note": "RIPE database only; version dates are edits of this object, not ownership changes by themselves",
    }
    calls = 0
    if len(versions) > 1:
        old, err = _get("historical-whois", ip, timeout=SLOW_TIMEOUT, version=versions[0]["version"])
        calls = 1
        if err:
            return hist, calls, err
        oldest = next((o for o in old.get("objects") or [] if isinstance(o, dict)), {})
        hist["earliest"] = _attrs(oldest)
        hist["changed_fields"] = sorted(k for k in set(hist["earliest"]) | set(hist["current"])
                                        if hist["earliest"].get(k) != hist["current"].get(k))
    return hist, calls, ""


def _apply_phase_two(ip: str, out: dict[str, Any], prefix: Any, origins: list[Any],
                     results: dict[str, Any]) -> None:
    """Fold the second-round answers (transfer / rpki:<origin> / history) into out."""
    calls = len(results)
    data, err = results["transfer"]
    if err:
        out["transfers_error"] = err
    else:
        rows = _transfers(data)
        if rows:
            out["transfers"] = rows
    rpki = []
    for origin in origins:
        data, err = results[f"rpki:{origin}"]
        if err:
            out["rpki_error"] = err
            continue
        rpki.append(_rpki(data, origin, prefix))
    if rpki:
        out["rpki"] = rpki
        bad = [r for r in rpki if str(r.get("status") or "").startswith("invalid")]
        if bad:
            out["rpki_invalid"] = True
            out["rpki_note"] = ("the announcement is RPKI-invalid (" + ", ".join(f"AS{r['origin']}: {r['status']}" for r in bad)
                                + "): the prefix's ROAs authorise another origin or a shorter prefix. A hijack, a "
                                  "leak or a stale ROA; date it with origin_history")
    base, err = results.get("history", ({}, ""))
    if err:
        out["registration_history_error"] = err
    else:
        hist, extra_calls, herr = _registration_history(ip, base)
        calls += extra_calls
        if hist:
            out["registration_history"] = hist
        if herr:
            out["registration_history_error"] = herr
    out["calls_made"] = int(out.get("calls_made") or 0) + calls


def _neighbours(data: dict[str, Any]) -> dict[str, Any]:
    """asn-neighbours (RIS): left = seen between the collectors and this AS (usually upstream /
    transit or peers), right = seen behind it (usually customers).  power = how many RIS peers saw it."""
    rows = [n for n in data.get("neighbours") or [] if isinstance(n, dict) and n.get("asn")]
    out: dict[str, Any] = {}
    counts = data.get("neighbour_counts")
    if isinstance(counts, dict):
        out["neighbour_counts"] = counts
    for side, label in (("left", "upstream_neighbours"), ("right", "downstream_neighbours")):
        picked = sorted((n for n in rows if n.get("type") == side), key=lambda n: -(n.get("power") or 0))
        if picked:
            out[label] = [{"asn": f"AS{n['asn']}", "power": n.get("power"), "v4_peers": n.get("v4_peers"),
                           "v6_peers": n.get("v6_peers")} for n in picked[:NEIGHBOUR_CAP]]
            if len(picked) > NEIGHBOUR_CAP:
                out[f"{label}_total"] = len(picked)
    if out.get("upstream_neighbours"):
        out["neighbours_note"] = ("from RIS routing data: 'upstream' = seen between the route collectors and this AS "
                                  "(transit or peers), sorted by how many collectors' peers saw it; the top entries "
                                  "are usually the transit providers")
    return out
