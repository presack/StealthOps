"""Normalize provider payloads into a flat list of observed entities.

Each entity is one observation with its provenance, the unit the future case
store ingests:

    {"type": "ip" | "domain" | "url" | "asn" | "email" | "hash" | "tracker" | "contact" | "pulse"
             | "registrar" | "rir_handle",
     "value": "...", "source": "<provider>", "relation": "<how it relates>",
     "first_seen": "...", "last_seen": "...", "link": "..."}

`tracker` values are analytics/ad account IDs (e.g. "G-AB12CD34EF",
"ca-pub-123..."), with `kind`; `contact` values are handles or invite links
("t.me/name", "discord.gg/code"), with `kind`.  Both come from extract.py.

Extraction is deliberately conservative: known payload fields per provider
plus a few generic record shapes.  Unknown fields are left in `data`; nothing
is guessed from free text except indicator-shaped strings in list fields that
are known to hold indicators.
"""

from __future__ import annotations

import ipaddress
import re
from typing import Any, Iterable

_DOMAIN_RE = re.compile(r"^(?=.{1,253}$)(?:[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{1,62}$", re.I)
_LEADING_TOKEN_RE = re.compile(r"^\s*([^\s,;()]+)")
_DATE_RANGE_RE = re.compile(r"\((\d{4}-\d{2}-\d{2})(?:\.\.(\d{4}-\d{2}-\d{2}))?")
_HASH_RE = re.compile(r"^(?:[a-f0-9]{32}|[a-f0-9]{40}|[a-f0-9]{64})$", re.I)
_EMAIL_RE = re.compile(r"^[^@\s]+@[^@\s]+\.[a-z]{2,}$", re.I)

# Provider list fields that hold indicators (value strings, possibly with a
# trailing "(first..last, hits=n)" annotation) -> relation label.
_REPORTER_TOOL_MARKERS = ("abuseipdb", "fail2ban", "crowdsec", "sefinek")

_LIST_FIELDS: dict[str, str] = {
    "reverseip_domains": "co-hosted (reverse IP)",
    "reverse_ns_domains": "shares nameserver",
    "reverse_mx_domains": "shares mail server",
    "reverse_whois_domains": "same registrant (reverse WHOIS)",
    "subdomains": "subdomain",
    "notable_subdomains": "subdomain (archived)",
    "hostnames": "hostname",
    "shodan_hosts": "Shodan host for this hostname",
    "cert_hosts": "serves this certificate CN (Shodan)",
    "reverse_dns_hostnames": "reverse DNS",
    "forward_dns_names": "resolves to this IP (Censys forward DNS)",
    "forward_dns": "resolved to this IP (Censys history)",
    "ct_names": "name in a CT-logged certificate (crt.sh)",
    "ct_co_certificate_names": "shares a certificate with this domain (crt.sh)",
    "censys_hosts": "Censys host with this name in DNS",
    "resolved_ips": "resolves to",
    "a_records": "resolves to (A)",
    "current_a_records": "resolves to (A)",
    "ip_history": "historical A record",
    "abuse_contacts": "abuse contact",
    "a_hosts": "DNS host",
    "ns_hosts": "nameserver",
    "mx_hosts": "mail server",
    "upstream_neighbours": "upstream / transit neighbour (RIPEstat RIS)",
    "downstream_neighbours": "downstream neighbour (RIPEstat RIS)",
    "urlhaus_urls": "malware URL on this host (URLhaus)",
    "urlhaus_payload_hashes": "payload served by this URL (URLhaus)",
    "contact_emails": "network contact (PeeringDB)",
    "malware_samples": "file that contacts this domain / IP (OTX)",
}


def classify(value: str) -> str | None:
    text = str(value or "").strip().rstrip(".")
    if not text:
        return None
    if text.lower().startswith(("http://", "https://")):
        return "url"
    if re.fullmatch(r"(?i)AS\d{1,10}", text):
        return "asn"
    try:
        ipaddress.ip_address(text)
        return "ip"
    except ValueError:
        pass
    if _EMAIL_RE.match(text):
        return "email"
    if _HASH_RE.match(text):
        return "hash"
    if _DOMAIN_RE.match(text):
        return "domain"
    return None


def _entity(etype: str, value: str, source: str, relation: str, **extra: Any) -> dict[str, Any]:
    out = {"type": etype, "value": value.rstrip(".") if etype == "domain" else value,
           "source": source, "relation": relation}
    for key in ("first_seen", "last_seen", "link", "count", "kind"):
        if extra.get(key) not in (None, ""):
            out[key] = extra[key]
    return out


def former_holder_entities(hints: dict[str, Any], source: str = "ripestat") -> list[dict[str, Any]]:
    """RIPE database leads for an ASN with no holder: the as-sets that listed it, their maintainer and
    organisation (rir_handle, with kind), and networks whose routing policy names it (asn)."""
    asn = hints.get("asn")
    out: list[dict[str, Any]] = []
    link = "https://apps.db.ripe.net/db-web-ui/query?searchtext="
    for item in hints.get("as_sets") or []:
        if not isinstance(item, dict) or not item.get("as_set"):
            continue
        for window in item.get("member_windows") or []:
            end = window.get("to") or ("now" if window.get("still_listed") else "?")
            relation = f"as-set listing AS{asn}, {window.get('from') or '?'}-{end}"
            if item.get("found_via"):
                relation += f" (found via {item['found_via']})"
            extra = {"first_seen": window.get("from"), "last_seen": window.get("to")}
            out.append(_entity("rir_handle", item["as_set"], source, relation, kind="as-set",
                               link=link + item["as_set"], **extra))
            for kind, values in (("mntner", item.get("mnt_by")), ("organisation", item.get("org"))):
                for value in values or []:
                    out.append(_entity("rir_handle", value, source, f"maintains the {relation}"
                                       if kind == "mntner" else f"organisation of the {relation}",
                                       kind=kind, link=link + value, **extra))
    for peer in hints.get("peers") or []:
        value = str(peer.get("aut_num") or "")
        if classify(value) == "asn":
            out.append(_entity("asn", value, source, f"routing policy names AS{asn} (RIPE database)"))
    return out


def _from_string_item(item: str, source: str, relation: str) -> dict[str, Any] | None:
    match = _LEADING_TOKEN_RE.match(str(item))
    if not match:
        return None
    token = match.group(1).rstrip(".")
    etype = classify(token)
    if not etype:
        return None
    first = last = None
    dates = _DATE_RANGE_RE.search(str(item))
    if dates:
        first = dates.group(1)
        last = dates.group(2) or dates.group(1)
    return _entity(etype, token, source, relation, first_seen=first, last_seen=last)


def _rrset_entities(rows: Iterable[Any], source: str) -> list[dict[str, Any]]:
    """DNSDB-style rows: {rrname, rrtype, rdata[], first_seen, last_seen, count}."""
    out: list[dict[str, Any]] = []
    for row in rows:
        if not isinstance(row, dict):
            continue
        rrname = str(row.get("rrname") or "").strip().rstrip(".")
        rrtype = str(row.get("rrtype") or "").upper()
        seen = {"first_seen": row.get("first_seen"), "last_seen": row.get("last_seen"), "count": row.get("count")}
        if rrname and classify(rrname) == "domain":
            out.append(_entity("domain", rrname, source, f"passive DNS name ({rrtype or '?'})", **seen))
        rdata = row.get("rdata")
        values = rdata if isinstance(rdata, list) else [rdata]
        for value in values:
            token = str(value or "").strip().rstrip(".")
            etype = classify(token)
            if etype in ("ip", "domain"):
                out.append(_entity(etype, token, source, f"{rrname} {rrtype}".strip(), **seen))
    return out


def _typed_value_rows(rows: Iterable[Any], source: str) -> list[dict[str, Any]]:
    """Validin-style rows: {type, value, first_seen, last_seen}."""
    out: list[dict[str, Any]] = []
    for row in rows:
        if not isinstance(row, dict):
            continue
        value = str(row.get("value") or "").strip().rstrip(".")
        etype = classify(value)
        if etype:
            out.append(_entity(etype, value, source, f"DNS history ({row.get('type') or '?'})",
                               first_seen=row.get("first_seen"), last_seen=row.get("last_seen")))
    return out


def _scan_rows(rows: Iterable[Any], source: str) -> list[dict[str, Any]]:
    """urlscan recent_scans: {time, ip, domain, url, uuid, result_url}."""
    out: list[dict[str, Any]] = []
    for row in rows:
        if not isinstance(row, dict):
            continue
        link = row.get("result_url")
        when = row.get("time")
        for key, relation in (("domain", "scanned page domain"), ("ip", "scanned page IP"), ("url", "scanned URL")):
            value = str(row.get(key) or "").strip()
            etype = classify(value)
            if etype:
                out.append(_entity(etype, value, source, relation, first_seen=when, last_seen=when, link=link))
    return out


def extract(source: str, payload: Any, exclude: Iterable[str] = ()) -> list[dict[str, Any]]:
    """Entities observed in one provider payload (deduplicated, target excluded)."""
    if not isinstance(payload, dict):
        return []
    # A payload with an error may still carry data from sub-calls that worked
    # (partial results); extract whatever is there.
    found: list[dict[str, Any]] = []
    for key in ("rrsets", "subdomain_rrsets", "rdata_records"):
        rows = payload.get(key)
        if isinstance(rows, list):
            found.extend(_rrset_entities(rows, source))
    for key in ("history", "resolved_domains", "nameserver_for"):
        rows = payload.get(key)
        if isinstance(rows, list):
            found.extend(_typed_value_rows(rows, source))
    if isinstance(payload.get("recent_scans"), list):
        found.extend(_scan_rows(payload["recent_scans"], source))
    for key, relation in _LIST_FIELDS.items():
        rows = payload.get(key)
        if not isinstance(rows, list):
            continue
        for item in rows:
            if isinstance(item, str):
                ent = _from_string_item(item, source, relation)
                if ent:
                    found.append(ent)
            elif isinstance(item, dict):
                for field in ("ip", "ip_str", "domain", "hostname", "host", "value", "name", "url", "asn", "sha256"):
                    value = str(item.get(field) or "").strip()
                    etype = classify(value)
                    if etype:
                        found.append(_entity(etype, value, source, relation,
                                             first_seen=item.get("first_seen"), last_seen=item.get("last_seen") or item.get("seen")))
                        break
    if source == "ripestat":
        hint_sets = [payload.get("former_holder_hints")] + list((payload.get("origin_holder_hints") or {}).values())
        for hints in hint_sets:
            if isinstance(hints, dict):
                found.extend(former_holder_entities(hints, source))
    if source == "mnemonic":
        for row in payload.get("records") or []:
            if not isinstance(row, dict):
                continue
            rtype = str(row.get("rrtype") or "").upper()
            if payload.get("target_type") == "ip":
                value, relation = str(row.get("query") or ""), f"resolved to this IP ({rtype}, Mnemonic pDNS)"
            else:
                value, relation = str(row.get("answer") or ""), f"{rtype} record (Mnemonic pDNS)"
            etype = classify(value)
            if etype in ("ip", "domain"):
                found.append(_entity(etype, value.lower() if etype == "domain" else value, source, relation,
                                     first_seen=row.get("first_seen"), last_seen=row.get("last_seen")))
    if source == "spur":
        # entries: where users connect, their traffic exits at the target IP.  exits: the target IP is the
        # entry server and the traffic leaves the internet at these.
        for t in payload.get("tunnels") or []:
            if not isinstance(t, dict):
                continue
            from stealthops.flags import _spur_name, spur_names
            op = _spur_name(t.get("operator"), spur_names(payload)) if t.get("operator") else "the VPN"
            for key, relation in (("entries", f"entry node of {op} exiting at this IP (Spur)"),
                                  ("exits", f"exit of {op} for users entering at this IP (Spur)")):
                for value in t.get(key) or []:
                    if classify(str(value)) == "ip":
                        item = _entity("ip", str(value), source, relation, last_seen=payload.get("data_date"))
                        item["noise"] = "anonymizer_infrastructure"
                        found.append(item)
    if source == "hybridanalysis":
        for row in payload.get("samples") or []:
            if isinstance(row, dict) and _HASH_RE.match(str(row.get("sha256") or "")):
                verdict = f", {row['verdict']}" if row.get("verdict") else ""
                item = _entity("hash", str(row["sha256"]).lower(), source,
                               f"sandbox sample that contacted this (Hybrid Analysis{verdict})",
                               first_seen=row.get("analysed"), link=row.get("link"))
                if row.get("noise"):
                    item["noise"] = row["noise"]  # spam bot: the target was on its recipient list
                found.append(item)
    if source == "triage":
        for row in payload.get("samples") or []:
            if isinstance(row, dict) and _HASH_RE.match(str(row.get("sha256") or "")):
                score = f", score {row['score']}" if row.get("score") is not None else ""
                found.append(_entity("hash", str(row["sha256"]).lower(), source,
                                     f"sandbox sample that contacted this (Triage{score})",
                                     first_seen=row.get("submitted"), link=row.get("link")))
    found.extend(identifier_entities(payload.get("trackers"), payload.get("contacts"), source))
    for pulse in payload.get("pulses") or []:
        if isinstance(pulse, dict) and pulse.get("id"):
            item = _entity("pulse", str(pulse["id"]), source, f"OTX pulse: {pulse.get('name') or '?'}",
                           link=pulse.get("link"), first_seen=pulse.get("created"), last_seen=pulse.get("modified"))
            if pulse.get("aggregator"):
                item["noise"] = "aggregator_pulse"
            found.append(item)
    comments = payload.get("report_comments")
    if isinstance(comments, list):
        text = "\n".join(str(c.get("comment") or "") for c in comments if isinstance(c, dict))
        found.extend(text_entities(text, source, "mentioned in abuse report comment"))
    for key, relation in (("asn", "announced by"), ("registrant_email", "registrant email"), ("abuse_email", "abuse contact")):
        value = str(payload.get(key) or "").strip()
        if key == "asn" and value.isdigit():
            value = f"AS{value}"
        etype = classify(value)
        if etype:
            found.append(_entity(etype, value, source, relation))
    return dedupe(found, exclude)


def dedupe(items: Iterable[dict[str, Any]], exclude: Iterable[str] = ()) -> list[dict[str, Any]]:
    """Merge observations per (type, value, source).

    The merged entity keeps the first `relation` and lists all of them in
    `relations`; the seen window is widened to cover every observation.
    """
    skip = {str(x).strip().rstrip(".").lower() for x in exclude if x}
    seen: dict[tuple, dict[str, Any]] = {}
    for ent in items:
        value = str(ent.get("value", "")).lower()
        if value in skip:
            continue
        key = (ent.get("type"), value, ent.get("source"))
        prev = seen.get(key)
        if prev is None:
            merged = dict(ent)
            merged["relations"] = [ent.get("relation")] if ent.get("relation") else []
            seen[key] = merged
            continue
        rel = ent.get("relation")
        if rel and rel not in prev["relations"]:
            prev["relations"].append(rel)
        for field, pick in (("first_seen", min), ("last_seen", max)):
            values = [v for v in (prev.get(field), ent.get(field)) if v]
            if values:
                prev[field] = pick(str(v) for v in values)
        if ent.get("count") and isinstance(ent.get("count"), int):
            prev["count"] = max(int(prev.get("count") or 0), ent["count"])
        if not prev.get("link") and ent.get("link"):
            prev["link"] = ent["link"]
        for extra in ("privacy_proxy_id", "privacy_service"):
            if ent.get(extra) and not prev.get(extra):
                prev[extra] = ent[extra]
    return list(seen.values())


# ---------------------------------------------------------------------------
# Defanging
# ---------------------------------------------------------------------------

def identifier_entities(trackers: Any, contacts: Any, source: str, where: str = "page") -> list[dict[str, Any]]:
    """Entities for extract.find_trackers / find_contacts output."""
    found: list[dict[str, Any]] = []
    for item in trackers if isinstance(trackers, list) else []:
        if isinstance(item, dict) and item.get("value"):
            found.append(_entity("tracker", str(item["value"]), source, f"{item.get('label') or 'tracker'} on {where}",
                                 kind=item.get("kind")))
    for item in contacts if isinstance(contacts, list) else []:
        if not isinstance(item, dict) or not item.get("value"):
            continue
        etype = "email" if item.get("kind") == "email" else "contact"
        found.append(_entity(etype, str(item["value"]), source, f"{item.get('label') or 'contact'} on {where}",
                             kind=item.get("kind")))
    return found


def text_entities(text: str, source: str, relation: str) -> list[dict[str, Any]]:
    """IPs, URLs and e-mails mentioned in free text (untrusted: tier 'review')."""
    from stealthops.extract import find_indicators
    found = find_indicators(text)
    out = [_entity("ip", ip, source, relation) for ip in found["ips"]]
    for url in found["urls"]:
        if classify(url) != "url":
            continue
        item = _entity("url", url, source, relation)
        if any(marker in url.lower() for marker in _REPORTER_TOOL_MARKERS):
            item["noise"] = "reporter_tool"  # the reporter's tooling, not about the IP
        out.append(item)
    out += [_entity("email", email, source, relation) for email in found["emails"]]
    return out


def defang(value: str) -> str:
    """hxxp(s):// scheme, [.] for dots, [:] for IPv6 colons — reversed by utils.refang."""
    text = str(value)
    if text.lower().startswith("http"):
        text = "hxxp" + text[4:]
    if classify(text) == "ip" and "." not in text:
        return text.replace(":", "[:]")
    return text.replace(".", "[.]")


def defang_obj(obj: Any) -> Any:
    """Defang every string that is exactly an indicator (IP, domain, URL, email)."""
    if isinstance(obj, str):
        return defang(obj) if classify(obj) in ("ip", "domain", "url", "email") else obj
    if isinstance(obj, dict):
        return {k: defang_obj(v) for k, v in obj.items()}
    if isinstance(obj, list):
        return [defang_obj(v) for v in obj]
    return obj
