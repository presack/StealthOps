"""VirusTotal enrichment adapter."""

from __future__ import annotations

import base64
import re
from datetime import datetime, timezone
from typing import Any

import requests

from ._shared import ENRICHMENT_TIMEOUT_SECONDS, classify_target, short_http_error


def run(target: str, key: str) -> dict[str, Any]:
    target_type, normalized = classify_target(target)
    headers = {"x-apikey": key}
    if target_type == "ip":
        url = f"https://www.virustotal.com/api/v3/ip_addresses/{normalized}"
        response = requests.get(url, headers=headers, timeout=ENRICHMENT_TIMEOUT_SECONDS)
    elif target_type == "domain":
        url = f"https://www.virustotal.com/api/v3/domains/{normalized}"
        response = requests.get(url, headers=headers, timeout=ENRICHMENT_TIMEOUT_SECONDS)
    else:
        url_id = base64.urlsafe_b64encode(normalized.encode("utf-8")).decode("ascii").rstrip("=")
        url = f"https://www.virustotal.com/api/v3/urls/{url_id}"
        response = requests.get(url, headers=headers, timeout=ENRICHMENT_TIMEOUT_SECONDS)

    if response.status_code >= 400:
        return {"source": "virustotal", "target_type": target_type, "error": short_http_error(response)}

    payload = response.json()
    attrs = payload.get("data", {}).get("attributes", {})
    stats = attrs.get("last_analysis_stats", {}) if isinstance(attrs, dict) else {}
    last_results = attrs.get("last_analysis_results", {}) if isinstance(attrs, dict) else {}
    findings = _detection_findings(last_results)
    total_votes = attrs.get("total_votes", {}) if isinstance(attrs, dict) else {}
    return {
        "source": "virustotal",
        "target_type": target_type,
        "id": payload.get("data", {}).get("id"),
        "reputation": attrs.get("reputation"),
        "last_analysis_stats": stats,
        "malicious_or_suspicious_findings": findings,
        "finding_count": len(findings),
        "total_votes": total_votes,
        "as_owner": attrs.get("as_owner"),
        "country": attrs.get("country"),
        "network": attrs.get("network"),
        "whois_date": attrs.get("whois_date"),
        "tags": attrs.get("tags"),
    }


def summary(payload: dict[str, Any]) -> str:
    stats = payload.get("last_analysis_stats", {})
    mal = int(stats.get("malicious", 0) or 0) if isinstance(stats, dict) else 0
    susp = int(stats.get("suspicious", 0) or 0) if isinstance(stats, dict) else 0
    rep = int(payload.get("reputation", 0) or 0)
    return f"vt malicious={mal} suspicious={susp} reputation={rep}"


def _detection_findings(last_results: Any, limit: int = 20) -> list[dict[str, str]]:
    if not isinstance(last_results, dict):
        return []
    findings: list[dict[str, str]] = []
    for engine_name, verdict in last_results.items():
        if not isinstance(verdict, dict):
            continue
        category = str(verdict.get("category", "")).strip().lower()
        if category not in {"malicious", "suspicious"}:
            continue
        result = str(verdict.get("result", "")).strip() or category
        findings.append({"engine": str(engine_name), "category": category, "result": result})
    findings.sort(key=lambda item: (item.get("category", ""), item.get("engine", "")))
    return findings[:limit]


# ---------------------------------------------------------------------------
# Relationships (v1.1.29)
# ---------------------------------------------------------------------------
# Verified live 2026-12-05: domain/IP communicating_files, downloaded_files and
# referrer_files return file objects with full attributes and `meta.count` /
# `meta.cursor`.  File relationships (contacted_*, itw_*, execution_parents)
# need a premium/GTI key; a public key gets an error for those.

_API = "https://www.virustotal.com/api/v3"
_GUI = "https://www.virustotal.com/gui"
RELATION_TIMEOUT = (6, 25)
HASH_RE = re.compile(r"^(?:[0-9a-fA-F]{32}|[0-9a-fA-F]{40}|[0-9a-fA-F]{64})$")

RELATIONSHIPS: dict[str, dict[str, str]] = {
    # target kind -> {relationship: human relation label}
    "domain": {
        "communicating_files": "file that contacts this domain when run",
        "downloaded_files": "file downloaded from this domain",
        "referrer_files": "file that contains this domain",
        # Passive DNS (not in the defaults: busy names page for a long time on a 4/min key).
        "resolutions": "IP this domain resolved to (VirusTotal passive DNS)",
        "subdomains": "subdomain of this domain seen by VirusTotal",
    },
    "ip": {
        "communicating_files": "file that contacts this IP when run",
        "downloaded_files": "file downloaded from this IP",
        "referrer_files": "file that contains this IP",
        # "reverse IP" in the label lets noise.tag_entities flag these as shared infrastructure.
        "resolutions": "domain that resolved to this IP (VirusTotal passive DNS, reverse IP)",
    },
    "file": {
        "contacted_domains": "domain contacted by this file in a sandbox",
        "contacted_ips": "IP contacted by this file in a sandbox",
        "contacted_urls": "URL contacted by this file in a sandbox",
        "itw_urls": "URL this file was downloaded from in the wild",
        "itw_domains": "domain this file was downloaded from in the wild",
        "execution_parents": "file that dropped or launched this file",
        "dropped_files": "file dropped by this file in a sandbox",
    },
}
DEFAULT_RELATIONSHIPS: dict[str, tuple[str, ...]] = {
    "domain": ("communicating_files", "downloaded_files", "referrer_files"),
    "ip": ("communicating_files", "downloaded_files", "referrer_files"),
    "file": ("contacted_domains", "contacted_ips", "itw_urls"),
}


def target_kind(target: str) -> tuple[str, str]:
    """('domain' | 'ip' | 'file' | other, normalized)."""
    value = str(target or "").strip()
    if HASH_RE.match(value):
        return "file", value.lower()
    return classify_target(value)


def _ts(value: Any) -> str | None:
    try:
        return datetime.fromtimestamp(int(value), timezone.utc).isoformat().replace("+00:00", "Z") if value else None
    except (TypeError, ValueError, OSError):
        return None


def _detections(attrs: dict[str, Any]) -> dict[str, Any]:
    stats = attrs.get("last_analysis_stats") if isinstance(attrs.get("last_analysis_stats"), dict) else {}
    malicious = int(stats.get("malicious") or 0)
    suspicious = int(stats.get("suspicious") or 0)
    total = sum(int(v or 0) for k, v in stats.items() if k in ("malicious", "suspicious", "undetected", "harmless"))
    return {"malicious": malicious, "suspicious": suspicious,
            "detections": f"{malicious}/{total}" if total else None}


def _relation_item(obj: dict[str, Any]) -> dict[str, Any]:
    kind = str(obj.get("type") or "")
    attrs = obj.get("attributes") if isinstance(obj.get("attributes"), dict) else {}
    oid = str(obj.get("id") or "")
    item: dict[str, Any] = {"type": kind}
    if kind == "file":
        label = ((attrs.get("popular_threat_classification") or {}).get("suggested_threat_label")
                 if isinstance(attrs.get("popular_threat_classification"), dict) else None)
        item.update({
            "sha256": attrs.get("sha256") or oid,
            "md5": attrs.get("md5"),
            "name": attrs.get("meaningful_name") or next(iter(attrs.get("names") or []), None),
            "file_type": attrs.get("type_description"),
            "size": attrs.get("size"),
            "threat_label": label,
            "first_submission": _ts(attrs.get("first_submission_date")),
            "last_analysis": _ts(attrs.get("last_analysis_date")),
            "tags": list(attrs.get("tags") or [])[:8],
            "downloadable": attrs.get("downloadable"),
            "link": f"{_GUI}/file/{attrs.get('sha256') or oid}",
        })
    elif kind == "domain":
        item.update({"domain": oid, "reputation": attrs.get("reputation"), "registrar": attrs.get("registrar"),
                     "creation_date": _ts(attrs.get("creation_date")), "link": f"{_GUI}/domain/{oid}"})
    elif kind == "ip_address":
        item.update({"ip": oid, "as_owner": attrs.get("as_owner"), "asn": attrs.get("asn"),
                     "country": attrs.get("country"), "link": f"{_GUI}/ip-address/{oid}"})
    elif kind == "resolution":
        # One observation: VT stores only the date it last saw the pair, not a first/last range.
        host_stats = attrs.get("host_name_last_analysis_stats")
        ip_stats = attrs.get("ip_address_last_analysis_stats")
        item.update({
            "domain": str(attrs.get("host_name") or "").rstrip(".").lower() or None,
            "ip": attrs.get("ip_address"),
            "last_resolved": _ts(attrs.get("date")),
            "resolver": attrs.get("resolver"),
            "domain_detections": _detections({"last_analysis_stats": host_stats})["detections"]
            if isinstance(host_stats, dict) else None,
            "ip_detections": _detections({"last_analysis_stats": ip_stats})["detections"]
            if isinstance(ip_stats, dict) else None,
        })
        return item
    elif kind == "url":
        item.update({"url": attrs.get("url") or (obj.get("context_attributes") or {}).get("url"),
                     "last_final_url": attrs.get("last_final_url"), "title": attrs.get("title"),
                     "link": f"{_GUI}/url/{oid}"})
    else:
        item["id"] = oid
    if attrs:
        item.update(_detections(attrs))
    elif kind == "url" and obj.get("context_attributes"):
        item["url"] = item.get("url") or obj["context_attributes"].get("url")
    return item


def relations(target: str, relationship: str, key: str, limit: int = 10, cursor: str | None = None) -> dict[str, Any]:
    """One relationship page for a domain, IP or file hash."""
    kind, normalized = target_kind(target)
    if kind not in RELATIONSHIPS:
        return {"source": "virustotal", "relationship": relationship, "error": "vt_relations_requires_domain_ip_or_hash"}
    if relationship not in RELATIONSHIPS[kind]:
        return {"source": "virustotal", "relationship": relationship,
                "error": f"unknown_relationship_for_{kind}", "valid": sorted(RELATIONSHIPS[kind])}
    collection = {"domain": "domains", "ip": "ip_addresses", "file": "files"}[kind]
    params: dict[str, Any] = {"limit": max(1, min(int(limit or 10), 40))}
    if cursor:
        params["cursor"] = cursor
    try:
        response = requests.get(f"{_API}/{collection}/{normalized}/{relationship}", params=params,
                                headers={"x-apikey": key}, timeout=RELATION_TIMEOUT)
    except requests.RequestException as exc:
        return {"source": "virustotal", "relationship": relationship, "error": f"virustotal: {type(exc).__name__}"}
    if response.status_code >= 400:
        err = short_http_error(response)
        try:
            code = (response.json().get("error") or {}).get("code")
        except ValueError:
            code = None
        if code in ("ForbiddenError", "UserNotActiveError") or response.status_code == 403:
            err += " (this relationship may need a premium/GTI key)"
        return {"source": "virustotal", "relationship": relationship, "error": err}
    body = response.json()
    items = [_relation_item(o) for o in body.get("data") or [] if isinstance(o, dict)]
    meta = body.get("meta") or {}
    return {
        "source": "virustotal",
        "target_kind": kind,
        "relationship": relationship,
        "relation": RELATIONSHIPS[kind][relationship],
        "total": meta.get("count"),
        "returned": len(items),
        "next_cursor": meta.get("cursor"),
        "detected_in_page": sum(1 for i in items if i.get("malicious")),
        "items": items,
    }


# ---------------------------------------------------------------------------
# Historical WHOIS: GET /domains/{domain}/historical_whois (public API, newest first;
# verified 2026-12-17: meta.count, meta.cursor + links.next when more pages exist).
# ---------------------------------------------------------------------------
HISTORICAL_WHOIS_MAX = 40


def historical_whois_raw(domain: str, key: str, limit: int = HISTORICAL_WHOIS_MAX,
                         cursor: str | None = None) -> dict[str, Any]:
    """One page of VirusTotal's records, unparsed ({id, attributes}): cached across releases."""
    params: dict[str, Any] = {"limit": max(1, min(int(limit or HISTORICAL_WHOIS_MAX), HISTORICAL_WHOIS_MAX))}
    if cursor:
        params["cursor"] = cursor
    try:
        response = requests.get(f"{_API}/domains/{domain}/historical_whois", params=params,
                                headers={"x-apikey": key}, timeout=RELATION_TIMEOUT)
    except requests.RequestException as exc:
        return {"source": "virustotal", "error": f"virustotal: {type(exc).__name__}"}
    if response.status_code == 404:
        return {"source": "virustotal", "found": False, "total": 0, "records": [], "next_cursor": None}
    if response.status_code >= 400:
        return {"source": "virustotal", "error": short_http_error(response)}
    try:
        body = response.json()
    except ValueError:
        return {"source": "virustotal", "error": "virustotal: answer was not JSON"}
    records = [{"id": obj.get("id"), "attributes": obj.get("attributes")}
               for obj in body.get("data") or [] if isinstance(obj, dict) and isinstance(obj.get("attributes"), dict)]
    meta = body.get("meta") or {}
    return {"source": "virustotal", "found": bool(records), "total": meta.get("count"), "records": records,
            "next_cursor": meta.get("cursor")}


def parse_historical_whois(raw: dict[str, Any], privacy_fn: Any = None) -> dict[str, Any]:
    """A raw page -> snapshots (stealthops.whois_history.from_vt), empty records counted."""
    from stealthops import whois_history
    snapshots: list[dict[str, Any]] = []
    empty = 0
    for obj in raw.get("records") or []:
        snap = whois_history.from_vt(obj.get("attributes") or {}, privacy_fn)
        if snap is None:
            empty += 1
            continue
        snap["record_id"] = obj.get("id")
        snapshots.append(snap)
    return {"source": "virustotal", "found": bool(snapshots), "total": raw.get("total"), "snapshots": snapshots,
            "empty_records": empty, "next_cursor": raw.get("next_cursor")}


def historical_whois(domain: str, key: str, limit: int = HISTORICAL_WHOIS_MAX, cursor: str | None = None,
                     privacy_fn: Any = None) -> dict[str, Any]:
    """One page of dated WHOIS snapshots, normalized by stealthops.whois_history.from_vt."""
    raw = historical_whois_raw(domain, key, limit, cursor)
    return raw if raw.get("error") else parse_historical_whois(raw, privacy_fn)


# ---------------------------------------------------------------------------
# File report: GET /files/{hash} (one call, public API).
# ---------------------------------------------------------------------------
_TEXT_CAP = 300
_SIGNATURE_FIELDS = ("verified", "product", "description", "original name", "internal name", "file version",
                     "copyright", "signing date", "comments")
_SIGNER_FIELDS = ("name", "status", "valid from", "valid to", "thumbprint", "serial number", "cert issuer")
_PE_FIELDS = ("imphash", "rich_pe_header_hash", "machine_type", "entry_point", "timestamp")
# Installer metadata keys are not documented for every file type; pass through whatever VT has.
_INSTALLER_KEY_RE = re.compile(r"(?i)msi|ole|installer")


def _text(value: Any) -> Any:
    if isinstance(value, str):
        return value if len(value) <= _TEXT_CAP else value[:_TEXT_CAP] + "…"
    return value


def _flat(value: Any, depth: int = 0) -> Any:
    """Bounded copy of a metadata block (dicts ≤60 keys, lists ≤30 items, strings ≤300 chars)."""
    if depth > 3:
        return None
    if isinstance(value, dict):
        return {str(k): _flat(v, depth + 1) for k, v in list(value.items())[:60]}
    if isinstance(value, list):
        return [_flat(v, depth + 1) for v in value[:30]]
    return _text(value)


def _signature(info: Any) -> dict[str, Any] | None:
    if not isinstance(info, dict) or not info:
        return None
    out: dict[str, Any] = {k: _text(info[k]) for k in _SIGNATURE_FIELDS if info.get(k) not in (None, "")}
    if info.get("signers"):
        out["signers"] = _text(info["signers"])
    details = info.get("signers details")
    if isinstance(details, list):
        out["signers_details"] = [{k: _text(d.get(k)) for k in _SIGNER_FIELDS if d.get(k) not in (None, "")}
                                  for d in details[:6] if isinstance(d, dict)]
    return out or None


_SEVERITY = {"high": 0, "medium": 1, "low": 2, "info": 3, "critical": -1}


def _ids_alerts(rows: Any, cap: int = 20) -> list[dict[str, Any]]:
    """Crowdsourced IDS (Suricata / Snort) alerts from sandbox traffic: one row per rule, with the
    network destinations it fired on (dest_ip / dest_port / hostname / url; never the sandbox's src)."""
    out: list[dict[str, Any]] = []
    for r in rows or []:
        if not isinstance(r, dict) or not r.get("rule_msg"):
            continue
        dests: list[str] = []
        for ctx in r.get("alert_context") or []:
            if not isinstance(ctx, dict):
                continue
            host = ctx.get("hostname") or ctx.get("dest_ip")
            if ctx.get("url"):
                dests.append(str(ctx["url"])[:300])
            elif host:
                port = ctx.get("dest_port")
                dests.append(f"{host}:{port}" if port and not ctx.get("hostname") else str(host))
        out.append({k: v for k, v in {
            "rule": str(r["rule_msg"])[:200], "severity": r.get("alert_severity"), "category": r.get("rule_category"),
            "source": r.get("rule_source"), "destinations": sorted(set(dests))[:10] or None,
        }.items() if v not in (None, "")})
    out.sort(key=lambda a: _SEVERITY.get(str(a.get("severity")), 9))
    return out[:cap]


def _sigma_rules(rows: Any, cap: int = 20) -> list[dict[str, Any]]:
    out = [{k: v for k, v in {"title": r.get("rule_title"), "level": r.get("rule_level"),
                               "source": r.get("rule_source"), "author": r.get("rule_author")}.items() if v}
           for r in rows or [] if isinstance(r, dict) and r.get("rule_title")]
    out.sort(key=lambda a: _SEVERITY.get(str(a.get("level")), 9))
    return out[:cap]


SEARCH_MAX_LIMIT = 300
SEARCH_TIMEOUT = (6, 60)
SEARCH_ORDERS = ("first_submission_date", "last_submission_date", "positives", "times_submitted", "size",
                 "unique_sources", "first_association_date", "last_association_date")


def _search_item(obj: dict[str, Any]) -> dict[str, Any]:
    attrs = obj.get("attributes") if isinstance(obj.get("attributes"), dict) else {}
    kind = str(obj.get("type") or "")
    ident = str(obj.get("id") or "")
    if kind != "file":
        return {"type": kind, "id": ident, "link": f"{_GUI}/{'ip-address' if kind == 'ip_address' else kind}/{ident}"}
    ptc = attrs.get("popular_threat_classification") if isinstance(attrs.get("popular_threat_classification"), dict) else {}
    names = [str(n) for n in attrs.get("names") or [] if n]
    sha256 = attrs.get("sha256") or ident
    item: dict[str, Any] = {
        "sha256": sha256,                       # console rows show the first fields: most useful first
        **{k: v for k, v in _detections(attrs).items() if k == "detections"},
        "name": _text(attrs.get("meaningful_name") or (names[0] if names else None)),
        "first_submission": _ts(attrs.get("first_submission_date")),
        "type_tag": attrs.get("type_tag"), "size": attrs.get("size"),
        "type": "file",
        "names": [_text(n) for n in names[:5]], "names_total": len(names),
        "last_submission": _ts(attrs.get("last_submission_date")),
        **{k: v for k, v in _detections(attrs).items() if k != "detections"},
        "threat_label": ptc.get("suggested_threat_label"),
        "tags": list(attrs.get("tags") or [])[:10],
        "signed_by": ((_signature(attrs.get("signature_info")) or {}).get("signers") or None),
        "link": f"{_GUI}/file/{sha256}",
    }
    ctx = obj.get("context_attributes")
    if isinstance(ctx, dict) and ctx:   # content searches: where the match is (the snippet is an id, not text)
        item["match"] = {k: ctx[k] for k in ("confidence", "match_in_subfile", "snippet") if k in ctx}
    return {k: v for k, v in item.items() if v not in (None, "", [])}


def intelligence_search(query: str, key: str, limit: int = 20, cursor: str | None = None,
                        order: str | None = None) -> dict[str, Any]:
    """GET /intelligence/search (VT Intelligence; needs a key whose user or group has search quota).
    Checked live 2026-12-19: meta.total_hits (absent for content: searches), estimated_total_hits,
    days_back (365: older files are not searched), cursor; content hits carry context_attributes."""
    params: dict[str, Any] = {"query": query, "limit": max(1, min(int(limit or 20), SEARCH_MAX_LIMIT))}
    if cursor:
        params["cursor"] = cursor
    if order:
        params["order"] = order
    try:
        response = requests.get(f"{_API}/intelligence/search", params=params, headers={"x-apikey": key},
                                timeout=SEARCH_TIMEOUT)
    except requests.RequestException as exc:
        return {"source": "virustotal", "error": f"virustotal: {type(exc).__name__}"}
    if response.status_code >= 400:
        out = {"source": "virustotal", "error": short_http_error(response)}
        if response.status_code == 403:
            out["no_search_access"] = True
        return out
    try:
        body = response.json() or {}
    except ValueError:
        return {"source": "virustotal", "error": "unexpected search answer"}
    meta = body.get("meta") or {}
    items = [_search_item(o) for o in body.get("data") or [] if isinstance(o, dict)]
    return {"source": "virustotal", "found": bool(items), "query": query, "items": items,
            "total": meta.get("total_hits"), "total_estimated": bool(meta.get("estimated_total_hits")),
            "days_back": meta.get("days_back"), "next_cursor": meta.get("cursor") or None,
            "execution_time_s": meta.get("execution_time_s")}


def file_report(file_hash: str, key: str) -> dict[str, Any]:
    """Normalized VirusTotal file object for an MD5 / SHA-1 / SHA-256."""
    value = str(file_hash or "").strip().lower()
    if not HASH_RE.match(value):
        return {"source": "virustotal", "error": "invalid_hash: give an MD5, SHA-1 or SHA-256"}
    try:
        response = requests.get(f"{_API}/files/{value}", headers={"x-apikey": key}, timeout=RELATION_TIMEOUT)
    except requests.RequestException as exc:
        return {"source": "virustotal", "error": f"virustotal: {type(exc).__name__}"}
    if response.status_code == 404:
        return {"source": "virustotal", "error": "not_found: VirusTotal has no file with this hash", "found": False}
    if response.status_code >= 400:
        return {"source": "virustotal", "error": short_http_error(response)}
    obj = (response.json() or {}).get("data") or {}
    attrs = obj.get("attributes") if isinstance(obj.get("attributes"), dict) else {}
    sha256 = attrs.get("sha256") or obj.get("id") or value
    ptc = attrs.get("popular_threat_classification") if isinstance(attrs.get("popular_threat_classification"), dict) else {}
    pe = attrs.get("pe_info") if isinstance(attrs.get("pe_info"), dict) else {}
    names = [str(n) for n in attrs.get("names") or [] if n]
    out: dict[str, Any] = {
        "source": "virustotal",
        "target_type": "file",
        "found": True,
        "sha256": sha256,
        "sha1": attrs.get("sha1"),
        "md5": attrs.get("md5"),
        "size": attrs.get("size"),
        "file_type": attrs.get("type_description"),
        "type_tag": attrs.get("type_tag"),
        "magic": _text(attrs.get("magic")),
        "meaningful_name": attrs.get("meaningful_name"),
        "names": [_text(n) for n in names[:25]],
        "names_total": len(names),
        "tags": list(attrs.get("tags") or [])[:20],
        "reputation": attrs.get("reputation"),
        "times_submitted": attrs.get("times_submitted"),
        "unique_sources": attrs.get("unique_sources"),
        "first_submission": _ts(attrs.get("first_submission_date")),
        "last_submission": _ts(attrs.get("last_submission_date")),
        "first_seen_itw": _ts(attrs.get("first_seen_itw_date")),
        "last_analysis": _ts(attrs.get("last_analysis_date")),
        "last_analysis_stats": attrs.get("last_analysis_stats") or {},
        **_detections(attrs),
        "threat_label": ptc.get("suggested_threat_label"),
        "threat_categories": [c.get("value") for c in ptc.get("popular_threat_category") or []
                              if isinstance(c, dict)][:5],
        "threat_names": [c.get("value") for c in ptc.get("popular_threat_name") or [] if isinstance(c, dict)][:5],
        "malicious_or_suspicious_findings": _detection_findings(attrs.get("last_analysis_results") or {}, limit=15),
        "downloadable": attrs.get("downloadable"),
        "link": f"{_GUI}/file/{sha256}",
    }
    pe_out = {k: pe.get(k) for k in _PE_FIELDS if pe.get(k) not in (None, "")}
    if pe_out.get("timestamp"):
        pe_out["compiled"] = _ts(pe_out.pop("timestamp"))
    if isinstance(pe.get("sections"), list):
        pe_out["section_count"] = len(pe["sections"])
    if pe_out:
        out["pe_info"] = pe_out
    signature = _signature(attrs.get("signature_info"))
    if signature:
        out["signature"] = signature
    if isinstance(attrs.get("exiftool"), dict) and attrs["exiftool"]:
        out["exiftool"] = _flat(attrs["exiftool"])
    installer = {k: _flat(v) for k, v in attrs.items() if _INSTALLER_KEY_RE.search(k) and v}
    if installer:
        out["installer_info"] = installer
    yara = [r.get("rule_name") for r in attrs.get("crowdsourced_yara_results") or [] if isinstance(r, dict)]
    if yara:
        out["yara_rules"] = sorted({str(r) for r in yara if r})[:15]
    ids = _ids_alerts(attrs.get("crowdsourced_ids_results"))
    if ids:
        out["ids_alerts"] = ids
        out["ids_stats"] = attrs.get("crowdsourced_ids_stats")
    sigma = _sigma_rules(attrs.get("sigma_analysis_results"))
    if sigma:
        out["sigma_rules"] = sigma
        out["sigma_stats"] = attrs.get("sigma_analysis_stats")
    verdicts = attrs.get("sandbox_verdicts")
    if isinstance(verdicts, dict) and verdicts:
        out["sandbox_verdicts"] = [
            {"sandbox": name, "category": v.get("category"), "malware_names": list(v.get("malware_names") or [])[:5]}
            for name, v in list(verdicts.items())[:10] if isinstance(v, dict)]
    return {k: v for k, v in out.items() if v not in (None, "", [], {})} | {"found": True}


_BEHAVIOUR_LIST_CAP = 40
_BEHAVIOUR_STRING_LISTS = ("command_executions", "processes_created", "services_created", "services_started",
                           "services_opened", "mutexes_created", "files_dropped_paths")


def _strings(value: Any, cap: int = _BEHAVIOUR_LIST_CAP) -> tuple[list[str], int]:
    items = [str(v) for v in value or [] if isinstance(v, (str, int, float)) and str(v)]
    seen: list[str] = []
    for item in items:
        if item not in seen:
            seen.append(item)
    return seen[:cap], len(seen)


_CANDIDATE_CAP = 150
_CANDIDATE_LEN = 2000


def _candidate_strings(data: Any) -> list[list[str]]:
    """[field, string] for every string anywhere in a behaviour report (registry keys, file paths,
    process trees, highlighted text, sigma matches, ...) that may carry a remote-access tool
    config; field = the report's top-level key it sits under."""
    from stealthops.remote_access import is_candidate
    found: list[list[str]] = []
    stack: list[tuple[str, Any]] = ([(str(k), v) for k, v in data.items()] if isinstance(data, dict)
                                    else [("", data)])
    while stack and len(found) < _CANDIDATE_CAP:
        field, value = stack.pop()
        if isinstance(value, dict):
            stack.extend((field, v) for v in value.values())
        elif isinstance(value, list):
            stack.extend((field, v) for v in value)
        elif isinstance(value, str) and is_candidate(value):
            pair = [field, value[:_CANDIDATE_LEN]]
            if pair not in found:
                found.append(pair)
    return found


def _network_rows(data: dict[str, Any]) -> dict[str, Any]:
    dns: list[dict[str, Any]] = []
    for row in data.get("dns_lookups") or []:
        if isinstance(row, dict) and row.get("hostname"):
            entry = {"hostname": str(row["hostname"]).rstrip(".").lower(),
                     "resolved_ips": [str(i) for i in row.get("resolved_ips") or []][:10]}
            if entry not in dns:
                dns.append(entry)
    traffic: list[dict[str, Any]] = []
    for row in data.get("ip_traffic") or []:
        if isinstance(row, dict) and row.get("destination_ip"):
            entry = {"ip": str(row["destination_ip"]), "port": row.get("destination_port"),
                     "protocol": row.get("transport_layer_protocol")}
            if entry not in traffic:
                traffic.append(entry)
    http: list[dict[str, Any]] = []
    for row in data.get("http_conversations") or []:
        if isinstance(row, dict) and row.get("url"):
            entry = {"url": _text(str(row["url"])), "method": row.get("request_method"),
                     "status": row.get("response_status_code")}
            if entry not in http:
                http.append(entry)
    return {"dns_lookups": dns, "ip_traffic": traffic, "http_conversations": http}


def behaviours(file_hash: str, key: str) -> dict[str, Any]:
    """Per-sandbox reports: GET /files/{hash}/behaviours (one call, up to 40 reports).  Reports are
    large, so only what the parser and entities need is kept: candidate strings, command lines,
    DNS / IP / HTTP rows, per sandbox."""
    value = str(file_hash or "").strip().lower()
    if not HASH_RE.match(value):
        return {"source": "virustotal", "error": "invalid_hash: give an MD5, SHA-1 or SHA-256"}
    try:
        response = requests.get(f"{_API}/files/{value}/behaviours", params={"limit": 40},
                                headers={"x-apikey": key}, timeout=(6, 40))
    except requests.RequestException as exc:
        return {"source": "virustotal", "error": f"virustotal: {type(exc).__name__}"}
    if response.status_code == 404:
        return {"source": "virustotal", "found": False, "reports": []}
    if response.status_code >= 400:
        return {"source": "virustotal", "error": short_http_error(response)}
    body = response.json() or {}
    reports: list[dict[str, Any]] = []
    for obj in body.get("data") or []:
        attrs = obj.get("attributes") if isinstance(obj, dict) and isinstance(obj.get("attributes"), dict) else {}
        if not attrs:
            continue
        rows = _network_rows(attrs)
        commands, _ = _strings(attrs.get("command_executions"))
        reports.append({"sandbox": str(attrs.get("sandbox_name") or obj.get("id") or "?"),
                        "command_executions": commands, "candidate_strings": _candidate_strings(attrs),
                        **{k: v[:_BEHAVIOUR_LIST_CAP] for k, v in rows.items() if v}})
    return {"source": "virustotal", "found": bool(reports), "reports": reports,
            "more_reports": bool((body.get("meta") or {}).get("cursor"))}


def behaviour_summary(file_hash: str, key: str) -> dict[str, Any]:
    """Merged sandbox behaviour for a file: GET /files/{hash}/behaviour_summary (one call).
    Raw strings are returned as VT has them; the service masks secrets and parses tool configs."""
    value = str(file_hash or "").strip().lower()
    if not HASH_RE.match(value):
        return {"source": "virustotal", "error": "invalid_hash: give an MD5, SHA-1 or SHA-256"}
    try:
        response = requests.get(f"{_API}/files/{value}/behaviour_summary", headers={"x-apikey": key},
                                timeout=RELATION_TIMEOUT)
    except requests.RequestException as exc:
        return {"source": "virustotal", "error": f"virustotal: {type(exc).__name__}"}
    if response.status_code == 404:
        return {"source": "virustotal", "found": False, "note": "no sandbox reports for this file"}
    if response.status_code >= 400:
        return {"source": "virustotal", "error": short_http_error(response)}
    data = (response.json() or {}).get("data") or {}
    if not isinstance(data, dict) or not data:
        return {"source": "virustotal", "found": False, "note": "no sandbox reports for this file"}
    out: dict[str, Any] = {"source": "virustotal", "found": True, "totals": {}}
    for name in _BEHAVIOUR_STRING_LISTS:
        items, total = _strings(data.get(name))
        if items:
            out[name] = items
            out["totals"][name] = total
    net = _network_rows(data)
    dns, traffic, http = net["dns_lookups"], net["ip_traffic"], net["http_conversations"]
    candidates = _candidate_strings(data)
    if candidates:
        out["candidate_strings"] = candidates  # parser input; not shown (the service drops it)
    registry, reg_total = _strings([r.get("key") for r in data.get("registry_keys_set") or [] if isinstance(r, dict)])
    for name, rows in (("dns_lookups", dns), ("ip_traffic", traffic), ("http_conversations", http),
                       ("registry_keys_set", registry)):
        if rows:
            out[name] = rows[:_BEHAVIOUR_LIST_CAP]
            out["totals"][name] = reg_total if name == "registry_keys_set" else len(rows)
    techniques = [t.get("id") for t in data.get("mitre_attack_techniques") or [] if isinstance(t, dict) and t.get("id")]
    if techniques:
        out["mitre_attack_techniques"] = sorted(set(techniques))[:_BEHAVIOUR_LIST_CAP]
    if data.get("verdicts"):
        out["verdicts"] = [str(v) for v in data["verdicts"]][:10]
    if data.get("tags"):
        out["tags"] = [str(v) for v in data["tags"]][:20]
    return out


# ---------------------------------------------------------------------------
# Sample download (v1.1.29) — needs a key with download privileges.
# ---------------------------------------------------------------------------
# /files/{hash}/download_url returns a short-lived signed Google Cloud Storage
# URL.  It carries an access token: never return or log it.

DOWNLOAD_TIMEOUT = (10, 60)


def download(file_hash: str, key: str, max_bytes: int) -> dict[str, Any]:
    """Fetch a sample's bytes.  Returns {body, truncated} or {error}; never the signed URL."""
    value = str(file_hash or "").strip().lower()
    if not HASH_RE.match(value):
        return {"error": "invalid_hash"}
    try:
        r = requests.get(f"{_API}/files/{value}/download_url", headers={"x-apikey": key}, timeout=RELATION_TIMEOUT)
    except requests.RequestException as exc:
        return {"error": f"virustotal: {type(exc).__name__}"}
    if r.status_code >= 400:
        err = short_http_error(r)
        if r.status_code in (401, 403):
            err += " (downloads need a VirusTotal key with download privileges)"
        elif r.status_code == 404:
            err = "not_found: VirusTotal has no file with this hash"
        return {"error": err, "status": r.status_code}
    signed = (r.json() or {}).get("data")
    if not isinstance(signed, str) or not signed.startswith("https://"):
        return {"error": "virustotal: no download URL returned"}
    try:
        session = requests.Session()
        session.trust_env = False
        with session.get(signed, stream=True, timeout=DOWNLOAD_TIMEOUT, allow_redirects=False) as resp:
            if resp.status_code >= 400:
                return {"error": f"download failed: http {resp.status_code}"}
            chunks: list[bytes] = []
            size = 0
            truncated = False
            for chunk in resp.iter_content(65536):
                if not chunk:
                    continue
                if size + len(chunk) > max_bytes:
                    chunks.append(chunk[:max_bytes - size])
                    truncated = True
                    break
                chunks.append(chunk)
                size += len(chunk)
    except requests.RequestException as exc:
        return {"error": f"download failed: {type(exc).__name__}"}  # type only: str(exc) holds the signed URL
    return {"body": b"".join(chunks), "truncated": truncated}


# Public API keys allow 500 lookups a day and 4 a minute; premium keys report their own quota.
PUBLIC_DAILY = 500
PUBLIC_MINUTE = 4


def quotas(key: str) -> dict[str, Any]:
    """The key's own quota (GET /users/<key>/overall_quotas; not counted against it):
    {daily_used, daily_allowed, monthly_used, monthly_allowed, hourly_allowed, public} or {error}."""
    try:
        response = requests.get(f"{_API}/users/{key}/overall_quotas", headers={"x-apikey": key},
                                timeout=ENRICHMENT_TIMEOUT_SECONDS)
    except Exception as exc:
        return {"error": (str(exc).splitlines() or [exc.__class__.__name__])[0][:160]}
    if response.status_code >= 400:
        return {"error": short_http_error(response)}
    try:
        data = response.json().get("data") or {}
    except ValueError:
        return {"error": "unexpected quota answer"}

    def pair(name: str) -> tuple[int | None, int | None]:
        user = (data.get(name) or {}).get("user") or {}
        used, allowed = user.get("used"), user.get("allowed")
        return (used if isinstance(used, int) else None, allowed if isinstance(allowed, int) else None)

    def search_pair() -> dict[str, Any]:
        """Intelligence searches a month: the user's own allowance, else the group's it inherits
        (a user allowance of 0 with a group allowance still searches: checked live)."""
        block = data.get("intelligence_searches_monthly") or {}
        user, group = block.get("user") or {}, block.get("group") or {}
        for scope, row in (("user", user), ("group", group)):
            if isinstance(row.get("allowed"), int) and row["allowed"] > 0:
                return {"allowed": row["allowed"], "used": row.get("used") if isinstance(row.get("used"), int) else 0,
                        "scope": scope}
        return {"allowed": 0, "used": user.get("used") if isinstance(user.get("used"), int) else 0, "scope": None}

    daily_used, daily_allowed = pair("api_requests_daily")
    monthly_used, monthly_allowed = pair("api_requests_monthly")
    _, hourly_allowed = pair("api_requests_hourly")
    if daily_allowed is None:
        return {"error": "no daily quota in the answer"}
    out = {"daily_used": daily_used or 0, "daily_allowed": daily_allowed, "monthly_used": monthly_used,
           "monthly_allowed": monthly_allowed, "hourly_allowed": hourly_allowed,
           "public": daily_allowed <= PUBLIC_DAILY, "intelligence_searches": search_pair()}
    # A key in a group (premium / enterprise): the group's day, shared with its other users.
    group = (data.get("api_requests_daily") or {}).get("group") or {}
    if isinstance(group.get("allowed"), int) and group["allowed"] > 0:
        out["group_daily_used"] = group.get("used") if isinstance(group.get("used"), int) else None
        out["group_daily_allowed"] = group["allowed"]
    return out
