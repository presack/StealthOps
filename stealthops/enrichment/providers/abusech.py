"""abuse.ch adapter: ThreatFox (IOCs), URLhaus (malware URLs per host / URL) and Feodo Tracker (botnet C2 IPs).

Curated, analyst-reviewed threat data (different from crowd-sourced pulses).  The APIs need a free
abuse.ch auth key (ABUSECH_API_KEY, sent as the Auth-Key header).  Calls per lookup: ThreatFox
search_ioc + URLhaus host (or url) query; IPs also check the Feodo Tracker block list (a small file,
kept on disk by stealthops.feeds, refreshed after FEED_TTL).  New IOCs can take a while to become searchable in ThreatFox.
"""

from __future__ import annotations

import json
import threading
from typing import Any
from urllib.parse import urlparse

import requests

from stealthops import feeds

from ._shared import classify_target, short_http_error

THREATFOX = "https://threatfox-api.abuse.ch/api/v1/"
URLHAUS = "https://urlhaus-api.abuse.ch/v1"
FEODO = "https://feodotracker.abuse.ch/downloads/ipblocklist.json"
SSLBL = "https://sslbl.abuse.ch/blacklist/sslblacklist.csv"   # keyless; the JA3 and IP lists are retired
YARAIFY = "https://yaraify-api.abuse.ch/api/v1/"
BAZAAR = "https://mb-api.abuse.ch/api/v1/"
TIMEOUT = (6, 25)
LIST_CAP = 25
FEED_TTL = 3 * 3600
_feodo: dict[str, Any] = {}
_sslbl: dict[str, Any] = {}
_lock = threading.Lock()


def _post(url: str, key: str, **kw: Any) -> tuple[dict[str, Any], str]:
    try:
        response = requests.post(url, headers={"Auth-Key": key, "accept": "application/json"}, timeout=TIMEOUT, **kw)
    except Exception as exc:
        return {}, str(exc)[:200]
    if response.status_code >= 400:
        return {}, short_http_error(response)
    try:
        body = response.json()
    except ValueError:
        return {}, "unexpected_non_json_response"
    return (body, "") if isinstance(body, dict) else ({}, "unexpected_response")


def _status_error(body: dict[str, Any], label: str) -> str:
    """'' for ok / no-result answers, else the API's own status (wrong key, illegal term ...)."""
    status = str(body.get("query_status") or "")
    if status in ("ok", "no_result", "no_results", "") or status.startswith("no_"):
        return ""
    return f"{label}: {status}"


def _threatfox(term: str, key: str, by_hash: bool = False) -> tuple[dict[str, Any], str]:
    """search_ioc (an IOC) or search_hash (IOCs tied to a malware sample)."""
    query = {"query": "search_hash", "hash": term} if by_hash else {"query": "search_ioc", "search_term": term}
    body, error = _post(THREATFOX, key, json=query)
    if error:
        return {}, f"threatfox: {error}"
    error = _status_error(body, "threatfox")
    if error:
        return {}, error
    rows = body.get("data") if isinstance(body.get("data"), list) else []
    iocs = []
    for r in rows:
        if not isinstance(r, dict):
            continue
        iocs.append({k: v for k, v in {
            "ioc": r.get("ioc"), "ioc_type": r.get("ioc_type"), "threat_type": r.get("threat_type"),
            "malware": r.get("malware_printable") or r.get("malware"), "malware_alias": r.get("malware_alias"),
            "confidence": r.get("confidence_level"), "first_seen": r.get("first_seen"),
            "last_seen": r.get("last_seen"), "reporter": r.get("reporter"), "tags": r.get("tags"),
            "reference": r.get("reference"),
            "link": f"https://threatfox.abuse.ch/ioc/{r['id']}/" if r.get("id") else None,
        }.items() if v not in (None, "", [])})
    iocs.sort(key=lambda i: str(i.get("first_seen") or ""), reverse=True)
    return {"iocs": iocs}, ""


def _urlhaus_host(host: str, key: str) -> tuple[dict[str, Any], str]:
    body, error = _post(f"{URLHAUS}/host/", key, data={"host": host})
    if error:
        return {}, f"urlhaus: {error}"
    error = _status_error(body, "urlhaus")
    if error or body.get("query_status") != "ok":
        return {}, error
    urls = []
    for u in body.get("urls") or []:
        if isinstance(u, dict):
            urls.append({k: v for k, v in {
                "url": u.get("url"), "status": u.get("url_status"), "added": u.get("date_added"),
                "threat": u.get("threat"), "tags": u.get("tags"), "link": u.get("urlhaus_reference"),
            }.items() if v not in (None, "", [])})
    return {"host": {k: v for k, v in {
        "url_count": _int(body.get("url_count")), "first_seen": body.get("firstseen"),
        "blacklists": body.get("blacklists"), "link": body.get("urlhaus_reference"),
    }.items() if v not in (None, "", {})}, "urls": urls}, ""


def _urlhaus_url(url: str, key: str) -> tuple[dict[str, Any], str]:
    body, error = _post(f"{URLHAUS}/url/", key, data={"url": url})
    if error:
        return {}, f"urlhaus: {error}"
    error = _status_error(body, "urlhaus")
    if error or body.get("query_status") != "ok":
        return {}, error
    payloads = []
    for p in body.get("payloads") or []:
        if isinstance(p, dict):
            payloads.append({k: v for k, v in {
                "sha256": p.get("response_sha256"), "md5": p.get("response_md5"), "filename": p.get("filename"),
                "file_type": p.get("file_type"), "signature": p.get("signature"), "first_seen": p.get("firstseen"),
                "virustotal": (p.get("virustotal") or {}).get("percent") if isinstance(p.get("virustotal"), dict) else None,
            }.items() if v not in (None, "")})
    return {"url": {k: v for k, v in {
        "status": body.get("url_status"), "threat": body.get("threat"), "added": body.get("date_added"),
        "last_online": body.get("last_online"), "tags": body.get("tags"), "host": body.get("host"),
        "blacklists": body.get("blacklists"), "link": body.get("urlhaus_reference"),
        "reporter": body.get("reporter"),
    }.items() if v not in (None, "", [], {})}, "payloads": payloads}, ""


def _json_list(text: str) -> list[dict[str, Any]] | None:
    try:
        rows = json.loads(text)
    except ValueError:
        return None
    return [r for r in rows if isinstance(r, dict)] if isinstance(rows, list) else None


def _feodo_list() -> tuple[list[dict[str, Any]], str]:
    """Feodo Tracker C2 list (disk/memory copy from stealthops.feeds, parsed once per download)."""
    text, fetched, error = feeds.get("feodo")
    if text is None:
        return [], f"feodo: {error}"
    with _lock:
        if _feodo.get("rows") is not None and _feodo.get("at") == fetched:
            return _feodo["rows"], ""
    rows = _json_list(text)
    if rows is None:
        return [], "feodo: unexpected list"
    with _lock:
        _feodo.update(rows=rows, at=fetched)
    return rows, ""


def _int(value: Any) -> int | None:
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


def run(target: str, key: str) -> dict[str, Any]:
    target_type, normalized = classify_target(target)
    out: dict[str, Any] = {"source": "abusech", "target_type": target_type}
    if target_type not in ("ip", "domain", "url"):
        out["error"] = f"unsupported_target_type:{target_type}"
        return out
    if not key:
        out["error"] = "missing_api_key (ABUSECH_API_KEY)"
        return out
    host = urlparse(normalized).hostname if target_type == "url" else normalized
    errors: list[str] = []
    calls = 0

    tf, error = _threatfox(normalized, key)
    calls += 1
    if error:
        errors.append(error)
        out["threatfox_error"] = error
    else:
        iocs = tf["iocs"]
        out["threatfox_ioc_count"] = len(iocs)
        if iocs:
            out["threatfox_iocs"] = iocs[:LIST_CAP]
            out["malware_families"] = sorted({i["malware"] for i in iocs if i.get("malware")})

    if target_type == "url":
        uh, error = _urlhaus_url(normalized, key)
    else:
        uh, error = _urlhaus_host(host or normalized, key)
    calls += 1
    if error:
        errors.append(error)
        out["urlhaus_error"] = error
    elif uh.get("url"):
        out["urlhaus_url"] = uh["url"]
        if uh.get("payloads"):
            out["urlhaus_payloads"] = uh["payloads"][:LIST_CAP]
            out["urlhaus_payload_hashes"] = [p["sha256"] for p in uh["payloads"] if p.get("sha256")][:LIST_CAP]
    elif uh.get("host"):
        out["urlhaus_host"] = uh["host"]
        urls = uh.get("urls") or []
        if urls:
            out["urlhaus_urls"] = urls[:LIST_CAP]
            out["urlhaus_online_urls"] = sum(1 for u in urls if u.get("status") == "online")

    if target_type == "ip":
        rows, error = _feodo_list()
        if error:
            errors.append(error)
            out["feodo_error"] = error
        else:
            hit = next((r for r in rows if r.get("ip_address") == normalized), None)
            out["feodo_listed"] = bool(hit)
            if hit:
                out["feodo"] = {k: hit.get(k) for k in ("port", "status", "malware", "first_seen", "last_online",
                                                        "as_number", "as_name", "country") if hit.get(k) is not None}

    out["calls_made"] = calls
    high = (any((i.get("confidence") or 0) >= 75 for i in out.get("threatfox_iocs") or [])
            or (out.get("urlhaus_online_urls") or 0) > 0 or out.get("feodo_listed")
            or (out.get("urlhaus_url") or {}).get("status") == "online")
    seen = bool(out.get("threatfox_iocs") or out.get("urlhaus_urls") or out.get("urlhaus_url") or out.get("feodo"))
    out["listed"] = seen
    out["risk_level"] = "high" if high else ("medium" if seen else "low")
    if errors and len(errors) >= calls and not seen:
        out["error"] = "; ".join(errors)
    return out


def summary(payload: dict[str, Any]) -> str:
    bits = [f"threatfox={payload.get('threatfox_ioc_count', '-')}"]
    if payload.get("urlhaus_host"):
        bits.append(f"urlhaus_urls={payload['urlhaus_host'].get('url_count', 0)}")
    if payload.get("urlhaus_url"):
        bits.append(f"urlhaus={payload['urlhaus_url'].get('status')}")
    if "feodo_listed" in payload:
        bits.append(f"feodo={'yes' if payload['feodo_listed'] else 'no'}")
    families = payload.get("malware_families") or []
    if families:
        bits.append("malware=" + ",".join(families[:3]))
    return "abuse.ch " + " ".join(bits)


# ---------------------------------------------------------------------------
# MalwareBazaar (file hashes; used by the service's bazaar_file tool, not by lookup)

def bazaar_info(file_hash: str, key: str) -> dict[str, Any]:
    """get_info for an MD5 / SHA-1 / SHA-256.  {found, file} or {found: False} or {error}."""
    body, error = _post(BAZAAR, key, data={"query": "get_info", "hash": file_hash})
    if error:
        return {"source": "malwarebazaar", "error": f"malwarebazaar: {error}"}
    status = str(body.get("query_status") or "")
    if status in ("hash_not_found", "no_results"):
        return {"source": "malwarebazaar", "found": False}
    if status != "ok" or not isinstance(body.get("data"), list) or not body["data"]:
        return {"source": "malwarebazaar", "error": f"malwarebazaar: {status or 'unexpected_response'}"}
    row = body["data"][0] if isinstance(body["data"][0], dict) else {}
    intel = row.get("intelligence") if isinstance(row.get("intelligence"), dict) else {}
    vendors = {}
    for name, v in (row.get("vendor_intel") or {}).items() if isinstance(row.get("vendor_intel"), dict) else []:
        if isinstance(v, dict):
            picked = {k: v.get(k) for k in ("verdict", "detection", "threat_name", "family_name", "malware_family",
                                            "status", "score", "link", "analysis_url")
                      if v.get(k) not in (None, "", [], "?utm_source=MalwareBazaar")}
            if picked:
                vendors[name] = picked
        elif isinstance(v, list) and v:
            vendors[name] = {"entries": len(v)}
    signers = [{k: c.get(k) for k in ("subject_cn", "issuer_cn", "algorithm", "valid_from", "valid_to",
                                      "serial_number", "thumbprint", "cscb_listed") if c.get(k) not in (None, "")}
               for c in row.get("code_sign") or [] if isinstance(c, dict)]
    file = {k: v for k, v in {
        "sha256": row.get("sha256_hash"), "sha1": row.get("sha1_hash"), "md5": row.get("md5_hash"),
        "file_name": row.get("file_name"), "file_size": row.get("file_size"), "file_type": row.get("file_type"),
        "mime": row.get("file_type_mime"), "signature": row.get("signature"), "tags": row.get("tags"),
        "first_seen": row.get("first_seen"), "last_seen": row.get("last_seen"), "reporter": row.get("reporter"),
        "origin_country": row.get("origin_country"), "delivery_method": row.get("delivery_method"),
        "imphash": row.get("imphash"), "gimphash": row.get("gimphash"), "tlsh": row.get("tlsh"),
        "ssdeep": row.get("ssdeep"), "telfhash": row.get("telfhash"), "dhash_icon": row.get("dhash_icon"),
        "downloads": _int(intel.get("downloads")), "uploads": _int(intel.get("uploads")),
        "clamav": intel.get("clamav"), "yara_rules": [y.get("rule_name") for y in row.get("yara_rules") or []
                                                      if isinstance(y, dict) and y.get("rule_name")][:25],
        "code_sign": signers, "vendor_intel": vendors,
        "file_information": [{"context": f.get("context"), "value": f.get("value")}
                             for f in row.get("file_information") or [] if isinstance(f, dict)][:25],
        "link": f"https://bazaar.abuse.ch/sample/{row['sha256_hash']}/" if row.get("sha256_hash") else None,
    }.items() if v not in (None, "", [], {})}
    comments = [str(c.get("comment") or "")[:500] for c in row.get("comments") or []
                if isinstance(c, dict) and c.get("comment")][:10]
    if row.get("comment"):
        comments.insert(0, str(row["comment"])[:500])
    out: dict[str, Any] = {"source": "malwarebazaar", "found": True, "file": file}
    if comments:
        out["comments"] = comments
    return out


def _parse_sslbl(text: str) -> dict[str, dict[str, str]]:
    rows: dict[str, dict[str, str]] = {}
    for line in str(text or "").splitlines():
        if not line or line.startswith("#"):
            continue
        parts = line.split(",", 2)
        if len(parts) == 3 and len(parts[1].strip()) == 40:
            rows[parts[1].strip().lower()] = {"listed": parts[0].strip(), "reason": parts[2].strip()}
    return rows


def _sslbl_table() -> tuple[dict[str, dict[str, str]], str]:
    """SSLBL SHA-1 certificate blacklist {sha1: {listed, reason}} (disk/memory copy from stealthops.feeds)."""
    text, fetched, error = feeds.get("sslbl")
    if text is None:
        return {}, f"sslbl: {error}"
    with _lock:
        if _sslbl.get("rows") is not None and _sslbl.get("at") == fetched:
            return _sslbl["rows"], ""
    rows = _parse_sslbl(text)
    if not rows:
        return {}, "sslbl: empty or unexpected list"
    with _lock:
        _sslbl.update(rows=rows, at=fetched)
    return rows, ""


feeds.register("feodo", FEODO, FEED_TTL, validate=lambda text: _json_list(text) is not None)
feeds.register("sslbl", SSLBL, 6 * 3600, validate=lambda text: bool(_parse_sslbl(text)))


def sslbl_check(sha1s: list[str]) -> tuple[dict[str, dict[str, str]], str]:
    """Which certificate SHA-1 fingerprints are on the abuse.ch SSL Blacklist (botnet C2 certs).
    Keyless; downloads the list once per FEED_TTL.  Returns ({sha1: {listed, reason, link}}, error)."""
    wanted = {str(h).strip().lower().replace(":", "") for h in sha1s or [] if h}
    wanted = {h for h in wanted if len(h) == 40}
    if not wanted:
        return {}, ""
    table, error = _sslbl_table()
    hits = {h: dict(table[h], link=f"https://sslbl.abuse.ch/ssl-certificates/sha1/{h}/") for h in wanted if h in table}
    return hits, error


def yaraify_info(file_hash: str, key: str) -> dict[str, Any]:
    """YARAify lookup_hash: YARA rules (public rule sets) and ClamAV signatures that matched the file
    across its scan tasks.  {found, first_seen, rules, clamav, tasks} or {found: False} or {error}."""
    body, error = _post(YARAIFY, key, json={"query": "lookup_hash", "search_term": file_hash})
    if error:
        return {"source": "yaraify", "error": f"yaraify: {error}"}
    status = str(body.get("query_status") or "")
    if status in ("no_results", "hash_not_found", "not_found"):
        return {"source": "yaraify", "found": False}
    data = body.get("data")
    if status != "ok" or not isinstance(data, dict):
        return {"source": "yaraify", "error": f"yaraify: {status or 'unexpected_response'}"}
    meta = data.get("metadata") if isinstance(data.get("metadata"), dict) else {}
    rules: dict[str, dict[str, Any]] = {}
    clamav: list[str] = []
    tasks = [t for t in data.get("tasks") or [] if isinstance(t, dict)]
    for task in tasks:
        for r in task.get("static_results") or []:
            if not isinstance(r, dict) or not r.get("rule_name"):
                continue
            name = str(r["rule_name"])[:120]
            item = rules.setdefault(name, {"rule": name})
            for k in ("author", "description", "reference"):
                if r.get(k) and k not in item:
                    item[k] = str(r[k])[:300]
            if r.get("yarahub_uuid"):
                item["yarahub_link"] = f"https://yaraify.abuse.ch/yarahub/rule/{r['yarahub_uuid']}/"
        for c in task.get("clamav_results") or []:
            if c and str(c) not in clamav:
                clamav.append(str(c)[:120])
    out = {"source": "yaraify", "found": True, "first_seen": meta.get("first_seen"),
           "last_seen": meta.get("last_seen"), "sightings": meta.get("sightings"),
           "rules": list(rules.values())[:40], "rule_count": len(rules), "clamav": clamav[:20],
           "tasks": len(tasks), "link": f"https://yaraify.abuse.ch/sample/{meta.get('sha256_hash') or file_hash}/"}
    return {k: v for k, v in out.items() if v not in (None, "", [])}


# --------------------------------------------------------------------------- hash pivots

def threatfox_hash(file_hash: str, key: str) -> dict[str, Any]:
    """ThreatFox IOCs (C2 servers, payload URLs) reported for a malware sample.  1 call."""
    tf, error = _threatfox(str(file_hash).lower(), key, by_hash=True)
    if error:
        return {"source": "threatfox", "error": error}
    iocs = tf.get("iocs") or []
    return {"source": "threatfox", "found": bool(iocs), "ioc_count": len(iocs), "iocs": iocs[:50],
            "malware_families": sorted({i["malware"] for i in iocs if i.get("malware")})}


def urlhaus_payload(file_hash: str, key: str) -> dict[str, Any]:
    """URLhaus: the URLs that served this file, with first/last seen.  1 call (MD5 or SHA-256)."""
    value = str(file_hash).lower()
    field = {32: "md5_hash", 64: "sha256_hash"}.get(len(value))
    if not field:
        return {"source": "urlhaus", "found": False, "note": "URLhaus takes MD5 or SHA-256"}
    body, error = _post(f"{URLHAUS}/payload/", key, data={field: value})
    if error:
        return {"source": "urlhaus", "error": f"urlhaus: {error}"}
    status = str(body.get("query_status") or "")
    if status != "ok":
        return {"source": "urlhaus", "found": False} if status.startswith("no_") or status == "" else \
            {"source": "urlhaus", "error": f"urlhaus: {status}"}
    urls = [{k: v for k, v in {"url": u.get("url"), "status": u.get("url_status"), "first_seen": u.get("firstseen"),
                                "last_seen": u.get("lastseen"), "filename": u.get("filename"),
                                "link": u.get("urlhaus_reference")}.items() if v not in (None, "")}
            for u in body.get("urls") or [] if isinstance(u, dict) and u.get("url")]
    urls.sort(key=lambda u: str(u.get("first_seen") or ""), reverse=True)
    out = {"source": "urlhaus", "found": True, "first_seen": body.get("firstseen"), "last_seen": body.get("lastseen"),
           "url_count": _int(body.get("url_count")), "signature": body.get("signature"),
           "file_type": body.get("file_type"), "urls": urls[:50],
           "online_urls": sum(1 for u in urls if u.get("status") == "online"),
           "link": f"https://urlhaus.abuse.ch/browse.php?search={value}"}
    return {k: v for k, v in out.items() if v not in (None, "", [])}


# kind -> (MalwareBazaar query, form field)
BAZAAR_PIVOTS: dict[str, tuple[str, str]] = {
    "imphash": ("get_imphash", "imphash"), "tlsh": ("get_tlsh", "tlsh"), "telfhash": ("get_telfhash", "telfhash"),
    "gimphash": ("get_gimphash", "gimphash"), "dhash_icon": ("get_dhash_icon", "dhash_icon"),
    "family": ("get_siginfo", "signature"), "tag": ("get_taginfo", "tag"), "yara": ("get_yarainfo", "yara_rule"),
    "signer": ("get_subjectinfo", "subject_cn"), "issuer": ("get_issuerinfo", "issuer_cn"),
    "serial": ("get_certificate", "serial_number"), "clamav": ("get_clamavinfo", "clamav"),
}


def bazaar_search(kind: str, value: str, key: str, limit: int = 50) -> dict[str, Any]:
    """MalwareBazaar samples sharing an attribute (imphash, TLSH, icon dhash, family, tag, YARA rule,
    code-signing subject / issuer / serial, ClamAV signature).  1 call, newest first."""
    query, field = BAZAAR_PIVOTS[kind]
    body, error = _post(BAZAAR, key, data={"query": query, field: value, "limit": max(1, min(int(limit), 1000))})
    if error:
        return {"source": "malwarebazaar", "error": f"malwarebazaar: {error}"}
    status = str(body.get("query_status") or "")
    if status != "ok":
        if status.startswith("no_") or status.endswith("_not_found") or status == "":
            return {"source": "malwarebazaar", "samples": []}
        return {"source": "malwarebazaar", "error": f"malwarebazaar: {status}"}
    rows = [r for r in body.get("data") or [] if isinstance(r, dict) and r.get("sha256_hash")]
    samples = [{k: v for k, v in {
        "sha256": str(r["sha256_hash"]).lower(), "first_seen": r.get("first_seen"), "name": r.get("file_name"),
        "type": r.get("file_type"), "family": r.get("signature"), "tags": r.get("tags"), "reporter": r.get("reporter"),
        "link": f"https://bazaar.abuse.ch/sample/{r['sha256_hash']}/",
    }.items() if v not in (None, "", [])} for r in rows]
    samples.sort(key=lambda r: str(r.get("first_seen") or ""), reverse=True)
    return {"source": "malwarebazaar", "samples": samples[:limit], "total_returned": len(rows)}
