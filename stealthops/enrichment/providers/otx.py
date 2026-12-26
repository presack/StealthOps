"""AlienVault OTX enrichment adapter — threat intelligence pulse lookup.

Notes on the data (verified 2026-12-05):
- The /general endpoint returns at most 50 pulses and reports `count` as 50
  when there are more, so 50 means "50 or more" (`pulse_count_capped`).  When
  capped, one /search/pulses call gives a full-text hit count, which is only
  an estimate (it matches pulses mentioning the string).
- Many pulses are automated aggregators (honeypot feeds, "IOC records
  provided by...", scanner lists) or clones of the same pulse, so the bare
  count says little.  Risk comes from reputation and from curated pulses
  (with a malware family, adversary or ATT&CK IDs), not from the count.
- OTX's country/ASN fields are OTX's own geolocation, which can disagree with
  other sources; they are prefixed `otx_`.
"""

from __future__ import annotations

import ipaddress
import re
from typing import Any

import requests

from ._shared import classify_target, short_http_error, request_error

_BASE = "https://otx.alienvault.com/api/v1"
TIMEOUT = (6, 20)           # OTX's /general is slow on popular indicators
PULSE_API_CAP = 50
MAX_PULSES = 20
_AGGREGATOR_RE = re.compile(
    r"(?i)honeypot|brute.?force indicators|ioc records provided|infrastructure of interest|webscanner|"
    r"scanning (?:ip|host)s?|block ?list|feed\b|threat ?fox|abuse\.ch|urlhaus|malware ?bazaar|spamhaus|"
    r"phishtank|openphish|daily|weekly|monthly|bulk|automated|collection|indicators? (?:dump|list)")


SEARCH_TIMEOUT = (4, 5)     # the approximate pulse search took 12-20 s live (2026-12-23): extra, never waited on


def _get(path: str, key: str, params: dict[str, Any] | None = None,
         timeout: tuple[float, float] = TIMEOUT, retry: bool = True) -> requests.Response:
    """GET with one retry on timeout (OTX intermittently stalls)."""
    for attempt in (1, 2):
        try:
            return requests.get(f"{_BASE}{path}", params=params,
                                headers={"X-OTX-API-KEY": key, "accept": "application/json"}, timeout=timeout)
        except requests.Timeout:
            if attempt == 2 or not retry:
                raise
    raise RuntimeError("unreachable")


def _names(values: Any) -> list[str]:
    out: list[str] = []
    for value in values if isinstance(values, list) else []:
        name = value.get("display_name") or value.get("name") or value.get("id") if isinstance(value, dict) else value
        name = str(name or "").strip()
        if name and name not in out:
            out.append(name)
    return out


def _pulse(p: dict[str, Any]) -> dict[str, Any]:
    author = p.get("author") if isinstance(p.get("author"), dict) else {}
    malware = _names(p.get("malware_families"))
    attack = [str(a.get("id")) for a in p.get("attack_ids") or [] if isinstance(a, dict) and a.get("id")]
    adversary = str(p.get("adversary") or "").strip() or None
    name = str(p.get("name") or "").strip()
    username = str(author.get("username") or "").strip() or None
    curated = bool(malware or adversary or attack or (username or "").lower() == "alienvault")
    return {
        "id": p.get("id"),
        "name": name,
        "link": f"https://otx.alienvault.com/pulse/{p['id']}" if p.get("id") else None,
        "author": username,
        "created": p.get("created"),
        "modified": p.get("modified"),
        "tlp": p.get("TLP"),
        "adversary": adversary,
        "malware_families": malware,
        "attack_ids": attack,
        "tags": [str(t) for t in (p.get("tags") or [])][:10],
        "indicator_count": p.get("indicator_count"),
        "subscriber_count": p.get("subscriber_count"),
        "aggregator": bool(_AGGREGATOR_RE.search(name)) and not (malware or adversary),
        "curated": curated,
    }


def _digest_pulses(pulses: list[Any]) -> dict[str, Any]:
    """Dedupe clones (same name), rank curated and well-subscribed pulses first."""
    by_name: dict[str, dict[str, Any]] = {}
    for raw in pulses:
        if not isinstance(raw, dict):
            continue
        pulse = _pulse(raw)
        key = pulse["name"].lower() or str(pulse["id"])
        prev = by_name.get(key)
        if prev is None:
            pulse["copies"] = 1
            by_name[key] = pulse
            continue
        prev["copies"] += 1
        if (pulse["subscriber_count"] or 0) > (prev["subscriber_count"] or 0):
            pulse["copies"] = prev["copies"]
            by_name[key] = pulse
    ranked = sorted(by_name.values(), key=lambda p: (not p["curated"], p["aggregator"], -(p["subscriber_count"] or 0)))
    authors: dict[str, int] = {}
    for p in ranked:
        name = p["author"] or "unknown"
        authors[name] = authors.get(name, 0) + 1
    return {
        "pulses": ranked[:MAX_PULSES],
        "distinct_pulses": len(ranked),
        "curated_pulse_count": sum(1 for p in ranked if p["curated"]),
        "aggregator_pulse_count": sum(1 for p in ranked if p["aggregator"]),
        "top_pulse_names": [p["name"] for p in ranked[:5] if p["name"]],
        # A few prolific community authors often write most pulses; one author's
        # 15 pulses are one opinion, not 15.
        "pulse_authors": dict(sorted(authors.items(), key=lambda kv: -kv[1])[:5]),
        "distinct_authors": len(authors),
    }


# ---------------------------------------------------------------------------
# Pulse detail (service.otx_pulse).  Pulse text is written by OTX community
# members: callers treat it as data, never as instructions.
# ---------------------------------------------------------------------------
PULSE_ID_RE = re.compile(r"^[0-9a-f]{24}$")
PULSE_TEXT_CHARS = 2000
PULSE_REFERENCE_CAP = 50
INDICATOR_TEXT_CHARS = 300


def _text(value: Any, limit: int) -> str | None:
    text = str(value or "").strip()
    return (text[: limit - 1] + "…" if len(text) > limit else text) or None


def pulse_detail(pulse_id: str, key: str) -> dict[str, Any]:
    """GET /pulses/{id}: name, author, dates, TLP, tags, classification, description, references."""
    try:
        response = _get(f"/pulses/{pulse_id}", key)
    except requests.RequestException as exc:
        return {"error": request_error("otx", exc), "calls_made": 1}
    if response.status_code == 404:
        return {"error": "not_found", "calls_made": 1}
    if response.status_code >= 400:
        return {"error": short_http_error(response), "calls_made": 1}
    try:
        p = response.json()
    except ValueError:
        return {"error": "otx: non-JSON answer", "calls_made": 1}
    if not isinstance(p, dict) or not p.get("id"):
        return {"error": "not_found", "calls_made": 1}
    out = _pulse(p)
    out["tags"] = [str(t) for t in (p.get("tags") or [])][:30]
    refs = [str(r).strip() for r in (p.get("references") or []) if str(r or "").strip()]
    out.update({
        "description": _text(p.get("description"), PULSE_TEXT_CHARS),
        "references": [r[:500] for r in refs[:PULSE_REFERENCE_CAP]],
        "references_total": len(refs),
        "targeted_countries": [str(c) for c in (p.get("targeted_countries") or [])][:30],
        "industries": [str(c) for c in (p.get("industries") or [])][:30],
        "public": p.get("public"),
    })
    return {"pulse": out, "calls_made": 1}


def pulse_indicators(pulse_id: str, key: str, page: int = 1, limit: int = 100) -> dict[str, Any]:
    """GET /pulses/{id}/indicators (paged): value, OTX type, created, title, role, is_active."""
    try:
        response = _get(f"/pulses/{pulse_id}/indicators", key, {"page": page, "limit": limit})
    except requests.RequestException as exc:
        return {"error": request_error("otx", exc), "calls_made": 1}
    if response.status_code == 404:
        return {"error": "not_found", "calls_made": 1}
    if response.status_code >= 400:
        return {"error": short_http_error(response), "calls_made": 1}
    try:
        body = response.json()
    except ValueError:
        return {"error": "otx: non-JSON answer", "calls_made": 1}
    rows = body.get("results") if isinstance(body, dict) else body
    indicators = []
    for item in rows if isinstance(rows, list) else []:
        if not isinstance(item, dict) or not item.get("indicator"):
            continue
        indicators.append({
            "indicator": str(item["indicator"])[:2000],
            "type": str(item.get("type") or ""),
            "created": item.get("created"),
            "expiration": item.get("expiration"),
            "is_active": item.get("is_active"),
            "role": item.get("role"),
            "title": _text(item.get("title"), INDICATOR_TEXT_CHARS),
            "description": _text(item.get("description"), INDICATOR_TEXT_CHARS),
        })
    count = body.get("count") if isinstance(body, dict) else None
    return {"indicators": indicators, "count": count if isinstance(count, int) else None,
            "has_more": bool(body.get("next")) if isinstance(body, dict) else False, "calls_made": 1}


MALWARE_LIMIT = 20
MALWARE_NOTE = ("samples OTX saw contacting this domain / IP (newest first; OTX keeps a recent window); the "
                "detections are of the files, not a verdict on the domain or IP: popular names are contacted by "
                "unrelated malware")


def malware_samples(base_path: str, key: str, limit: int = MALWARE_LIMIT, page: int = 1) -> dict[str, Any]:
    """GET <indicator>/malware: files OTX saw contacting the domain / IP.

    Checked live 2026-12-26 on public names: {data: [{hash (sha256), date, datetime_int, detections {avast,
    avg, clamav, msdefender: label|null}}], size, count}; newest first; `count` is NOT a total: it is the rows
    up to this page plus one when another page exists (microsoft.com limit 50: 51, page 2: 101); `next` is
    always null.  IPs usually answer empty."""
    try:
        response = _get(f"{base_path}/malware", key, {"limit": limit, "page": page}, retry=False)
    except requests.RequestException as exc:
        return {"error": request_error("otx", exc)}
    if response.status_code >= 400:
        return {"error": short_http_error(response)}
    body = response.json() if response.content else {}
    rows = []
    for item in (body.get("data") or [])[:limit] if isinstance(body, dict) else []:
        if not isinstance(item, dict) or not item.get("hash"):
            continue
        detections = {k: v for k, v in (item.get("detections") or {}).items() if v}
        rows.append({"sha256": str(item["hash"]).lower(), "seen": str(item.get("date") or "")[:19] or None,
                     "detections": detections, "detected_by": len(detections)})
    count = body.get("count") if isinstance(body, dict) else None
    return {"samples": rows, "has_more": isinstance(count, int) and count > (page - 1) * limit + len(rows),
            "page": page}


def run(target: str, key: str) -> dict[str, Any]:
    target_type, normalized = classify_target(target)

    if target_type == "ip":
        try:
            version = ipaddress.ip_address(normalized).version
        except ValueError:
            version = 4
        path = f"/indicators/{'IPv4' if version == 4 else 'IPv6'}/{normalized}/general"
    elif target_type == "domain":
        path = f"/indicators/domain/{normalized}/general"
    else:
        return {
            "source": "otx",
            "target_type": target_type,
            "error": "otx_lookup_requires_ip_or_domain_target",
        }

    from concurrent.futures import ThreadPoolExecutor
    with ThreadPoolExecutor(max_workers=1) as pool:
        malware_future = pool.submit(malware_samples, path.rsplit("/", 1)[0], key)
        try:
            response = _get(path, key)
        except requests.RequestException as exc:
            return {"source": "otx", "target_type": target_type, "error": request_error("otx", exc)}
        malware = malware_future.result()
    if response.status_code >= 400:
        return {"source": "otx", "target_type": target_type, "error": short_http_error(response)}

    data = response.json()
    pulse_info = data.get("pulse_info") or {}
    pulse_count = int(pulse_info.get("count") or 0)
    capped = pulse_count >= PULSE_API_CAP

    out: dict[str, Any] = {
        "source": "otx",
        "target_type": target_type,
        "pulse_count": pulse_count,
        "pulse_count_capped": capped,
        "pulse_count_display": f"{pulse_count}+" if capped else str(pulse_count),
        "link": f"https://otx.alienvault.com/indicator/{'ip' if target_type == 'ip' else 'domain'}/{normalized}",
    }
    out.update(_digest_pulses(pulse_info.get("pulses") or []))

    related = pulse_info.get("related") or {}
    adversaries: list[str] = []
    families: list[str] = []
    for side in ("alienvault", "other"):
        block = related.get(side) or {}
        for name in _names(block.get("adversary")):
            if name not in adversaries:
                adversaries.append(name)
        for name in _names(block.get("malware_families")):
            if name not in families:
                families.append(name)
    if adversaries:
        out["related_adversaries"] = adversaries[:20]
    if families:
        out["related_malware_families"] = families[:20]
    validation = [str(v.get("name") or v.get("message") or v.get("source")) for v in data.get("validation") or []
                  if isinstance(v, dict)]
    if validation:
        out["validation"] = validation  # OTX allow-list hits (e.g. popular-domain lists)
    false_positive = data.get("false_positive") or []
    if false_positive:
        out["false_positive_reports"] = [
            {"assessment": fp.get("assessment"), "report_date": fp.get("report_date")}
            for fp in false_positive if isinstance(fp, dict)]

    if capped:
        try:
            search = _get("/search/pulses", key, {"q": normalized, "limit": 1}, timeout=SEARCH_TIMEOUT, retry=False)
            if search.status_code < 400:
                out["pulse_search_hits"] = search.json().get("count")
                out["pulse_search_note"] = "full-text search hits (approximate: pulses mentioning the string)"
        except requests.RequestException:
            pass

    rep_val = 0
    if target_type == "ip":
        reputation = data.get("reputation")
        out["reputation"] = reputation
        # OTX's own geolocation; can disagree with other sources.
        out["otx_country_code"] = data.get("country_code")
        out["otx_country_name"] = data.get("country_name")
        asn = str(data.get("asn") or "").strip()
        out["otx_asn"] = None if not asn or asn.upper().startswith("ASNONE") else asn  # OTX sends "ASNone " for unknown
        out["otx_city"] = data.get("city")
        rep_val = int(reputation) if reputation is not None else 0

    out["calls_made"] = 2 + (1 if "pulse_search_hits" in out else 0)  # general + malware (+ search)
    if malware.get("error"):
        out["malware_samples_error"] = f"partial: malware samples: {malware['error']}"
    else:
        out["malware_samples"] = malware["samples"]
        out["malware_sample_count"] = f"{len(malware['samples'])}+" if malware["has_more"] else len(malware["samples"])
        if malware["samples"]:
            out["malware_note"] = MALWARE_NOTE
    if pulse_count and not out["curated_pulse_count"] and rep_val >= 0:
        out["pulse_note"] = "pulses are uncurated or automated aggregators; count alone is not a verdict"
    return out


def summary(payload: dict[str, Any]) -> str:
    count = payload.get("pulse_count_display") or payload.get("pulse_count", 0)
    text = f"otx pulses={count} curated={payload.get('curated_pulse_count', 0)}"
    rep = payload.get("reputation")
    if rep is not None:
        text += f" reputation={rep}"
    return text
