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
    },
    "ip": {
        "communicating_files": "file that contacts this IP when run",
        "downloaded_files": "file downloaded from this IP",
        "referrer_files": "file that contains this IP",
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
