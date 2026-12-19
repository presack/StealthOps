"""Mnemonic passive DNS (api.mnemonic.no/pdns/v3): keyless, with a small anonymous quota per
client IP (not published; no quota headers).  Optional MNEMONIC_API_KEY (Argus API key) raises it.

A fallback source: `lookup` runs it only when no DNSDB key is configured (or when named), and
`dns_history` uses it when DNSDB is missing or fails.  Fields checked live 2026-12-19: rows carry
query, answer, rrtype (IPv6 answers also come as "a"), times (sightings), and two timestamp pairs
in epoch ms: first/lastSeenTimestamp (0 on some rows) and created/lastUpdatedTimestamp.  A search
returns at most ~1000 rows (count), flagged "partialResult" for anonymous clients.
"""

from __future__ import annotations

import os
from datetime import datetime, timezone
from typing import Any
from urllib.parse import quote, urlparse

import requests

from ._shared import classify_target, short_http_error

API = "https://api.mnemonic.no/pdns/v3/"
TIMEOUT = (6, 20)
DEFAULT_LIMIT = 200


def _ts(ms: Any) -> str | None:
    try:
        value = int(ms)
    except (TypeError, ValueError):
        return None
    if value <= 0:
        return None
    return datetime.fromtimestamp(value / 1000, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _limit() -> int:
    try:
        return max(1, min(int(os.environ.get("MNEMONIC_LIMIT", DEFAULT_LIMIT)), 1000))
    except ValueError:
        return DEFAULT_LIMIT


def run(target: str, key: str = "") -> dict[str, Any]:
    target_type, normalized = classify_target(target)
    if target_type == "url":
        normalized = urlparse(normalized).hostname or normalized
        target_type = classify_target(normalized)[0]
    if target_type not in ("ip", "domain"):
        return {"source": "mnemonic", "target_type": target_type, "error": "unsupported_target_type"}
    headers = {"accept": "application/json"}
    api_key = key or os.environ.get("MNEMONIC_API_KEY", "").split(",")[0].strip()
    if api_key:
        headers["Argus-API-Key"] = api_key
    limit = _limit()
    out: dict[str, Any] = {"source": "mnemonic", "target_type": target_type, "query": normalized, "calls_made": 1}
    try:
        response = requests.get(API + quote(normalized, safe=":."), params={"limit": limit}, headers=headers,
                                timeout=TIMEOUT)
    except Exception as exc:
        out.update(error=f"mnemonic: {str(exc)[:160]}", transient=True)
        return out
    if response.status_code in (402, 403, 429):
        out.update(error=f"mnemonic: quota or access refused ({short_http_error(response)}); the anonymous quota "
                         "is small: set MNEMONIC_API_KEY for more", transient=True)
        return out
    if response.status_code >= 400:
        out.update(error=f"mnemonic: {short_http_error(response)}", transient=True)
        return out
    try:
        body = response.json()
    except ValueError:
        out.update(error="mnemonic: unexpected_non_json_response", transient=True)
        return out
    rows = []
    for r in body.get("data") or []:
        if not isinstance(r, dict):
            continue
        first = _ts(r.get("firstSeenTimestamp")) or _ts(r.get("createdTimestamp"))
        last = _ts(r.get("lastSeenTimestamp")) or _ts(r.get("lastUpdatedTimestamp"))
        rtype = str(r.get("rrtype") or "").upper()
        answer = str(r.get("answer") or "").rstrip(".")
        if rtype == "A" and ":" in answer:
            rtype = "AAAA"
        rows.append({k: v for k, v in {"query": str(r.get("query") or "").rstrip(".").lower(), "rrtype": rtype,
                                       "answer": answer, "first_seen": first, "last_seen": last,
                                       "count": r.get("times")}.items() if v not in (None, "")})
    rows.sort(key=lambda r: str(r.get("last_seen") or ""), reverse=True)
    total = int(body.get("count") or len(rows))
    out.update(records=rows, record_count=total, returned=len(rows),
               link=f"https://passivedns.mnemonic.no/search/{quote(normalized)}/")
    if total == 0:
        out["not_seen"] = True
        out["note"] = ("not seen by Mnemonic's sensors. Its coverage is much smaller than DNSDB's (mostly its "
                       "customers' networks) and it answers for this exact name only, so absence means little")
    if total > len(rows):
        out["limit_hit"] = True
        out["note"] = (f"{total} records, newest {len(rows)} by last seen returned (MNEMONIC_LIMIT, up to 1000)")
    if target_type == "ip":
        out["names"] = sorted({r["query"] for r in rows if r.get("query")})[:200]
    return out


def summary(payload: dict[str, Any]) -> str:
    if payload.get("error"):
        return str(payload["error"])
    if payload.get("not_seen"):
        return "Mnemonic pDNS: not seen (small sensor coverage: absence means little)"
    return f"Mnemonic pDNS: {payload.get('record_count', 0)} records"
