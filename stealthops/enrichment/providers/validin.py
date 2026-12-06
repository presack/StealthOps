"""Validin enrichment adapter — passive DNS history and reverse-IP lookups.

Community tier is tiny (10 queries/day, 50/month, 250 results/query) and its
terms restrict use to a single named individual, so this provider is:
  - opt-in: excluded from `all` / `all-enabled` / bulk; run it with `vl <target>`
  - personal-only: disabled in SERVER_MODE and TRAINING_MODE (see manager.py)
  - cached for 24h at the adapter level, so repeat `vl` lookups cost nothing

One API query per lookup by default. VALIDIN_INCLUDE_PIVOTS=1 adds a second
query for host-response pivots (shared certs, favicons, headers, etc.).

Response parsing follows Validin's documented "standard response" envelope
({query_key, status, records: {TYPE: [{key, value, first_seen, last_seen}]},
records_returned, limited}). Per-endpoint schemas are not published, so the
parser is deliberately tolerant of missing fields.
"""

from __future__ import annotations

import os
from datetime import datetime, timezone
from typing import Any

import requests

from ._shared import ENRICHMENT_TIMEOUT_SECONDS, classify_target, env_flag, short_http_error

_BASE = "https://app.validin.com/api/axon"
_CACHE_TTL = 86400  # 24h — DNS history changes slowly and quota is scarce
_DEFAULT_LIMIT = 250  # Community max results per query


def _limit() -> int:
    try:
        value = int(str(os.environ.get("VALIDIN_LIMIT", "")).strip() or _DEFAULT_LIMIT)
    except ValueError:
        value = _DEFAULT_LIMIT
    return max(1, min(value, 20000))


def _date(value: Any) -> str:
    if value in (None, ""):
        return ""
    if isinstance(value, (int, float)) or (isinstance(value, str) and value.isdigit()):
        try:
            return datetime.fromtimestamp(int(value), tz=timezone.utc).strftime("%Y-%m-%d")
        except (OverflowError, OSError, ValueError):
            return str(value)
    return str(value)[:10]


def _get(path: str, key: str, params: dict[str, Any]) -> tuple[dict[str, Any] | None, str]:
    response = requests.get(
        f"{_BASE}/{path}",
        headers={"Authorization": f"Bearer {key}", "accept": "application/json"},
        params=params,
        timeout=ENRICHMENT_TIMEOUT_SECONDS,
    )
    if response.status_code >= 400:
        return None, short_http_error(response)
    try:
        data = response.json()
    except ValueError:
        return None, "invalid json response"
    if not isinstance(data, dict):
        return None, "unexpected response shape"
    status = str(data.get("status") or "").strip().lower()
    if status and status != "finished":
        detail = data.get("error") or data.get("message") or status
        return None, f"validin status: {detail}"
    return data, ""


def _rows(data: dict[str, Any], target: str) -> list[dict[str, str]]:
    """Flatten {TYPE: [records]} into rows; `value` is the side that isn't the query."""
    records = data.get("records")
    if not isinstance(records, dict):
        return []
    target_l = target.lower().rstrip(".")
    rows: list[dict[str, str]] = []
    for rtype, items in records.items():
        if not isinstance(items, list):
            continue
        for item in items:
            if not isinstance(item, dict):
                continue
            key = str(item.get("key") or "").strip()
            value = str(item.get("value") or "").strip()
            other = key if value.lower().rstrip(".") == target_l and key else value
            if not other:
                continue
            rows.append({
                "type": str(rtype),
                "value": other,
                "first_seen": _date(item.get("first_seen")),
                "last_seen": _date(item.get("last_seen")),
            })
    rows.sort(key=lambda r: (r["last_seen"], r["first_seen"]), reverse=True)
    return rows


def _counts(rows: list[dict[str, str]]) -> dict[str, int]:
    counts: dict[str, int] = {}
    for row in rows:
        counts[row["type"]] = counts.get(row["type"], 0) + 1
    return counts


def _fetch(target_type: str, normalized: str, key: str) -> dict[str, Any]:
    kind = "domain" if target_type == "domain" else "ip"
    params: dict[str, Any] = {"limit": _limit(), "time_format": "iso"}
    if kind == "domain":
        params["exclude_nx"] = "true"

    out: dict[str, Any] = {"source": "validin", "target_type": target_type}
    data, err = _get(f"{kind}/dns/history/{normalized}", key, params)
    if err:
        out["error"] = err
        return out

    rows = _rows(data, normalized)
    out["records_returned"] = data.get("records_returned", len(rows))
    out["limited"] = bool(data.get("limited"))
    out["record_counts"] = _counts(rows)
    # NS_FOR = other domains delegating to this one as a nameserver. It's a
    # different question from "what did this name resolve to", and on popular
    # names it can fill most of the result limit, so keep it in its own list.
    ns_for = [r for r in rows if r["type"] == "NS_FOR"]
    rows = [r for r in rows if r["type"] != "NS_FOR"]
    if rows:
        firsts = [r["first_seen"] for r in rows if r["first_seen"]]
        lasts = [r["last_seen"] for r in rows if r["last_seen"]]
        if firsts:
            out["first_seen"] = min(firsts)
        if lasts:
            out["last_seen"] = max(lasts)
    if kind == "domain":
        out["history"] = rows
    else:
        out["unique_domains"] = len({r["value"].lower() for r in rows})
        out["resolved_domains"] = rows
    if ns_for:
        out["nameserver_for"] = ns_for

    if env_flag("VALIDIN_INCLUDE_PIVOTS"):
        pivot_params = {k: v for k, v in params.items() if k != "exclude_nx"}
        pdata, perr = _get(f"{kind}/pivots/{normalized}", key, pivot_params)
        if perr:
            out["pivots_error"] = perr
        else:
            out["pivots"] = _rows(pdata, normalized)
    return out


def run(target: str, key: str) -> dict[str, Any]:
    target_type, normalized = classify_target(target)
    if target_type not in ("ip", "domain"):
        return {
            "source": "validin",
            "target_type": target_type,
            "error": "validin_lookup_requires_ip_or_domain_target",
        }

    scope = "validin:api" + (":pivots" if env_flag("VALIDIN_INCLUDE_PIVOTS") else "")
    try:
        from stealthops import cache as _cache  # top-level module; optional if unavailable
    except Exception:
        _cache = None

    if _cache is not None:
        try:
            hit = _cache.get(normalized, scope, ttl=_CACHE_TTL)
        except Exception:
            hit = None
        if hit is not None:
            payload, fetched_at = hit
            payload = dict(payload)
            payload["cached_at"] = datetime.fromtimestamp(fetched_at, tz=timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
            return payload

    out = _fetch(target_type, normalized, key)
    if _cache is not None and not out.get("error"):
        try:
            _cache.put(normalized, scope, out)
        except Exception:
            pass
    return out


def summary(payload: dict[str, Any]) -> str:
    counts = payload.get("record_counts") or {}
    breakdown = " ".join(f"{t}={n}" for t, n in sorted(counts.items()))
    parts = ["validin"]
    if payload.get("target_type") == "ip":
        parts.append(f"domains={payload.get('unique_domains', 0)}")
    else:
        parts.append(f"records={sum(counts.values())}")
    if breakdown:
        parts.append(f"({breakdown})")
    if payload.get("last_seen"):
        parts.append(f"last_seen={payload['last_seen']}")
    if payload.get("limited"):
        parts.append("[limited]")
    if payload.get("cached_at"):
        parts.append("[cached]")
    return " ".join(parts)
