"""urlscan.io enrichment adapter."""

from __future__ import annotations

import os
from typing import Any

import requests

from ._shared import ENRICHMENT_TIMEOUT_SECONDS, classify_target, passive_only_active, short_http_error


SEARCH_URL = "https://urlscan.io/api/v1/search/"


def search(query: str, key: str, size: int = 25, search_after: str | None = None) -> dict[str, Any]:
    """One page of urlscan.io's search index (existing scans only; never submits).

    `search_after` is the opaque cursor from a previous page (`next_cursor`).
    """
    params: dict[str, Any] = {"q": query, "size": max(1, min(int(size or 25), 100))}
    if search_after:
        params["search_after"] = search_after
    response = requests.get(SEARCH_URL, params=params, headers={"accept": "application/json", "API-Key": key},
                            timeout=ENRICHMENT_TIMEOUT_SECONDS)
    if response.status_code >= 400:
        return {"source": "urlscan", "query": query, "error": short_http_error(response)}
    payload = response.json() if response.content else {}
    rows = payload.get("results", []) if isinstance(payload, dict) else []
    scans: list[dict[str, Any]] = []
    last_sort = None
    for row in rows if isinstance(rows, list) else []:
        if not isinstance(row, dict):
            continue
        page = row.get("page") if isinstance(row.get("page"), dict) else {}
        task = row.get("task") if isinstance(row.get("task"), dict) else {}
        uuid = row.get("_id") or task.get("uuid")
        scans.append({
            "uuid": uuid,
            "time": task.get("time"),
            "task_url": task.get("url"),
            "visibility": task.get("visibility"),
            "tags": task.get("tags") or None,
            "url": page.get("url"),
            "domain": page.get("domain"),
            "apex_domain": page.get("apexDomain"),
            "ip": page.get("ip"),
            "asn": page.get("asn"),
            "asn_name": page.get("asnname"),
            "country": page.get("country"),
            "server": page.get("server"),
            "status": page.get("status"),
            "title": page.get("title"),
            "mime_type": page.get("mimeType"),
            "tls_issuer": page.get("tlsIssuer"),
            "tls_age_days": page.get("tlsAgeDays"),
            "redirected": page.get("redirected"),
            "result_link": f"https://urlscan.io/result/{uuid}/" if uuid else None,
        })
        if isinstance(row.get("sort"), list):
            last_sort = ",".join(str(v) for v in row["sort"])
    total = payload.get("total") if isinstance(payload, dict) else None
    # urlscan's has_more is often false even when total > page size; a full
    # page with a larger total also means there is another page.
    has_more = bool(payload.get("has_more")) if isinstance(payload, dict) else False
    if not has_more and last_sort and len(scans) >= params["size"] and isinstance(total, int) and total > len(scans):
        has_more = True
    return {
        "source": "urlscan",
        "query": query,
        "total": total,
        "returned": len(scans),
        "has_more": has_more,
        "next_cursor": last_sort if has_more else None,
        "scans": scans,
    }


def run(target: str, key: str) -> dict[str, Any]:
    target_type, normalized = classify_target(target)
    raw_target = str(target or "").strip()
    if any(token in raw_target for token in ("*", " AND ", " OR ", ":", "(", ")")) and "://" not in raw_target:
        search_query = raw_target
    elif target_type == "ip":
        search_query = f"ip:{normalized}"
    elif target_type == "domain":
        search_query = f"domain:{normalized}"
    else:
        search_query = f'page.url:"{normalized}"'

    headers = {"accept": "application/json", "API-Key": key}
    max_results_raw = str(os.environ.get("URLSCAN_MAX_RESULTS", "50")).strip()
    try:
        max_results = max(1, min(100, int(max_results_raw)))
    except Exception:
        max_results = 50
    response = requests.get(
        "https://urlscan.io/api/v1/search/",
        params={"q": search_query, "size": max_results},
        headers=headers,
        timeout=ENRICHMENT_TIMEOUT_SECONDS,
    )
    if response.status_code >= 400:
        return {"source": "urlscan", "target_type": target_type, "error": short_http_error(response)}

    payload = response.json()
    results = payload.get("results", []) if isinstance(payload, dict) else []
    if not isinstance(results, list):
        results = []
    total = payload.get("total") if isinstance(payload, dict) else None

    # Note: the /search/ endpoint never includes a "verdicts" object (that only
    # exists on the full per-result JSON at /api/v1/result/{uuid}/), so score,
    # brands, and categories are not obtainable here without an extra API call
    # per row. We don't fetch those, so this listing carries no risk verdict.
    scans: list[dict[str, Any]] = []
    for row in results[:max_results]:
        if not isinstance(row, dict):
            continue
        page = row.get("page", {}) if isinstance(row.get("page"), dict) else {}
        task = row.get("task", {}) if isinstance(row.get("task"), dict) else {}
        scans.append({
            "time": task.get("time"),
            "country": page.get("country"),
            "ip": page.get("ip"),
            "domain": page.get("domain"),
            "url": page.get("url"),
            "uuid": row.get("_id"),
            "result_url": row.get("result"),
        })

    out: dict[str, Any] = {
        "source": "urlscan",
        "target_type": target_type,
        "query": search_query,
        "result_count": len(scans),
        "total_available": total,
        "max_results_used": max_results,
        "truncated": bool(isinstance(total, int) and total > len(scans)),
        "recent_scans": scans,
    }

    submit_on_miss = (
        str(os.environ.get("URLSCAN_SUBMIT_ON_MISS", "")).strip().lower() in {"1", "true", "yes"}
        and not passive_only_active()  # a scan makes urlscan.io visit the target
    )
    if not scans and submit_on_miss and target_type == "url":
        submit_resp = requests.post(
            "https://urlscan.io/api/v1/scan/",
            headers={**headers, "content-type": "application/json"},
            json={"url": normalized, "visibility": "unlisted"},
            timeout=ENRICHMENT_TIMEOUT_SECONDS,
        )
        if submit_resp.status_code < 400:
            submit_payload = submit_resp.json() if submit_resp.headers.get("content-type", "").startswith("application/json") else {}
            out["submitted_scan"] = True
            out["submitted_uuid"] = submit_payload.get("uuid")
            out["submitted_result"] = submit_payload.get("result")
        else:
            out["submitted_scan"] = False
            out["submit_error"] = short_http_error(submit_resp)

    return out


def summary(payload: dict[str, Any]) -> str:
    count = payload.get("result_count") or 0
    return f"urlscan results={count}"
