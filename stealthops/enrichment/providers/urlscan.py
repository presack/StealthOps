"""urlscan.io enrichment adapter."""

from __future__ import annotations

import os
from typing import Any

import requests

from ._shared import ENRICHMENT_TIMEOUT_SECONDS, classify_target, passive_only_active, short_http_error, request_error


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
            # this row's search_after cursor: a caller that keeps only part of a page continues from here
            "sort": ",".join(str(v) for v in row["sort"]) if isinstance(row.get("sort"), list) else None,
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


# ---------------------------------------------------------------------------
# Stored scan results (v1.1.34).  Everything here reads urlscan.io's copy of
# an existing scan: the scanned site is never contacted.  Verified live
# 2026-12-05: /api/v1/result/<uuid>/ (JSON), /dom/<uuid>/ (rendered DOM,
# text/plain), /responses/<sha256>/ (stored response body).
# ---------------------------------------------------------------------------
RESULT_URL = "https://urlscan.io/api/v1/result/{}/"
DOM_URL = "https://urlscan.io/dom/{}/"
BODY_URL = "https://urlscan.io/responses/{}/"
RESULT_TIMEOUT = (6, 30)


def _fetch(url: str, key: str, max_bytes: int | None = None) -> tuple[Any, str | None]:
    try:
        r = requests.get(url, headers={"API-Key": key}, timeout=RESULT_TIMEOUT, stream=max_bytes is not None)
    except requests.RequestException as exc:
        return None, request_error("urlscan", exc)
    if r.status_code == 404:
        return None, "not_found"
    if r.status_code >= 400:
        return None, short_http_error(r)
    if max_bytes is None:
        try:
            return r.json(), None
        except ValueError:
            return None, "invalid_json"
    data = bytearray()
    for chunk in r.iter_content(65536):
        data.extend(chunk)
        if len(data) > max_bytes:
            r.close()
            return bytes(data[:max_bytes]), "truncated"
    return bytes(data), None


def dom(uuid: str, key: str, max_bytes: int = 2_000_000) -> tuple[bytes | None, str | None]:
    return _fetch(DOM_URL.format(uuid), key, max_bytes)


def response_body(sha256: str, key: str, max_bytes: int = 1_000_000) -> tuple[bytes | None, str | None]:
    return _fetch(BODY_URL.format(sha256), key, max_bytes)


def _d(value: Any) -> dict[str, Any]:
    return value if isinstance(value, dict) else {}


def _l(value: Any) -> list[Any]:
    return value if isinstance(value, list) else []


def result(uuid: str, key: str) -> dict[str, Any]:
    """Parsed scan result: page, verdicts, lists, requests, redirects, forms, links."""
    raw, error = _fetch(RESULT_URL.format(uuid), key)
    if error:
        if error == "not_found":
            error = "scan_not_found (wrong uuid, deleted, private to another team, or still processing)"
        return {"source": "urlscan", "uuid": uuid, "error": error}
    j = _d(raw)
    task, page, data, lists, verdicts = (_d(j.get(k)) for k in ("task", "page", "data", "lists", "verdicts"))
    overall = _d(verdicts.get("overall"))
    requests_out: list[dict[str, Any]] = []
    for rq in _l(data.get("requests")):
        req, resp = _d(_d(rq).get("request")), _d(_d(rq).get("response"))
        inner_req, inner_resp = _d(req.get("request")), _d(resp.get("response"))
        requests_out.append({k: v for k, v in {
            "url": inner_req.get("url"), "method": inner_req.get("method"), "type": req.get("type"),
            "status": inner_resp.get("status"), "mime": inner_resp.get("mimeType"),
            "ip": inner_resp.get("remoteIPAddress"), "asn": _d(resp.get("asn")).get("asn"),
            "size": resp.get("size"), "sha256": resp.get("hash"),
        }.items() if v not in (None, "")})
    first = _d(_l(data.get("requests"))[0]) if _l(data.get("requests")) else {}
    redirect_chain = [_d(_d(h).get("request")).get("url") for h in _l(first.get("requests"))]
    redirect_chain = [u for u in redirect_chain if u]
    certs = [{"subject": c.get("subjectName"), "issuer": c.get("issuer"), "valid_from": c.get("validFrom"),
              "valid_to": c.get("validTo")} for c in map(_d, _l(lists.get("certificates")))]
    return {
        "source": "urlscan", "uuid": uuid,
        "scan": {"time": task.get("time"), "submitted_url": task.get("url"), "visibility": task.get("visibility"),
                 "method": task.get("method"), "tags": task.get("tags") or [],
                 "report": task.get("reportURL") or f"https://urlscan.io/result/{uuid}/",
                 "screenshot": task.get("screenshotURL") or f"https://urlscan.io/screenshots/{uuid}.png"},
        "page": {k: page.get(k) for k in ("url", "domain", "apexDomain", "ip", "asn", "asnname", "country", "server",
                                          "status", "title", "mimeType", "domainAgeDays", "apexDomainAgeDays",
                                          "tlsIssuer", "tlsValidDays", "tlsAgeDays") if page.get(k) not in (None, "")},
        "verdict": {"score": overall.get("score"), "malicious": overall.get("malicious"),
                    "categories": overall.get("categories") or [], "brands": overall.get("brands") or [],
                    "tags": overall.get("tags") or [],
                    "engines_malicious": _d(verdicts.get("engines")).get("maliciousTotal"),
                    "community_malicious": _d(verdicts.get("community")).get("votesMalicious")},
        "redirect_chain": redirect_chain,
        "domains": _l(lists.get("domains")), "ips": _l(lists.get("ips")), "link_domains": _l(lists.get("linkDomains")),
        "urls": _l(lists.get("urls")), "asns": _l(lists.get("asns")), "certificates": certs,
        "resource_hashes": len(_l(lists.get("hashes"))),
        "hashes": [str(h) for h in _l(lists.get("hashes")) if h],
        "requests": requests_out,
        "links": [{"href": _d(x).get("href"), "text": str(_d(x).get("text") or "")[:120]} for x in _l(data.get("links"))],
        "form_inputs": {"names": _l(data.get("inputNames"))[:50], "types": _l(data.get("inputTypes"))[:50]},
        "console": [str(_d(_d(c).get("message")).get("text") or "")[:300] for c in _l(data.get("console"))][:20],
        "technologies": [_d(a).get("app") for a in _l(_d(_d(_d(j.get("meta")).get("processors")).get("wappa")).get("data"))
                         if _d(a).get("app")],
    }
