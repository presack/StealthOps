"""Wayback Machine CDX enrichment adapter — historical archive analysis for domains."""

from __future__ import annotations

import os
import time
from concurrent.futures import ThreadPoolExecutor, wait
from typing import Any
from urllib.parse import urlparse

import requests

from ._shared import classify_target, short_http_error

_CDX_BASE = "https://web.archive.org/cdx/search/cdx"

# The monthly-collapsed timeline query is an exact-URL lookup: 4-15s normally.
_TIMELINE_TIMEOUT = (6, 20)

# The wildcard (matchType=domain) URL query is the slow one. In Dec 2026 it routinely
# hung past 45s for large domains while the timeline query still answered, so it gets
# its own (connect, read) timeout plus a wall-clock deadline for the streamed body
# (a read timeout is per recv, so a trickling server could otherwise run far past it).
_URL_TIMEOUT = (6, 25)
_URL_DEADLINE = 35.0

# Rows asked for (CDX `limit`). WAYBACK_URL_LIMIT overrides, clamped to [1, _URL_LIMIT_MAX].
_URL_LIMIT_DEFAULT = 200
_URL_LIMIT_MAX = 1000

# Hard stop on bytes read from the URL query, whatever the row limit says.
_URL_MAX_BYTES = 2 * 1024 * 1024

# Long archived URLs (query strings, tracking params) are cut for display/storage.
_URL_MAX_CHARS = 300

# Monthly-collapsed timeline cap.  500 = ~41 years of monthly entries.
_SNAPSHOT_LIMIT = 500

_NOTABLE_PATH_CAP = 20

# Path segments that warrant highlighting (admin panels, login pages, etc.)
_NOTABLE_SEGMENTS = frozenset({
    "admin", "administrator", "login", "signin", "signup", "register",
    "panel", "dashboard", "api", "upload", "download", "shell", "phpmyadmin",
    "wp-admin", "wp-login", "wp-content", "install", "setup", "config",
    "console", "cpanel", "webmail", "manage", "management", "portal",
    "backend", "cms", "db", "database", "sql", "xmlrpc",
})


def _url_limit() -> int:
    raw = os.environ.get("WAYBACK_URL_LIMIT", "").strip()
    try:
        value = int(raw) if raw else _URL_LIMIT_DEFAULT
    except ValueError:
        value = _URL_LIMIT_DEFAULT
    return max(1, min(_URL_LIMIT_MAX, value))


def _cdx_date(ts: str) -> str:
    ts = str(ts or "")
    return f"{ts[:4]}-{ts[4:6]}-{ts[6:8]}" if len(ts) >= 8 and ts[:8].isdigit() else ""


def _timeout_text(exc: Exception, timeout: Any) -> str:
    read = timeout[1] if isinstance(timeout, tuple) else timeout
    if isinstance(exc, requests.Timeout) or "timed out" in str(exc).lower():
        return f"timed out after {read}s (Wayback CDX is slow or degraded; try again later)"
    return short_http_error(exc) if hasattr(exc, "response") else str(exc)[:200]


def _fetch_timeline(domain: str) -> dict[str, Any]:
    """Monthly-collapsed snapshot history for the root domain."""
    try:
        resp = requests.get(
            _CDX_BASE,
            params={
                "url": domain,
                "output": "json",
                "fl": "timestamp,statuscode",
                "collapse": "timestamp:6",
                "limit": str(_SNAPSHOT_LIMIT),
            },
            timeout=_TIMELINE_TIMEOUT,
        )
    except requests.RequestException as exc:
        return {"timeline_error": _timeout_text(exc, _TIMELINE_TIMEOUT)}
    if "html" in str(resp.headers.get("content-type", "")).lower():
        return {"timeline_error": f"http {resp.status_code}: Wayback CDX answered with an HTML page "
                                  "(temporarily offline or overloaded; try again later)"}
    if resp.status_code >= 400:
        return {"timeline_error": short_http_error(resp)}

    try:
        rows = resp.json()
    except ValueError:
        return {"timeline_error": "non-JSON answer from Wayback CDX (service may be offline)"}
    if not isinstance(rows, list) or len(rows) <= 1:
        return {"archive_months": 0}

    data = rows[1:]
    status_counts: dict[str, int] = {}
    for row in data:
        code = str(row[1]) if len(row) > 1 else "?"
        status_counts[code] = status_counts.get(code, 0) + 1

    return {
        "first_seen": _cdx_date(data[0][0]),
        "last_seen": _cdx_date(data[-1][0]),
        "archive_months": len(data),
        "status_codes": status_counts,
    }


def _read_url_rows(resp: requests.Response, limit: int) -> tuple[list[list[str]], str]:
    """Stream space-separated CDX lines; stop at the row limit, byte cap or deadline.

    Text output (not JSON) so a cut-off body still parses line by line.
    Returns (rows, stop_reason) with stop_reason "" when the body ended normally.
    """
    rows: list[list[str]] = []
    read = 0
    started = time.monotonic()
    buffer = b""
    for chunk in resp.iter_content(chunk_size=16384):
        if not chunk:
            continue
        buffer += chunk
        *complete, buffer = buffer.split(b"\n")
        for line in complete:
            read += len(line) + 1
            if read > _URL_MAX_BYTES:
                return rows, "byte_cap"
            parts = line.decode("utf-8", "replace").strip().split(" ")
            if len(parts) >= 2 and parts[0]:
                rows.append(parts)
                if len(rows) >= limit:
                    return rows, ""
        if len(buffer) > _URL_MAX_BYTES:  # one endless line
            return rows, "byte_cap"
        if time.monotonic() - started > _URL_DEADLINE:
            return rows, "deadline"
    tail = buffer.decode("utf-8", "replace").strip().split(" ")
    if len(tail) >= 2 and tail[0] and len(rows) < limit:
        rows.append(tail)
    return rows, ""


def _fetch_urls(domain: str) -> dict[str, Any]:
    """Wildcard URL/subdomain discovery for the domain."""
    limit = _url_limit()
    try:
        resp = requests.get(
            _CDX_BASE,
            params={
                "url": domain,
                "fl": "original,timestamp,statuscode,mimetype",
                "matchType": "domain",
                "collapse": "urlkey",
                "limit": str(limit),
            },
            timeout=_URL_TIMEOUT,
            stream=True,
        )
    except requests.RequestException as exc:
        return {"url_discovery_error": _timeout_text(exc, _URL_TIMEOUT)}
    try:
        if "html" in str(resp.headers.get("content-type", "")).lower():
            return {"url_discovery_error": f"http {resp.status_code}: Wayback CDX answered with an HTML page "
                                           "(temporarily offline or overloaded; try again later)"}
        if resp.status_code >= 400:
            return {"url_discovery_error": short_http_error(resp)}
        try:
            url_data, stop = _read_url_rows(resp, limit)
        except requests.RequestException as exc:
            return {"url_discovery_error": _timeout_text(exc, _URL_TIMEOUT)}
    finally:
        resp.close()

    if not url_data:
        out: dict[str, Any] = {"unique_urls": 0, "urls": [], "subdomains": [], "notable_paths": []}
        if stop:
            out["url_discovery_error"] = "partial: no rows before the Wayback read limit"
        return out

    subdomains: set[str] = set()
    notable_paths: list[str] = []
    urls: list[dict[str, Any]] = []

    for row in url_data:
        raw_url = row[0]
        shown = raw_url if len(raw_url) <= _URL_MAX_CHARS else raw_url[: _URL_MAX_CHARS - 1] + "…"
        entry: dict[str, Any] = {"url": shown, "first_seen": _cdx_date(row[1] if len(row) > 1 else "")}
        if len(row) > 2 and row[2] not in ("", "-"):
            entry["status"] = row[2]
        if len(row) > 3 and row[3] not in ("", "-", "unk"):
            entry["mimetype"] = row[3]
        urls.append(entry)
        try:
            parsed = urlparse(raw_url if "://" in raw_url else f"http://{raw_url}")
            host = (parsed.hostname or "").lower()
            if host.endswith(f".{domain}"):
                sub = host[: -(len(domain) + 1)]
                if sub:
                    subdomains.add(sub)
            path_parts = {p.lower() for p in (parsed.path or "").strip("/").split("/")}
            if path_parts & _NOTABLE_SEGMENTS and len(notable_paths) < _NOTABLE_PATH_CAP:
                notable_paths.append(shown)
        except Exception:
            continue

    sorted_subs = sorted(subdomains)
    notable_subdomains = [
        sub for sub in sorted_subs
        if any(seg in _NOTABLE_SEGMENTS for seg in sub.split("."))
    ]

    out = {
        "unique_urls": len(url_data),
        "url_cap_hit": len(url_data) >= limit or bool(stop),
        "urls": urls,
        "subdomains": sorted_subs,
        "notable_subdomains": notable_subdomains,
        "notable_paths": notable_paths,
    }
    if stop:
        why = "2 MB read cap" if stop == "byte_cap" else f"{int(_URL_DEADLINE)}s read deadline"
        out["url_discovery_error"] = f"partial: URL list cut at the {why} ({len(url_data)} rows kept)"
        out["partial"] = True
    return out


def run(target: str, key: str) -> dict[str, Any]:
    target_type, normalized = classify_target(target)
    if target_type not in ("domain", "url"):
        return {
            "source": "wayback",
            "target_type": target_type,
            "error": "unsupported_target_type",
        }

    if target_type == "url":
        parsed = urlparse(normalized)
        domain = (parsed.hostname or normalized).lower()
    else:
        domain = normalized

    out: dict[str, Any] = {"source": "wayback", "target_type": target_type, "domain": domain}

    # Both CDX calls in parallel: total wall time = the slower one, not the sum.
    # Each call bounds itself (timeouts + deadline); the wait() below is a backstop
    # that never raises, so one hung call can't fail the whole provider.
    pool = ThreadPoolExecutor(max_workers=2)
    try:
        f_timeline = pool.submit(_fetch_timeline, domain)
        f_urls = pool.submit(_fetch_urls, domain)
        wait([f_timeline, f_urls], timeout=_URL_DEADLINE + _URL_TIMEOUT[0] + _URL_TIMEOUT[1] + 5)
        for future, err_key in ((f_timeline, "timeline_error"), (f_urls, "url_discovery_error")):
            if not future.done():
                out[err_key] = "timed out (Wayback CDX is slow or degraded; try again later)"
                continue
            try:
                out.update(future.result())
            except Exception as exc:  # noqa: BLE001 - adapter must return a payload
                out[err_key] = str(exc)[:200]
    finally:
        pool.shutdown(wait=False, cancel_futures=True)

    if out.get("timeline_error") and out.get("url_discovery_error") and not out.get("urls"):
        out["error"] = "wayback_unavailable"
    elif out.get("timeline_error") or out.get("url_discovery_error"):
        out["partial"] = True
    if out.get("partial") or out.get("error"):
        # Free to retry and CDX failures are usually brief: the manager doesn't
        # cache a transient payload, so the next query tries again.
        out["transient"] = True
    return out


def summary(payload: dict[str, Any]) -> str:
    if payload.get("error") and payload.get("error") != "wayback_unavailable":
        return f"wayback {payload['error']}"

    first = payload.get("first_seen") or "-"
    last = payload.get("last_seen") or "-"
    months = payload.get("archive_months")
    months_str = f" | {months} archive months" if months is not None else ""

    urls = payload.get("unique_urls")
    cap = "+" if payload.get("url_cap_hit") else ""
    urls_str = f" | {urls}{cap} unique URLs" if urls is not None else ""
    if urls is None and payload.get("url_discovery_error"):
        urls_str = " | URL discovery failed"

    subs = payload.get("subdomains") or []
    subs_str = f" | {len(subs)} subdomain{'s' if len(subs) != 1 else ''}" if subs else ""
    notable_subs = payload.get("notable_subdomains") or []
    notable_subs_str = f" | {len(notable_subs)} notable subdomain{'s' if len(notable_subs) != 1 else ''}" if notable_subs else ""

    if first == "-" and last == "-":
        if payload.get("archive_months") == 0:
            return f"Never archived{urls_str}{subs_str}{notable_subs_str}"
        note = str(payload.get("timeline_error", "timeline unavailable"))
        return f"wayback timeline_error ({note[:60]}){urls_str}{subs_str}{notable_subs_str}"

    return f"First archived: {first} | Last: {last}{months_str}{urls_str}{subs_str}{notable_subs_str}"
