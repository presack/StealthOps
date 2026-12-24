"""Wayback Machine CDX enrichment adapter — historical archive analysis for domains."""

from __future__ import annotations

import hashlib
import os
import re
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
# The URL list on its own (service.wayback_urls, console `wb urls`): live 2026-12-23 it answered in
# 25-55 s for four big domains, so it is no longer part of every lookup and gets a minute here.
URL_LIST_TIMEOUT = (6, 60)
URL_LIST_DEADLINE = 75.0
URL_LIST_HINT = ("URL list not fetched in lookups (Wayback answers it in 25-60 s): console `wb urls <domain>`, "
                 "MCP wayback_urls")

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

# Retries for brief Wayback failures (503 "Temporarily Offline" HTML, 429, connection drops):
# the wait before retry 1, 2, ...  Domain lookups retry once, the per-URL tools twice.
_RETRY_DELAYS = (2.0, 5.0)
_RETRY_STATUS = frozenset({429, 502, 503, 504})

_REPLAY_BASE = "https://web.archive.org/web/"
_ARCHIVE_HOST = "web.archive.org"
_VERSIONS_TIMEOUT = (6, 30)
_VERSIONS_DEADLINE = 45.0
_VERSIONS_LIMIT_DEFAULT = 200
_VERSIONS_LIMIT_MAX = 1000
_SNAPSHOT_TIMEOUT = (10, 40)
_SNAPSHOT_DEADLINE = 60.0
_SNAPSHOT_MAX_REDIRECTS = 5
_TIMESTAMP_RE = re.compile(r"^\d{4,14}$")
_REPLAY_PATH_RE = re.compile(r"^/web/(\d{4,14})(?:[a-z]{2}_)?/(.+)$", re.S)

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
    # Every RequestException has a .response attribute (None for connection failures): only an
    # actual response goes to short_http_error (it reads .text, which an exception lacks).
    resp = getattr(exc, "response", None)
    return short_http_error(resp) if resp is not None else f"{type(exc).__name__}: {str(exc)[:200]}"


def _retryable(resp: requests.Response | None, exc: Exception | None) -> bool:
    """A brief Wayback failure worth one more try: connection drop, 429/5xx, or an HTML outage page
    from the CDX API.  A read timeout is not retried here (the call was already slow)."""
    if exc is not None:
        return isinstance(exc, requests.ConnectionError) and "timed out" not in str(exc).lower()
    if resp is None:
        return False
    if resp.status_code in _RETRY_STATUS:
        return True
    return "html" in str(resp.headers.get("content-type", "")).lower()


def _get_with_retry(url: str, retries: int = 1, **kwargs: Any) -> requests.Response:
    """requests.get plus up to `retries` retries after _RETRY_DELAYS on brief failures."""
    for attempt in range(retries + 1):
        try:
            resp = requests.get(url, **kwargs)
        except requests.RequestException as exc:
            if attempt < retries and _retryable(None, exc):
                time.sleep(_RETRY_DELAYS[min(attempt, len(_RETRY_DELAYS) - 1)])
                continue
            raise
        if attempt < retries and _retryable(resp, None):
            resp.close()
            time.sleep(_RETRY_DELAYS[min(attempt, len(_RETRY_DELAYS) - 1)])
            continue
        return resp
    raise RuntimeError("unreachable")  # pragma: no cover


def _fetch_timeline(domain: str) -> dict[str, Any]:
    """Monthly-collapsed snapshot history for the root domain."""
    try:
        resp = _get_with_retry(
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


def _read_url_rows(resp: requests.Response, limit: int, deadline: float | None = None) -> tuple[list[list[str]], str]:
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
        if time.monotonic() - started > (_URL_DEADLINE if deadline is None else deadline):
            return rows, "deadline"
    tail = buffer.decode("utf-8", "replace").strip().split(" ")
    if len(tail) >= 2 and tail[0] and len(rows) < limit:
        rows.append(tail)
    return rows, ""


def _fetch_urls(domain: str, limit: int | None = None, timeout: tuple[float, float] | None = None,
                deadline: float | None = None, proxies: dict[str, str] | None = None) -> dict[str, Any]:
    """Wildcard URL/subdomain discovery for the domain."""
    limit = limit or _url_limit()
    timeout = timeout or _URL_TIMEOUT
    deadline = _URL_DEADLINE if deadline is None else deadline
    extra: dict[str, Any] = {"proxies": proxies} if proxies else {}
    try:
        resp = _get_with_retry(
            _CDX_BASE,
            params={
                "url": domain,
                "fl": "original,timestamp,statuscode,mimetype",
                "matchType": "domain",
                "collapse": "urlkey",
                "limit": str(limit),
            },
            timeout=timeout,
            stream=True,
            **extra,
        )
    except requests.RequestException as exc:
        return {"url_discovery_error": _timeout_text(exc, timeout)}
    try:
        if "html" in str(resp.headers.get("content-type", "")).lower():
            return {"url_discovery_error": f"http {resp.status_code}: Wayback CDX answered with an HTML page "
                                           "(temporarily offline or overloaded; try again later)"}
        if resp.status_code >= 400:
            return {"url_discovery_error": short_http_error(resp)}
        try:
            url_data, stop = _read_url_rows(resp, limit, deadline)
        except requests.RequestException as exc:
            return {"url_discovery_error": _timeout_text(exc, timeout)}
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
        why = "2 MB read cap" if stop == "byte_cap" else f"{int(deadline)}s read deadline"
        out["url_discovery_error"] = f"partial: URL list cut at the {why} ({len(url_data)} rows kept)"
        out["partial"] = True
    return out


# ---------------------------------------------------------------------------
# Per-URL tools (service.wayback_versions / wayback_snapshot).  Both talk to the
# archive only: the archived site is never contacted.  `proxies` (Tor in strict
# mode) come from the caller; with proxies, environment proxy settings are ignored.
# ---------------------------------------------------------------------------

def _session(proxies: dict[str, str] | None) -> requests.Session:
    session = requests.Session()
    if proxies:
        session.trust_env = False
    return session


def clean_timestamp(value: Any) -> str | None:
    """YYYY[MM[DD[hh[mm[ss]]]]] digits from '2024', '2024-03-01', '20240301120000'; None if invalid."""
    digits = re.sub(r"[-:TZ ]", "", str(value or "").strip())
    return digits if _TIMESTAMP_RE.match(digits) else None


def _iso_ts(ts: str) -> str | None:
    ts = str(ts or "")
    if len(ts) < 8 or not ts[:8].isdigit():
        return None
    ts = (ts + "000000")[:14]
    return f"{ts[:4]}-{ts[4:6]}-{ts[6:8]}T{ts[8:10]}:{ts[10:12]}:{ts[12:14]}Z"


def _attempt(session: requests.Session, url: str, retries: int, transient: Any, **kwargs: Any,
             ) -> tuple[requests.Response, int]:
    """session.get with retries on brief failures; transient(resp) decides for answers.
    Returns (response, attempts made)."""
    for attempt in range(retries + 1):
        try:
            resp = session.get(url, **kwargs)
        except requests.RequestException as exc:
            if attempt < retries and _retryable(None, exc):
                time.sleep(_RETRY_DELAYS[min(attempt, len(_RETRY_DELAYS) - 1)])
                continue
            exc.attempts = attempt + 1  # type: ignore[attr-defined]
            raise
        if attempt < retries and transient(resp):
            resp.close()
            time.sleep(_RETRY_DELAYS[min(attempt, len(_RETRY_DELAYS) - 1)])
            continue
        return resp, attempt + 1
    raise RuntimeError("unreachable")  # pragma: no cover


def versions(url: str, from_: str | None = None, to: str | None = None, collapse: str = "digest",
             limit: int = _VERSIONS_LIMIT_DEFAULT, cursor: str | None = None,
             proxies: dict[str, str] | None = None) -> dict[str, Any]:
    """Archived captures of ONE URL (CDX exact match), oldest first.

    collapse: "digest" (drop back-to-back identical captures), "none", or "timestamp:N".
    cursor: the resume_key of the previous page.  The CDX `length` field is the size of the
    archived (compressed) WARC record, not of the page: reported as record_length."""
    limit = max(1, min(_VERSIONS_LIMIT_MAX, int(limit or _VERSIONS_LIMIT_DEFAULT)))
    params: dict[str, str] = {"url": url, "fl": "timestamp,statuscode,mimetype,digest,length,original",
                              "limit": str(limit), "showResumeKey": "true"}
    if collapse and collapse != "none":
        params["collapse"] = collapse
    if from_:
        params["from"] = from_
    if to:
        params["to"] = to
    if cursor:
        params["resumeKey"] = cursor
    session = _session(proxies)
    calls = 0
    try:
        try:
            resp, calls = _attempt(session, _CDX_BASE, 2, lambda r: _retryable(r, None), params=params,
                                   timeout=_VERSIONS_TIMEOUT, stream=True, proxies=proxies)
        except requests.RequestException as exc:
            return {"error": _timeout_text(exc, _VERSIONS_TIMEOUT), "transient": True,
                    "calls_made": getattr(exc, "attempts", 1)}
        try:
            if "html" in str(resp.headers.get("content-type", "")).lower():
                return {"error": f"http {resp.status_code}: Wayback CDX answered with an HTML page "
                                 "(temporarily offline or overloaded; try again later)",
                        "transient": True, "calls_made": calls}
            if resp.status_code >= 400:
                return {"error": short_http_error(resp), "transient": resp.status_code >= 500,
                        "calls_made": calls}
            lines, stop = _read_lines(resp, _VERSIONS_DEADLINE)
        except requests.RequestException as exc:
            return {"error": _timeout_text(exc, _VERSIONS_TIMEOUT), "transient": True, "calls_made": calls}
        finally:
            resp.close()
    finally:
        session.close()

    captures: list[dict[str, Any]] = []
    resume_key = None
    blank_seen = False
    for line in lines:
        if not line.strip():
            blank_seen = True
            continue
        parts = line.strip().split(" ")
        if blank_seen and len(parts) == 1:
            resume_key = parts[0]
            continue
        if len(parts) < 6 or not parts[0].isdigit():
            continue
        if len(captures) >= limit:
            continue  # the server enforces limit; keep reading for the blank line + resume key
        ts, status, mime, digest, length = parts[:5]
        original = " ".join(parts[5:])
        captures.append({
            "timestamp": ts,
            "archived_at": _iso_ts(ts),
            "status": None if status in ("-", "") else status,
            "mimetype": None if mime in ("-", "", "unk") else mime,
            "digest": None if digest in ("-", "") else digest,
            "record_length": int(length) if length.isdigit() else None,
            "original": original,
            "snapshot_url": f"{_REPLAY_BASE}{ts}/{original}",
        })
    out: dict[str, Any] = {"captures": captures, "calls_made": calls,
                           "resume_key": resume_key if captures else None}
    if len(captures) >= limit and not out["resume_key"]:
        out["possibly_truncated"] = True
    if stop:
        out["partial"] = True
        out["transient"] = True
        out["partial_error"] = (f"partial: capture list cut at the {int(_VERSIONS_DEADLINE)}s read deadline"
                                if stop == "deadline" else "partial: capture list cut at the 2 MB read cap")
    return out


def _read_lines(resp: requests.Response, deadline: float) -> tuple[list[str], str]:
    """Every line of a streamed text body, bounded by _URL_MAX_BYTES and a wall-clock deadline."""
    lines: list[str] = []
    buffer = b""
    read = 0
    started = time.monotonic()
    for chunk in resp.iter_content(chunk_size=16384):
        if not chunk:
            continue
        read += len(chunk)
        buffer += chunk
        *complete, buffer = buffer.split(b"\n")
        lines.extend(c.decode("utf-8", "replace") for c in complete)
        if read > _URL_MAX_BYTES:
            return lines, "byte_cap"
        if time.monotonic() - started > deadline:
            return lines, "deadline"
    if buffer:
        lines.append(buffer.decode("utf-8", "replace"))
    return lines, ""


def summarize_versions(captures: list[dict[str, Any]], collapsed: bool) -> dict[str, Any]:
    """Per-digest table (first/last capture, count) and the points where the content changed.

    With collapse=digest, back-to-back identical captures are hidden: a change happened after the
    previous listed capture's run and at or before the next listed capture (changed_by).  Without
    collapse, changed_after is the last capture with the old content: an exact bracket."""
    digests: dict[str, dict[str, Any]] = {}
    changes: list[dict[str, Any]] = []
    previous: dict[str, Any] | None = None
    for cap in captures:
        digest = cap.get("digest")
        if not digest:
            continue
        row = digests.setdefault(digest, {"digest": digest, "first_capture": cap["timestamp"],
                                          "last_capture": cap["timestamp"], "captures": 0,
                                          "statuses": [], "mimetype": cap.get("mimetype")})
        row["last_capture"] = cap["timestamp"]
        row["captures"] += 1
        if cap.get("status") and cap["status"] not in row["statuses"]:
            row["statuses"].append(cap["status"])
        if previous is not None and previous.get("digest") != digest:
            change = {"from_digest": previous["digest"], "to_digest": digest, "changed_by": cap["timestamp"],
                      "from_status": previous.get("status"), "to_status": cap.get("status")}
            if not collapsed:
                change["changed_after"] = previous["timestamp"]
            changes.append(change)
        previous = cap
    table = sorted(digests.values(), key=lambda r: r["first_capture"])
    for row in table:
        row["first_archived_at"] = _iso_ts(row["first_capture"])
        row["last_archived_at"] = _iso_ts(row["last_capture"])
    return {"distinct_digests": len(table), "digests": table, "changes": changes,
            "returned_to_earlier_content": [c["changed_by"] for i, c in enumerate(changes)
                                            if any(p["from_digest"] == c["to_digest"] for p in changes[:i])]}


_CHALLENGE_PHRASES = (
    ("please turn javascript on", "'Please turn JavaScript on' bot check"),
    ("checking your browser", "'Checking your browser' interstitial"),
    ("just a moment...", "'Just a moment...' interstitial"),
    ("enable javascript and cookies to continue", "'Enable JavaScript and cookies' interstitial"),
    ("attention required! | cloudflare", "Cloudflare 'Attention Required' page"),
    ("cf-browser-verification", "Cloudflare browser verification"),
    ("/cdn-cgi/challenge-platform/", "Cloudflare challenge script"),
    ("ddos-guard", "DDoS-Guard page"),
    ("sucuri website firewall", "Sucuri firewall page"),
    ("verifying you are human", "'Verifying you are human' check"),
    ("ddos protection by", "DDoS-protection interstitial"),
)
_CHALLENGE_SERVERS = ("cloudflare", "ddos-guard", "sucuri", "akamai", "stormwall", "qrator")


def challenge_signals(text: str, status: int | None = None, original_headers: dict[str, str] | None = None,
                      ) -> list[str]:
    """Why an archived capture looks like a bot check / WAF page instead of the site's content
    (judged from the page and the archived original headers; empty when nothing matched)."""
    head = (text or "")[:20000].lower()
    found = [label for phrase, label in _CHALLENGE_PHRASES if phrase in head]
    headers = {str(k).lower(): str(v).lower() for k, v in (original_headers or {}).items()}
    if headers.get("cf-mitigated") == "challenge":
        found.append("archived header cf-mitigated: challenge")
    server = headers.get("server", "")
    if status in (403, 429, 503) and any(name in server for name in _CHALLENGE_SERVERS):
        found.append(f"archived HTTP {status} from {server[:40]}")
    return found


def _replay_url(timestamp: str, url: str) -> str:
    return f"{_REPLAY_BASE}{timestamp}id_/{url}"


def _replay_parts(location: str) -> tuple[str, str] | None:
    """(timestamp, original URL) when location is a web.archive.org replay URL, else None."""
    parsed = urlparse(location)
    if (parsed.hostname or "").lower() != _ARCHIVE_HOST or parsed.scheme != "https":
        return None
    path = parsed.path + (f"?{parsed.query}" if parsed.query else "")
    m = _REPLAY_PATH_RE.match(path)
    return (m.group(1), m.group(2)) if m else None


def snapshot(url: str, timestamp: str, max_bytes: int, proxies: dict[str, str] | None = None) -> dict[str, Any]:
    """The archived body of `url` at (or nearest to) `timestamp`, as captured (`id_` replay: no
    archive toolbar, no rewritten links).  Redirects are followed only inside web.archive.org
    (the archive moving to the nearest capture, or a capture that was itself a redirect).
    Returns the raw body bytes under `body` for the caller to store; never interpreted here."""
    from urllib.parse import urljoin

    session = _session(proxies)
    calls = 0
    hops: list[dict[str, Any]] = []
    current = _replay_url(timestamp, url)

    def transient(resp: requests.Response) -> bool:
        return resp.status_code in _RETRY_STATUS and not resp.headers.get("memento-datetime")

    try:
        while True:
            try:
                resp, made = _attempt(session, current, 2, transient, timeout=_SNAPSHOT_TIMEOUT, stream=True,
                                      allow_redirects=False, proxies=proxies)
            except requests.RequestException as exc:
                calls += getattr(exc, "attempts", 1)
                return {"error": _timeout_text(exc, _SNAPSHOT_TIMEOUT).replace("Wayback CDX", "Wayback"),
                        "transient": True, "calls_made": calls, "redirects": hops}
            calls += made
            if resp.is_redirect or resp.status_code in (301, 302, 303, 307, 308):
                location = urljoin(current, resp.headers.get("location") or "")
                resp.close()
                parts = _replay_parts(location)
                if parts is None:
                    return {"error": "redirect_outside_archive", "location": location[:500],
                            "calls_made": calls, "redirects": hops}
                hops.append({"status": resp.status_code, "to_timestamp": parts[0], "to_url": parts[1][:500]})
                if len(hops) > _SNAPSHOT_MAX_REDIRECTS:
                    return {"error": "too_many_redirects", "calls_made": calls, "redirects": hops}
                current = _replay_url(parts[0], parts[1])
                continue
            break
        try:
            if transient(resp):
                return {"error": f"http {resp.status_code}: Wayback replay unavailable (try again later)",
                        "transient": True, "calls_made": calls, "redirects": hops}
            memento = resp.headers.get("memento-datetime")
            if resp.status_code == 404 and not memento:
                return {"error": "not_archived", "calls_made": calls, "redirects": hops}
            digest = hashlib.sha256()
            body = b""
            truncated = False
            started = time.monotonic()
            for chunk in resp.iter_content(chunk_size=65536):
                if not chunk:
                    continue
                if len(body) >= max_bytes:  # more data after the cap
                    truncated = True
                    break
                room = max_bytes - len(body)
                body += chunk[:room]
                if len(chunk) > room:
                    truncated = True
                    break
                if time.monotonic() - started > _SNAPSHOT_DEADLINE:
                    truncated = True
                    break
            digest.update(body)
            headers = resp.headers
            parts = _replay_parts(current) or (timestamp, url)
            orig = {k[len("x-archive-orig-"):]: ("[cookie value omitted]" if k.lower().endswith("set-cookie") else v)
                    for k, v in headers.items() if k.lower().startswith("x-archive-orig-")}
            return {
                "requested_timestamp": timestamp,
                "archived_timestamp": parts[0],
                "archived_at": _iso_ts(parts[0]),
                "memento_datetime": memento,
                "original_url": parts[1],
                "replay_url": current,
                "view_url": f"{_REPLAY_BASE}{parts[0]}/{parts[1]}",
                "status_code": resp.status_code,
                "content_type": headers.get("content-type", ""),
                "original_headers": orig,
                "redirects": hops,
                "body": body,
                "sha256": digest.hexdigest(),
                "size": len(body),
                "truncated": truncated,
                "calls_made": calls,
            }
        finally:
            resp.close()
    finally:
        session.close()


def url_list(domain: str, limit: int = _URL_LIMIT_DEFAULT, proxies: dict[str, str] | None = None) -> dict[str, Any]:
    """Archived URLs under a domain and its subdomains (CDX matchType=domain, one row per URL):
    url, first_seen, status, mimetype; subdomains and notable paths.  Slow (25-60 s live)."""
    rows = max(1, min(int(limit or _URL_LIMIT_DEFAULT), _URL_LIMIT_MAX))
    out = _fetch_urls(domain, rows, URL_LIST_TIMEOUT, URL_LIST_DEADLINE, proxies)
    out["calls_made"] = 1
    err = out.get("url_discovery_error")
    if err and not out.get("urls"):
        out["error"] = err
        out["transient"] = True
    elif err:
        out["partial"] = True
        out["transient"] = True
    return out


def run(target: str, key: str, urls: bool = False) -> dict[str, Any]:
    """Archive timeline (first / last capture, months, status profile).  urls=True also asks for the
    URL list with the lookup limits (35 s); lookups leave it to url_list (see URL_LIST_HINT)."""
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
        jobs = [(f_timeline, "timeline_error")]
        if urls:
            jobs.append((pool.submit(_fetch_urls, domain), "url_discovery_error"))
        else:
            out["url_list_note"] = URL_LIST_HINT
        wait([f for f, _k in jobs], timeout=_URL_DEADLINE + _URL_TIMEOUT[0] + _URL_TIMEOUT[1] + 5)
        for future, err_key in jobs:
            if not future.done():
                out[err_key] = "timed out (Wayback CDX is slow or degraded; try again later)"
                continue
            try:
                out.update(future.result())
            except Exception as exc:  # noqa: BLE001 - adapter must return a payload
                out[err_key] = str(exc)[:200]
    finally:
        pool.shutdown(wait=False, cancel_futures=True)

    if out.get("timeline_error") and (out.get("url_discovery_error") or not urls) and not out.get("urls"):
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
