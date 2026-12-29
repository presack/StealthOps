"""DNSDB enrichment adapter."""

from __future__ import annotations

import json
import os
import re
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from typing import Any
from urllib.parse import quote

import requests

from ._shared import ENRICHMENT_TIMEOUT_SECONDS, classify_target, extract_domain_from_url, short_http_error, request_error


LOW_VALUE_RRTYPES = ("SOA", "HINFO")  # SOA serial churn, RFC 8482 HINFO answers
# HTTPS/SVCB records carry a rotating ECH key (Cloudflare publishes a new one every few hours), so
# every rotation is a new rrset: folded into one row per name and type (`versions`).
ROTATING_RRTYPES = ("HTTPS", "SVCB")
_ECH_RE = re.compile(r'ech="?[A-Za-z0-9+/=_-]+"?')
NAME_FETCH_MIN = 1000  # DNSDB bills per query, not per row: ask for plenty so SOA can't crowd rows out
MAX_QUERY_LIMIT = 10000
SCOPES = ("both", "name", "subdomains")


RETRY_TIMEOUT = (8, 30)  # one retry of a timed-out query, with a longer read timeout


def run(target: str, key: str, scope: str = "both", limit: int | None = None,
        rrtypes: list[str] | tuple[str, ...] | None = None, subdomain_limit: int | None = None) -> dict[str, Any]:
    """Passive DNS for an IP (names pointing at it) or a domain.

    Domain: scope "name" = the exact name's rrsets, "subdomains" = names under it with their
    A/AAAA/CNAME history, "both" (default).  limit = rrsets kept for the exact name (default
    DNSDB_RRSET_LIMIT, 25).  SOA/HINFO rows are dropped and counted in `dropped_rrtypes`; the query
    asks for far more rows than `limit` (one query either way) so they don't eat the limit.
    rrtypes = typed queries (one per type) instead of ANY.  `calls_made` = HTTP queries sent."""
    calls: list[int] = []
    out = _run(target, key, scope, limit, rrtypes, calls, subdomain_limit)
    out["calls_made"] = max(1, len(calls))
    return out


def _run(target: str, key: str, scope: str, limit: int | None, rrtypes: Any, calls: list[int],
         subdomain_limit: int | None = None) -> dict[str, Any]:
    target_type, normalized = classify_target(target)
    rr_limit = (max(1, min(int(limit), MAX_QUERY_LIMIT)) if limit else _limit("DNSDB_RRSET_LIMIT", 25))
    sub_limit = (max(1, min(int(subdomain_limit), MAX_QUERY_LIMIT)) if subdomain_limit
                 else _limit("DNSDB_SUBDOMAIN_LIMIT", 60))
    scope = scope if scope in SCOPES else "both"
    types = [t for t in dict.fromkeys(str(t).strip().upper() for t in (rrtypes or ())) if t.isalnum()]

    if target_type == "ip":
        rows, error, api_mode = _lookup("rdata", "ip", normalized, key, limit=sub_limit, calls=calls)
        out: dict[str, Any] = {
            "source": "dnsdb",
            "target_type": target_type,
            "ip": normalized,
            "api_mode": api_mode,
        }
        if error:
            out["error"] = error
            return out
        rrnames = _extract_rrnames(rows)
        out["rrname_count"] = len(rrnames)
        out["rrnames"] = rrnames[:60]
        out["rdata_records"] = [_row_preview(row) for row in rows[:40] if isinstance(row, dict)]
        return out

    domain = normalized if target_type == "domain" else extract_domain_from_url(normalized)
    if not domain:
        return {"source": "dnsdb", "target_type": target_type, "error": "unable_to_extract_domain"}

    _, api_mode = _root_config()
    out = {
        "source": "dnsdb",
        "target_type": target_type,
        "domain": domain,
        "api_mode": api_mode,
        "scope": scope,
    }
    if types:
        out["rrtype_filter"] = types
    wildcard_rows: list[dict[str, Any]] = []
    record_rows: list[dict[str, Any]] = []
    sub_error = ""
    record_errors: dict[str, str] = {}
    sub_hit = False
    with ThreadPoolExecutor(max_workers=2) as pool:
        apex_future = pool.submit(_name_rrsets, domain, key, rr_limit, types, calls) if scope != "subdomains" else None
        if scope != "name":
            if api_mode == "v2":
                # Flex regex excludes the apex itself; the "*.domain" wildcard matches the
                # apex too, whose rrsets sort first and exhaust the limit.
                wildcard_rows, sub_error = _flex_subdomains(domain, key, limit=sub_limit, calls=calls)
                record_rows, record_errors, typed_hit = _subdomain_records(
                    domain, key, limit=sub_limit, calls=calls,
                    rrtypes=tuple(t for t in types if t not in LOW_VALUE_RRTYPES) or ("A", "AAAA", "CNAME"))
                sub_hit = typed_hit or len(wildcard_rows) >= sub_limit
            else:
                wildcard_rows, sub_error, _ = _lookup("rrset", "name", f"*.{domain}", key, limit=sub_limit, calls=calls)
                sub_hit = len(wildcard_rows) >= sub_limit
        apex = apex_future.result() if apex_future else None

    if apex is not None:
        apex_rows, apex_error, dropped, fetched, fetch_limit, extra = apex
        if apex_error:
            out["error"] = apex_error
            return out
        if extra.get("failed_types"):
            out["rrsets_error"] = "partial: " + "; ".join(f"{t} query failed ({e})"
                                                           for t, e in extra["failed_types"].items())
        kept = apex_rows[:rr_limit]
        out.update(_extract_record_sets(kept))
        out["rrset_count"] = len(kept)
        out["rrset_limit"] = rr_limit
        if dropped:
            out["dropped_rrtypes"] = dropped
        folded = {str(r.get("rrtype") or "").upper(): r["_versions"] for r in apex_rows if r.get("_versions")}
        if folded:
            out["folded_rrtypes"] = folded
            out["folded_note"] = ("HTTPS/SVCB rrsets differ only by a rotating ECH key: one row per name, "
                                  "first/last seen over all versions")
        if len(apex_rows) > rr_limit:
            out["rrsets_not_returned"] = len(apex_rows) - rr_limit
            out["rrset_limit_hit"] = True
        if types and extra.get("full_types"):
            out["typed_limit_hit"] = {"types": extra["full_types"], "limit": fetch_limit}
        elif not types and fetched >= fetch_limit:
            out["fetch_limit_hit"] = fetch_limit  # DNSDB had more rows than one query returns
        rrtypes_seen = sorted({str(row.get("rrtype") or row.get("type") or "").strip().upper() for row in kept if isinstance(row, dict)})
        if rrtypes_seen:
            out["rrtypes"] = rrtypes_seen
        out["rrsets"] = [_row_preview(row) for row in kept if isinstance(row, dict)]

    subdomains = _extract_subdomains(wildcard_rows, domain)
    for name in _extract_subdomains(record_rows, domain):
        if name not in subdomains:
            subdomains.append(name)
    if subdomains:
        out["subdomain_count"] = len(subdomains)
        out["subdomains"] = subdomains[:sub_limit]
    if record_rows:
        # v2: A/AAAA/CNAME history per subdomain (rrname, then most recent first)
        out["subdomain_rrset_count"] = len(record_rows)
        out["subdomain_rrsets"] = [_row_preview(row) for row in record_rows]
    elif any(isinstance(row, dict) and row.get("rdata") for row in wildcard_rows):
        out["subdomain_rrset_count"] = len(wildcard_rows)
        out["subdomain_rrsets"] = [_row_preview(row) for row in wildcard_rows[:40] if isinstance(row, dict)]
    if scope != "name":
        out["subdomain_limit"] = sub_limit
        if sub_hit:
            out["subdomain_limit_hit"] = True
    if sub_error:
        out["subdomain_error"] = sub_error
    if record_errors:
        # a key ending in _error: the service lifts it into a top-level warning
        out["subdomain_records_error"] = "partial: " + "; ".join(
            f"subdomain query {t} {e}" for t, e in sorted(record_errors.items()))
    return out


def summary(payload: dict[str, Any]) -> str:
    if str(payload.get("target_type")) == "ip":
        ip = payload.get("ip") or "-"
        count = payload.get("rrname_count") or 0
        return f"dnsdb ip={ip} rrnames={count}"
    domain = payload.get("domain") or "-"
    sub_count = payload.get("subdomain_count") or 0
    return f"dnsdb domain={domain} subdomains={sub_count}"


def _limit(name: str, default: int, minimum: int = 1, maximum: int = 500) -> int:
    raw = str(os.environ.get(name, "")).strip()
    if not raw:
        return default
    try:
        value = int(raw)
    except Exception:
        return default
    return max(minimum, min(maximum, value))


def _timestamp(value: object) -> str | None:
    try:
        ts = int(value)
        return datetime.fromtimestamp(ts, tz=timezone.utc).strftime("%Y-%m-%d %H:%M:%SZ")
    except Exception:
        text = str(value or "").strip()
        return text or None


def _root_config() -> tuple[str, str]:
    raw = (
        str(os.environ.get("DNSDB_API_ROOT", "")).strip()
        or str(os.environ.get("DNSDB_BASE_URL", "")).strip()
        or "https://api.dnsdb.info/dnsdb/v2"
    )
    raw = raw.rstrip("/")
    if "://" not in raw:
        raw = "https://" + raw
    lower = raw.lower()
    if "/dnsdb/v2" in lower:
        idx = lower.index("/dnsdb/v2") + len("/dnsdb/v2")
        return raw[:idx], "v2"
    if lower.endswith("/lookup_api"):
        return raw[: -len("/lookup_api")], "legacy"
    # A bare host (e.g. an FSI endpoint like https://fsi-NNNN.dnsdb.info) defaults
    # to APIv2; the legacy /lookup path is only used when explicitly requested.
    if str(os.environ.get("DNSDB_API_VERSION", "")).strip().lower() in ("legacy", "v1", "1"):
        return raw, "legacy"
    return raw + "/dnsdb/v2", "v2"


def _lookup_url(section: str, mode_key: str, value: str) -> tuple[str, str]:
    root, api_mode = _root_config()
    safe_value = quote(str(value or "").strip(), safe="*._:-/")
    url = f"{root.rstrip('/')}/lookup/{section}/{mode_key}/{safe_value}/ANY"
    return url, api_mode


def _parse_response(response: requests.Response) -> tuple[list[dict[str, Any]], str]:
    body = str(response.text or "").strip()
    if not body:
        return [], ""
    try:
        payload = json.loads(body)
        if isinstance(payload, list):
            return [row for row in payload if isinstance(row, dict)], ""
        if isinstance(payload, dict) and ("cond" in payload or "obj" in payload):
            pass  # single-line SAF body — handled by the line parser below
        elif isinstance(payload, dict):
            if isinstance(payload.get("results"), list):
                return [row for row in payload.get("results", []) if isinstance(row, dict)], ""
            return [payload], ""
    except Exception:
        pass

    rows: list[dict[str, Any]] = []
    for line in body.splitlines():
        text = line.strip()
        if not text:
            continue
        try:
            item = json.loads(text)
        except Exception:
            return [], "unexpected_non_json_response"
        if not isinstance(item, dict):
            continue
        # APIv2 Streaming Application Format: {"obj": {...}} rows framed by
        # {"cond": "begin" | "ongoing" | "succeeded" | "limited" | "failed"} lines.
        if "cond" in item and "obj" not in item:
            if str(item.get("cond")).lower() == "failed" and not rows:
                return [], f"dnsdb_failed: {item.get('msg') or 'unknown'}"
            continue
        obj = item.get("obj")
        rows.append(obj if isinstance(obj, dict) else item)
    return rows, ""


def _name_rrsets(domain: str, key: str, limit: int, types: list[str],
                 calls: list[int]) -> tuple[list[dict[str, Any]], str, dict[str, int], int, int, dict[str, Any]]:
    """Exact-name rrsets without SOA/HINFO: (rows, error, dropped counts, rows fetched, fetch limit, extra).

    ANY with a generous limit (one query); typed queries (one each, in parallel) when types are given.
    extra: `failed_types` {type: error} when some typed queries failed and others answered (the error is
    then empty: the answer is partial), `full_types` = types whose query returned its maximum."""
    fetch_limit = min(MAX_QUERY_LIMIT, max(NAME_FETCH_MIN, limit * 4))
    wanted = [t for t in types if t not in LOW_VALUE_RRTYPES]
    error = ""
    extra: dict[str, Any] = {}
    if types:
        if not wanted:
            return [], "", {}, 0, fetch_limit, extra
        per_type = min(MAX_QUERY_LIMIT, max(limit, 1))
        with ThreadPoolExecutor(max_workers=min(4, len(wanted))) as pool:
            batches = list(pool.map(lambda t: _lookup("rrset", "name", domain, key, limit=per_type, calls=calls,
                                                      rrtype=t), wanted))
        rows = [row for batch in batches for row in batch[0]]
        failed = {t: b[1] for t, b in zip(wanted, batches) if b[1]}
        if failed and len(failed) == len(wanted):
            error = next(iter(failed.values()))   # every query failed: a failure, not an empty answer
        elif failed:
            extra["failed_types"] = failed
        full = [t for t, b in zip(wanted, batches) if len(b[0]) >= per_type]
        if full:
            extra["full_types"] = full
        fetched, fetch_limit = max((len(b[0]) for b in batches), default=0), per_type
    else:
        rows, error, _ = _lookup("rrset", "name", domain, key, limit=fetch_limit, calls=calls)
        if not error and len(rows) >= fetch_limit and fetch_limit < MAX_QUERY_LIMIT:
            # Full answer: SOA churn can run to thousands of rrsets.  Once more at the maximum
            # (one more query) so older NS/MX/TXT rows past the first page aren't silently lost.
            more, more_error, _ = _lookup("rrset", "name", domain, key, limit=MAX_QUERY_LIMIT, calls=calls)
            if not more_error:
                rows, fetch_limit = more, MAX_QUERY_LIMIT
        fetched = len(rows)
    dropped: dict[str, int] = {}
    kept: list[dict[str, Any]] = []
    for row in rows:
        rtype = str(row.get("rrtype") or row.get("type") or "").strip().upper()
        if rtype in LOW_VALUE_RRTYPES:
            dropped[rtype] = dropped.get(rtype, 0) + 1
        else:
            kept.append(row)
    kept = _fold_rotating(kept)
    kept.sort(key=lambda r: -_int(r.get("time_last")))
    return kept, error, dropped, fetched, fetch_limit, extra


def _fold_rotating(rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """One row per (name, HTTPS/SVCB): newest rdata with the ECH key masked, first/last seen over
    all versions, summed count, `_versions` = rrsets folded.  Other rows unchanged."""
    out: list[dict[str, Any]] = []
    groups: dict[tuple[str, str], list[dict[str, Any]]] = {}
    for row in rows:
        rtype = str(row.get("rrtype") or row.get("type") or "").strip().upper()
        if rtype in ROTATING_RRTYPES:
            groups.setdefault((str(row.get("rrname") or "").lower(), rtype), []).append(row)
        else:
            out.append(row)
    for batch in groups.values():
        if len(batch) == 1:
            out.append(batch[0])
            continue
        newest = max(batch, key=lambda r: _int(r.get("time_last")))
        rdata = newest.get("rdata", [])
        rdata = rdata if isinstance(rdata, list) else [rdata]
        firsts = [_int(r.get("time_first")) for r in batch if _int(r.get("time_first"))]
        folded = dict(newest)
        folded.update(rdata=[_ECH_RE.sub("ech=<rotating key>", str(v)) for v in rdata],
                      count=sum(_int(r.get("count")) for r in batch),
                      time_first=min(firsts) if firsts else newest.get("time_first"),
                      time_last=max(_int(r.get("time_last")) for r in batch), _versions=len(batch))
        out.append(folded)
    return out


def _int(value: Any) -> int:
    try:
        return int(value or 0)
    except Exception:
        return 0


def _lookup(section: str, mode_key: str, value: str, api_key: str, limit: int, calls: list[int] | None = None,
            rrtype: str = "ANY") -> tuple[list[dict[str, Any]], str, str]:
    url, api_mode = _lookup_url(section, mode_key, value)
    if rrtype != "ANY":
        url = url[: -len("/ANY")] + f"/{rrtype}"
    if calls is not None:
        calls.append(1)
    try:
        response = requests.get(
            url,
            headers={
                "accept": "application/x-ndjson, application/json;q=0.9",
                "X-API-Key": api_key,
            },
            params={"limit": limit},
            timeout=ENRICHMENT_TIMEOUT_SECONDS,
        )
    except requests.RequestException as exc:
        return [], str(exc), api_mode
    if response.status_code >= 400:
        return [], short_http_error(response), api_mode
    rows, parse_error = _parse_response(response)
    return rows, parse_error, api_mode


def _get_rows(url: str, api_key: str, limit: int, calls: list[int] | None) -> tuple[list[dict[str, Any]], str]:
    """One NDJSON query; a timeout is retried once with a longer read timeout (both counted)."""
    for attempt, timeout in enumerate((ENRICHMENT_TIMEOUT_SECONDS, RETRY_TIMEOUT)):
        if calls is not None:
            calls.append(1)
        try:
            response = requests.get(
                url,
                headers={"accept": "application/x-ndjson", "X-API-Key": api_key},
                params={"limit": limit},
                timeout=timeout,
            )
        except requests.RequestException as exc:
            # A read timeout while the body downloads arrives as ConnectionError, not Timeout.
            timed_out = isinstance(exc, requests.Timeout) or "timed out" in str(exc).lower()
            if timed_out and attempt == 0:
                continue
            if timed_out:
                return [], f"timed out (after one retry): {str(exc)[:160]}"
            return [], str(exc)
        if response.status_code >= 400:
            return [], short_http_error(response)
        return _parse_response(response)
    return [], "timed out"


def _flex_subdomains(domain: str, api_key: str, limit: int,
                     calls: list[int] | None = None) -> tuple[list[dict[str, Any]], str]:
    root, _ = _root_config()
    pattern = r"\." + domain.strip(".").replace(".", r"\.") + r"\.$"
    return _get_rows(f"{root}/regex/rrnames/{quote(pattern, safe='')}", api_key, limit, calls)


def _subdomain_records(domain: str, api_key: str, limit: int, calls: list[int] | None = None,
                       rrtypes: tuple[str, ...] = ("A", "AAAA", "CNAME"),
                       ) -> tuple[list[dict[str, Any]], dict[str, str], bool]:
    """A/AAAA/CNAME rrsets for names under *domain*, apex excluded.

    One typed wildcard query per rrtype, run in parallel. Typed queries keep the
    apex's SOA/HTTPS/NS history from eating the limit; the apex's own A/AAAA rows
    still match "*.domain" and are filtered out here.  Returns (rows, {rrtype: error}, limit hit):
    a failed type leaves the others (and the Flex name list) usable, and is reported.
    """
    apex = domain.strip(".").lower()
    suffix = "." + apex

    def fetch(rrtype: str) -> tuple[list[dict[str, Any]], str]:
        url, _ = _lookup_url("rrset", "name", f"*.{apex}")
        return _get_rows(url[: -len("/ANY")] + f"/{rrtype}", api_key, limit, calls)

    with ThreadPoolExecutor(max_workers=3) as pool:
        results = list(pool.map(fetch, rrtypes))
    errors = {t: err for t, (_, err) in zip(rrtypes, results) if err}
    hit = any(len(batch) >= limit for batch, _ in results)
    batches = [batch for batch, _ in results]

    rows: list[dict[str, Any]] = []
    for batch in batches:
        for row in batch:
            name = str(row.get("rrname") or "").strip().rstrip(".").lower()
            if name.endswith(suffix):
                rows.append(row)

    def sort_key(row: dict[str, Any]) -> tuple[str, int]:
        try:
            last = int(row.get("time_last") or 0)
        except Exception:
            last = 0
        return (str(row.get("rrname") or "").lower(), -last)

    rows.sort(key=sort_key)
    return rows, errors, hit


def _row_preview(row: dict[str, Any]) -> dict[str, Any]:
    rdata_values = row.get("rdata", [])
    if not isinstance(rdata_values, list):
        rdata_values = [rdata_values] if rdata_values not in (None, "") else []
    values = [str(v).strip() for v in rdata_values if str(v).strip()]
    text = ", ".join(values[:3])
    if len(values) > 3:
        text += f" ... (+{len(values)-3} more)"
    out: dict[str, Any] = {
        "rrname": str(row.get("rrname") or row.get("owner") or "").strip(),
        "rrtype": str(row.get("rrtype") or row.get("type") or "").strip(),
        "rdata": values,           # the provider's values, one per record (TXT may contain ", ")
        "rdata_text": text,        # joined for display only
    }
    count = row.get("count")
    if count not in (None, ""):
        out["count"] = count
    first_seen = _timestamp(row.get("time_first"))
    last_seen = _timestamp(row.get("time_last"))
    if first_seen:
        out["first_seen"] = first_seen
    if last_seen:
        out["last_seen"] = last_seen
    bailiwick = str(row.get("bailiwick") or "").strip()
    if bailiwick:
        out["bailiwick"] = bailiwick
    if row.get("_versions"):
        out["versions"] = row["_versions"]
        out["rdata_text"] = f"[{row['_versions']} versions, newest shown] " + text
    return out


def _extract_record_sets(rows: list[dict[str, Any]]) -> dict[str, list[str]]:
    buckets: dict[str, list[str]] = {
        "a_records": [], "aaaa_records": [], "ns_records": [], "mx_records": [], "txt_records": [],
    }
    for row in rows:
        if not isinstance(row, dict):
            continue
        rrtype = str(row.get("rrtype") or row.get("type") or "").strip().upper()
        rdata_values = row.get("rdata", [])
        if not isinstance(rdata_values, list):
            rdata_values = [rdata_values] if rdata_values not in (None, "") else []
        for item in rdata_values:
            value = str(item or "").strip()
            if not value:
                continue
            if rrtype == "A" and value not in buckets["a_records"]:
                buckets["a_records"].append(value)
            elif rrtype == "AAAA" and value not in buckets["aaaa_records"]:
                buckets["aaaa_records"].append(value)
            elif rrtype == "NS":
                host = value.rstrip(".")
                if host and host not in buckets["ns_records"]:
                    buckets["ns_records"].append(host)
            elif rrtype == "MX":
                parts = value.split()
                host = (parts[-1] if parts else value).rstrip(".")
                if host and host not in buckets["mx_records"]:
                    buckets["mx_records"].append(host)
            elif rrtype == "TXT" and value not in buckets["txt_records"]:
                buckets["txt_records"].append(value)
    return buckets


def _extract_subdomains(rows: list[dict[str, Any]], apex: str) -> list[str]:
    out: list[str] = []
    suffix = "." + apex.lower()
    for row in rows:
        rrname = str(row.get("rrname") or row.get("owner") or "").strip().rstrip(".")
        if not rrname:
            continue
        lowered = rrname.lower()
        if lowered == apex.lower():
            continue
        if lowered.endswith(suffix) and rrname not in out:
            out.append(rrname)
    return out


def _extract_rrnames(rows: list[dict[str, Any]]) -> list[str]:
    out: list[str] = []
    for row in rows:
        rrname = str(row.get("rrname") or row.get("owner") or "").strip().rstrip(".")
        if rrname and rrname not in out:
            out.append(rrname)
    return out


# ---------------------------------------------------------------------------
# Value searches for reverse_lookup / record_search (v1.1.31).  Verified live
# 2026-12-05 on an APIv2 FSI key:
#   lookup/rdata/name/<host>/NS|MX  -> names delegated to / mailing via host
#   lookup/rdata/raw/<hex>/TXT      -> exact, case-sensitive TXT value
#   glob/rdata/<pattern>/TXT        -> Flex: case-insensitive, distinct values
# ---------------------------------------------------------------------------

def _iso_ts(value: object) -> str | None:
    try:
        return datetime.fromtimestamp(int(value), timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    except (TypeError, ValueError, OverflowError, OSError):
        return None


def txt_raw_hex(value: str) -> str:
    """Wire-format TXT rdata (one length-prefixed string) as hex, for rdata/raw lookups."""
    data = str(value).encode("utf-8")[:255]
    return f"{len(data):02X}{data.hex().upper()}"


def _v2_get(path: str, key: str, params: dict[str, Any]) -> tuple[list[dict[str, Any]], str]:
    root, api_mode = _root_config()
    if api_mode != "v2":
        return [], "dnsdb_value_search_requires_apiv2"
    try:
        response = requests.get(f"{root}/{path}", params=params, timeout=(6, 60),
                                headers={"accept": "application/x-ndjson", "X-API-Key": key})
    except requests.RequestException as exc:
        return [], request_error("dnsdb", exc)
    if response.status_code == 404:
        return [], ""  # APIv2 404 = no results
    if response.status_code >= 400:
        return [], short_http_error(response)
    return _parse_response(response)


def _owners(rows: list[dict[str, Any]], limit: int, error: str, **extra: Any) -> dict[str, Any]:
    """Aggregate rrset rows to one entry per owner name with first/last seen."""
    found: dict[str, dict[str, Any]] = {}
    for row in rows:
        name = str(row.get("rrname") or "").rstrip(".").lower()
        if not name:
            continue
        first = _iso_ts(row.get("time_first") or row.get("zone_time_first"))
        last = _iso_ts(row.get("time_last") or row.get("zone_time_last"))
        item = found.setdefault(name, {"domain": name, "first_seen": first, "last_seen": last, "count": 0})
        item["count"] += int(row.get("count") or 0)
        if first and (not item["first_seen"] or first < item["first_seen"]):
            item["first_seen"] = first
        if last and (not item["last_seen"] or last > item["last_seen"]):
            item["last_seen"] = last
    out: dict[str, Any] = {"source": "dnsdb", **extra, "rows_returned": len(rows), "limit": limit,
                           "limit_hit": len(rows) >= limit,
                           "domains": sorted(found.values(), key=lambda d: str(d.get("last_seen") or ""), reverse=True)}
    if error:
        out["error"] = error
    return out


def _params(limit: int, time_last_after: int | None, time_first_after: int | None = None,
            time_first_before: int | None = None, time_last_before: int | None = None) -> dict[str, Any]:
    params: dict[str, Any] = {"limit": max(1, min(int(limit or 1000), 10000))}
    for name, val in (("time_last_after", time_last_after), ("time_first_after", time_first_after),
                      ("time_first_before", time_first_before), ("time_last_before", time_last_before)):
        if val:
            params[name] = int(val)
    return params


def value_search(kind: str, value: str, key: str, limit: int = 1000,
                 time_last_after: int | None = None, time_first_after: int | None = None,
                 time_first_before: int | None = None, time_last_before: int | None = None) -> dict[str, Any]:
    """Names whose NS / MX / CNAME points at a host, or whose TXT equals a value exactly (case-sensitive).
    The time_* filters are DNSDB's own: on the rrset's first / last sighting (epoch seconds)."""
    kind = kind.lower()
    clean = str(value or "").strip()
    if kind in ("ns", "mx", "cname"):
        clean = clean.rstrip(".").lower()
        path = f"lookup/rdata/name/{quote(clean, safe='.-_')}/{kind.upper()}"
    elif kind == "txt":
        path = f"lookup/rdata/raw/{txt_raw_hex(clean)}/TXT"
    else:
        return {"source": "dnsdb", "error": f"unsupported_kind:{kind}"}
    params = _params(limit, time_last_after, time_first_after, time_first_before, time_last_before)
    rows, error = _v2_get(path, key, params)
    return _owners(rows, params["limit"], error, kind=kind, value=clean)


def raw_search(raw_hex: str, key: str, limit: int = 1000, time_last_after: int | None = None) -> dict[str, Any]:
    """Names with a TXT whose wire-format rdata is raw_hex (from txt_variants)."""
    params = _params(limit, time_last_after)
    rows, error = _v2_get(f"lookup/rdata/raw/{raw_hex}/TXT", key, params)
    return _owners(rows, params["limit"], error, kind="txt")


def txt_variants(value: str, key: str, limit: int = 20) -> dict[str, Any]:
    """Distinct TXT values containing value, case-insensitively (Flex glob)."""
    clean = str(value or "").strip()
    if any(ch in clean for ch in "*?[]\\"):
        return {"source": "dnsdb", "values": [], "error": "value contains glob characters"}
    rows, error = _v2_get(f"glob/rdata/{quote('*' + clean + '*', safe='')}/TXT", key,
                          {"limit": max(1, min(int(limit or 20), 100))})
    values = []
    for row in rows:
        rdata, raw = row.get("rdata"), row.get("raw_rdata")
        if isinstance(rdata, str) and isinstance(raw, str):
            values.append({"rdata": rdata.strip('"'), "raw_rdata": raw})
    out: dict[str, Any] = {"source": "dnsdb", "values": values}
    if error:
        out["error"] = error
    return out


def ip_names(ip: str, key: str, limit: int = 200, time_last_after: int | None = None) -> dict[str, Any]:
    """Owner names that resolved to an IP (reverse passive DNS), for baseline sampling."""
    params: dict[str, Any] = {"limit": limit}
    if time_last_after:
        params["time_last_after"] = time_last_after
    rows, error = _v2_get(f"lookup/rdata/ip/{ip}", key, params)
    names = sorted({str(r.get("rrname") or "").rstrip(".").lower() for r in rows if r.get("rrname")})
    out: dict[str, Any] = {"source": "dnsdb", "ip": ip, "names": names, "rows": len(rows)}
    if error:
        out["error"] = error
    return out
