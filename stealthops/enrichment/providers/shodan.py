"""Shodan enrichment adapter."""

from __future__ import annotations

import re
import time
from typing import Any

import requests

from ._shared import ENRICHMENT_TIMEOUT_SECONDS, classify_target, short_http_error


def run(target: str, key: str) -> dict[str, Any]:
    target_type, normalized = classify_target(target)
    if target_type not in {"ip", "asn"}:
        return {"source": "shodan", "target_type": target_type, "error": "shodan_lookup_requires_ip_or_asn_target"}

    if target_type == "asn":
        query = f"asn:AS{normalized}"
        base: dict[str, Any] = {
            "source": "shodan",
            "target_type": target_type,
            "asn": f"AS{normalized}",
            "query": query,
        }
        count_resp = requests.get(
            "https://api.shodan.io/shodan/host/count",
            params={"key": key, "query": query, "facets": "org:10,country:10,port:10"},
            headers={"accept": "application/json"},
            timeout=ENRICHMENT_TIMEOUT_SECONDS,
        )
        if count_resp.status_code >= 400:
            if count_resp.status_code in {401, 403}:
                base["error"] = short_http_error(count_resp)
                base["auth_hint"] = _auth_diagnostic(key)
                return base
            base["error"] = short_http_error(count_resp)
            return base
        count_payload = count_resp.json()
        facets = count_payload.get("facets", {}) if isinstance(count_payload, dict) else {}

        def facet_values(name: str) -> list[dict[str, Any]]:
            values = facets.get(name, []) if isinstance(facets, dict) else []
            if not isinstance(values, list):
                return []
            return [v for v in values if isinstance(v, dict)]

        out = dict(base)
        out["total_matches"] = count_payload.get("total")
        out["top_orgs"] = facet_values("org")
        out["top_countries"] = facet_values("country")
        out["top_ports"] = facet_values("port")

        search_resp = requests.get(
            "https://api.shodan.io/shodan/host/search",
            params={"key": key, "query": query, "page": 1, "minify": "true"},
            headers={"accept": "application/json"},
            timeout=ENRICHMENT_TIMEOUT_SECONDS,
        )
        if search_resp.status_code < 400:
            search_payload = search_resp.json()
            matches = search_payload.get("matches", []) if isinstance(search_payload, dict) else []
            sample_hosts: list[dict[str, Any]] = []
            if isinstance(matches, list):
                for item in matches[:12]:
                    if not isinstance(item, dict):
                        continue
                    location = item.get("location")
                    sample_hosts.append({
                        "ip": item.get("ip_str") or item.get("ip"),
                        "port": item.get("port"),
                        "transport": item.get("transport"),
                        "org": item.get("org"),
                        "isp": item.get("isp"),
                        "country": location.get("country_name") if isinstance(location, dict) else None,
                    })
            out["sample_hosts"] = sample_hosts
            out["sample_count"] = len(sample_hosts)
        return out

    url = f"https://api.shodan.io/shodan/host/{normalized}"
    response = requests.get(
        url,
        params={"key": key},
        headers={"accept": "application/json"},
        timeout=ENRICHMENT_TIMEOUT_SECONDS,
    )
    if response.status_code >= 400:
        if response.status_code in {401, 403}:
            return {
                "source": "shodan",
                "target_type": target_type,
                "error": short_http_error(response),
                "auth_hint": _auth_diagnostic(key),
            }
        return {"source": "shodan", "target_type": target_type, "error": short_http_error(response)}

    payload = response.json()
    ports = payload.get("ports", []) if isinstance(payload, dict) else []
    vulns = payload.get("vulns", []) if isinstance(payload, dict) else []
    hostnames = payload.get("hostnames", []) if isinstance(payload, dict) else []
    tags = payload.get("tags", []) if isinstance(payload, dict) else []
    data_rows = payload.get("data", []) if isinstance(payload, dict) else []
    service_preview: list[str] = []
    if isinstance(data_rows, list):
        for row in data_rows[:8]:
            if not isinstance(row, dict):
                continue
            port = row.get("port")
            transport = str(row.get("transport") or "tcp")
            product = str(row.get("product") or row.get("devicetype") or "unknown")
            service_preview.append(f"{port}/{transport} {product}")
    open_port_count = len(ports) if isinstance(ports, list) else 0
    return {
        "source": "shodan",
        "target_type": target_type,
        "ip_str": payload.get("ip_str"),
        "org": payload.get("org"),
        "isp": payload.get("isp"),
        "os": payload.get("os"),
        "ports": ports[:20],
        "open_port_count": open_port_count,
        "hostnames": hostnames[:8] if isinstance(hostnames, list) else [],
        "tags": tags[:8] if isinstance(tags, list) else [],
        "last_update": payload.get("last_update"),
        "service_preview": service_preview,
        "vuln_count": len(vulns) if isinstance(vulns, list) else 0,
        "country_name": payload.get("country_name"),
    }


def summary(payload: dict[str, Any]) -> str:
    if str(payload.get("target_type")) == "asn":
        total = payload.get("total_matches")
        asn = payload.get("asn")
        return f"shodan asn={asn} matches={total}"
    ports = int(payload.get("open_port_count", 0) or 0)
    vulns = int(payload.get("vuln_count", 0) or 0)
    return f"shodan ports={ports} vulns={vulns}"


def _auth_diagnostic(api_key: str) -> str:
    try:
        response = requests.get(
            "https://api.shodan.io/api-info",
            params={"key": api_key},
            headers={"accept": "application/json"},
            timeout=ENRICHMENT_TIMEOUT_SECONDS,
        )
        if response.status_code >= 400:
            return "API key rejected by /api-info; verify SHODAN_API_KEY and account API access."
        payload = response.json()
        if isinstance(payload, dict):
            plan = payload.get("plan")
            scan_credits = payload.get("scan_credits")
            query_credits = payload.get("query_credits")
            return f"api-info ok (plan={plan}, query_credits={query_credits}, scan_credits={scan_credits})"
        return "api-info returned non-JSON payload."
    except Exception:
        return "Could not validate key with /api-info endpoint."


# ---------------------------------------------------------------------------
# Search and host history (v1.1.32).  Verified live 2026-12-05:
#   /shodan/host/count   free (no query credits), returns total + facets
#   /shodan/host/search  1 query credit per page of 100 when the query has a
#                        filter or page > 1
#   /shodan/host/{ip}?history=true   no query credits; every stored banner
#                        (months of history), http.* hashes included
# The key travels in the URL, so errors report exception types only.
# ---------------------------------------------------------------------------
_API = "https://api.shodan.io"
SEARCH_TIMEOUT = (6, 40)


def _call(path: str, key: str, params: dict[str, Any] | None = None) -> tuple[dict[str, Any], str | None]:
    for attempt in (1, 2):  # Shodan allows ~1 request/second: one retry on 429
        try:
            r = requests.get(f"{_API}{path}", params={"key": key, **(params or {})}, timeout=SEARCH_TIMEOUT,
                             headers={"accept": "application/json"})
        except requests.RequestException as exc:
            return {}, f"shodan: {type(exc).__name__}"
        if r.status_code != 429 or attempt == 2:
            break
        time.sleep(1.2)
    try:
        body = r.json()
    except ValueError:
        body = {}
    if r.status_code >= 400:
        message = body.get("error") if isinstance(body, dict) else None
        return {}, f"http {r.status_code}: {message}" if message else short_http_error(r)
    return body if isinstance(body, dict) else {}, None


def api_info(key: str) -> dict[str, Any]:
    body, error = _call("/api-info", key)
    if error:
        return {"error": error}
    return {"plan": body.get("plan"), "query_credits": body.get("query_credits"),
            "scan_credits": body.get("scan_credits")}


HTML_ASSET_CAP = 50          # script/link URLs kept per banner
HTML_KEEP_BYTES = 64 * 1024  # page HTML kept per banner (served only with include_html)
_ASSET_RE = re.compile(
    r"""<(?:script|link)\b[^>]*?\b(?:src|href)\s*=\s*(?:"([^"]+)"|'([^']+)'|([^\s"'>]+))""", re.IGNORECASE)


def html_assets(html: str | None) -> list[str]:
    """script src / link href values from a page, in page order, query strings kept (asset names and
    ?v= stamps identify a kit build and its install time).  Capped at HTML_ASSET_CAP."""
    out: list[str] = []
    for m in _ASSET_RE.finditer(str(html or "")):
        value = (m.group(1) or m.group(2) or m.group(3) or "").strip()
        if value and not value.lower().startswith(("data:", "javascript:")) and value not in out:
            out.append(value[:500])
            if len(out) >= HTML_ASSET_CAP:
                break
    return out


def banner(b: dict[str, Any]) -> dict[str, Any]:
    """The fields worth pivoting on from one Shodan banner.  `html` (capped at HTML_KEEP_BYTES) is
    kept for the caller to drop or serve; StealthService removes it unless include_html=True."""
    http = b.get("http") if isinstance(b.get("http"), dict) else {}
    ssl = b.get("ssl") if isinstance(b.get("ssl"), dict) else {}
    cert = ssl.get("cert") if isinstance(ssl.get("cert"), dict) else {}
    favicon = http.get("favicon") if isinstance(http.get("favicon"), dict) else {}
    loc = b.get("location") if isinstance(b.get("location"), dict) else {}
    out = {
        "ip": b.get("ip_str"), "port": b.get("port"), "transport": b.get("transport"),
        "timestamp": b.get("timestamp"), "hostnames": list(b.get("hostnames") or [])[:5],
        "domains": list(b.get("domains") or [])[:5], "org": b.get("org"), "asn": b.get("asn"),
        "country": loc.get("country_code"), "product": b.get("product"), "version": b.get("version"),
        "title": http.get("title"), "status": http.get("status"), "server": http.get("server"),
        "html_hash": http.get("html_hash"), "title_hash": http.get("title_hash"),
        "headers_hash": http.get("headers_hash"), "dom_hash": http.get("dom_hash"),
        "favicon_hash": favicon.get("hash"), "jarm": ssl.get("jarm"),
        "cert_sha256": ((cert.get("fingerprint") or {}).get("sha256") if isinstance(cert.get("fingerprint"), dict) else None),
        "cert_cn": ((cert.get("subject") or {}).get("CN") if isinstance(cert.get("subject"), dict) else None),
        "cert_issuer": ((cert.get("issuer") or {}).get("O") or (cert.get("issuer") or {}).get("CN")
                        if isinstance(cert.get("issuer"), dict) else None),
    }
    # Some banners carry a trailing "\r\n" in version strings: strip so they don't split spans.
    out = {k: (v.strip() if isinstance(v, str) else v) for k, v in out.items()}
    html = http.get("html") if isinstance(http.get("html"), str) else ""
    if html:
        out["html_assets"] = html_assets(html)
        out["html"] = html[:HTML_KEEP_BYTES]
        if len(html) > HTML_KEEP_BYTES:
            out["html_truncated"] = True
    return {k: v for k, v in out.items() if v not in (None, "", [])}


def strip_html(payload: dict[str, Any]) -> dict[str, Any]:
    """Copy of a search/history payload without page HTML (html_assets stay)."""
    def clean(item: Any) -> Any:
        if isinstance(item, dict):
            return {k: clean(v) for k, v in item.items() if k not in ("html", "html_truncated")}
        if isinstance(item, list):
            return [clean(v) for v in item]
        return item
    return clean(payload)


def count(query: str, key: str, facets: str | None = None) -> dict[str, Any]:
    """Total matches (+ facets) for a query.  Costs no query credits."""
    params = {"query": query}
    if facets:
        params["facets"] = facets
    body, error = _call("/shodan/host/count", key, params)
    if error:
        return {"source": "shodan", "error": error}
    return {"source": "shodan", "query": query, "total": body.get("total"), "facets": body.get("facets") or {}}


def search(query: str, key: str, page: int = 1) -> dict[str, Any]:
    """One page (up to 100 banners).  Spends a query credit for filtered queries or page > 1."""
    # minify=false: Shodan otherwise drops large banner fields (http.html) from search results; same credit cost.
    body, error = _call("/shodan/host/search", key, {"query": query, "page": max(1, int(page or 1)), "minify": "false"})
    if error:
        return {"source": "shodan", "query": query, "error": error}
    matches = [banner(m) for m in body.get("matches") or [] if isinstance(m, dict)]
    return {"source": "shodan", "query": query, "page": max(1, int(page or 1)), "total": body.get("total"),
            "returned": len(matches), "matches": matches}


_SPAN_FIELDS = ("title", "status", "server", "product", "version", "html_hash", "title_hash", "headers_hash",
                "favicon_hash", "jarm", "cert_sha256", "cert_cn", "html_assets")


def history(ip: str, key: str) -> dict[str, Any]:
    """Per-port timeline: consecutive banners with the same fingerprint collapse into one span."""
    body, error = _call(f"/shodan/host/{ip}", key, {"history": "true"})
    if error:
        if "404" in error:
            return {"source": "shodan", "ip": ip, "ports": {}, "banners": 0, "note": "Shodan has no data for this IP"}
        return {"source": "shodan", "ip": ip, "error": error}
    by_port: dict[str, list[dict[str, Any]]] = {}
    for raw in sorted((b for b in body.get("data") or [] if isinstance(b, dict)),
                      key=lambda b: str(b.get("timestamp") or "")):
        info = banner(raw)
        port = f"{info.get('port')}/{info.get('transport') or 'tcp'}"
        sig = tuple(tuple(v) if isinstance(v, list) else v for v in (info.get(f) for f in _SPAN_FIELDS))
        spans = by_port.setdefault(port, [])
        if spans and spans[-1]["_sig"] == sig:
            spans[-1]["last_seen"] = info.get("timestamp")
            spans[-1]["observations"] += 1
            if info.get("html"):  # latest page of the span
                spans[-1]["html"] = info["html"]
                spans[-1].pop("html_truncated", None)
                if info.get("html_truncated"):
                    spans[-1]["html_truncated"] = True
            continue
        span = {"port": info.get("port"), "transport": info.get("transport") or "tcp",  # same fields as search
                "first_seen": info.get("timestamp"), "last_seen": info.get("timestamp"), "observations": 1,
                **{f: info[f] for f in _SPAN_FIELDS if f in info},
                **{f: info[f] for f in ("html", "html_truncated") if f in info}, "_sig": sig}
        spans.append(span)
    ports = {p: [{k: v for k, v in s.items() if k != "_sig"} for s in spans] for p, spans in by_port.items()}
    return {"source": "shodan", "ip": ip, "banners": len(body.get("data") or []),
            "first_seen": min((s[0]["first_seen"] for s in ports.values() if s), default=None),
            "last_seen": max((s[-1]["last_seen"] for s in ports.values() if s), default=None),
            "hostnames": body.get("hostnames") or [], "org": body.get("org"), "asn": body.get("asn"),
            "ports": ports}
