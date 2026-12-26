"""Shodan enrichment adapter."""

from __future__ import annotations

import re
import time
from typing import Any

import requests

from ._shared import ENRICHMENT_TIMEOUT_SECONDS, classify_target, short_http_error, request_error


def run(target: str, key: str) -> dict[str, Any]:
    target_type, normalized = classify_target(target)
    if target_type == "domain":
        return _domain_overview(normalized, key)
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
    certificates: list[dict[str, Any]] = []
    for row in data_rows if isinstance(data_rows, list) else []:
        if not isinstance(row, dict):
            continue
        b = banner(row)
        if b.get("cert_sha1") and all(c["sha1"] != b["cert_sha1"] for c in certificates):
            certificates.append({k: v for k, v in {"port": b.get("port"), "sha1": b["cert_sha1"],
                                                   "sha256": b.get("cert_sha256"), "cn": b.get("cert_cn"),
                                                   "issuer": b.get("cert_issuer")}.items() if v not in (None, "")})
    sslbl_matches: list[dict[str, Any]] = []
    sslbl_error = ""
    if certificates:
        from stealthops.enrichment.providers import abusech  # keyless SSL Blacklist (C2 certificates)
        hits, sslbl_error = abusech.sslbl_check([c["sha1"] for c in certificates])
        for c in certificates:
            if c["sha1"] in hits:
                c["sslbl"] = hits[c["sha1"]]
                sslbl_matches.append({"port": c.get("port"), "sha1": c["sha1"], **hits[c["sha1"]]})
    extra: dict[str, Any] = {}
    if certificates:
        extra["certificates"] = certificates[:10]
    if sslbl_matches:
        extra["sslbl_matches"] = sslbl_matches
    if sslbl_error:
        extra["sslbl_error"] = f"partial: {sslbl_error}"
    return {
        **extra,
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


DOMAIN_FACETS = "ip:10,port:10,org:10,country:10"
WEB_PORTS = {80, 443, 8080, 8443}
HOST_CAP = 25          # hosts kept per domain lookup (grouped from up to 100 banners)
NOTABLE_CAP = 20
# Edge servers inside ISP address space (Akamai's are everywhere) only give themselves away in
# the banner: server header / product.  noise.cdn_for_ip only sees the IP, ASN and org.
_EDGE_SERVER_RE = re.compile(r"(?i)(akamai|cloudflare|cloudfront|fastly|incapsula|imperva|sucuri|bunnycdn|cdn77|edgio)")


def _domain_overview(domain: str, key: str) -> dict[str, Any]:
    """Domain target, like typing the domain into shodan.io.  `hostname:<domain>` (domain + its
    subdomains: rDNS, banner hostnames, cert names) is searched for real: 1 query credit for
    the first 100 banners, counted against the `shodan_search` budget; when that budget is spent
    it degrades to the free /count (totals + facets, no banners).  `ssl.cert.subject.cn:` is a
    free count: hosts serving the domain's certificate without the name in DNS (origin servers
    behind a CDN).  Hosts are grouped per IP, non-CDN first, then by vulns and open ports."""
    from stealthops import budget  # lazy: providers stay importable without the cache layer

    out: dict[str, Any] = {"source": "shodan", "target_type": "domain", "domain": domain}
    hostname_q, cert_q = f"hostname:{domain}", f"ssl.cert.subject.cn:{domain}"
    errors: dict[str, str] = {}

    verdict = budget.check("shodan_search") if budget.enforcement_enabled() else None
    if verdict is None or verdict.allowed:
        body, error = _call("/shodan/host/search", key,
                            {"query": hostname_q, "facets": DOMAIN_FACETS, "minify": "false"})
        if not error:
            budget.record("shodan_search")
            out["search_credits_used"] = 1
    else:
        out["search_skipped"] = (f"shodan_search budget exhausted ({verdict.window} {verdict.used}/{verdict.limit}, "
                                 f"resets {verdict.resets_at}): counts only, no banners")
        body, error = _call("/shodan/host/count", key, {"query": hostname_q, "facets": DOMAIN_FACETS})
    if error:
        errors["hostname"] = error
    else:
        facets = body.get("facets") if isinstance(body.get("facets"), dict) else {}

        def facet(name: str) -> list[dict[str, Any]]:
            return [v for v in facets.get(name) or [] if isinstance(v, dict)]

        out["hostname_matches"] = body.get("total")
        out["top_ports"] = facet("port")
        out["top_orgs"] = facet("org")
        out["top_countries"] = facet("country")
        matches = [m for m in body.get("matches") or [] if isinstance(m, dict)]
        if matches:
            out["banners_returned"] = len(matches)
            _summarize_banners(domain, matches, out)
        else:  # count-only fallback: the facet IPs are all we have
            out["shodan_hosts"] = [{"ip": v.get("value"), "banners": v.get("count")} for v in facet("ip")]

    res = count(cert_q, key, "ip:10")
    if res.get("error"):
        errors["cert_cn"] = res["error"]
    else:
        out["cert_cn_matches"] = res.get("total")
        seen = {h.get("ip") for h in out.get("shodan_hosts") or []}
        out["cert_hosts"] = [{"ip": v.get("value"), "banners": v.get("count")}
                             for v in (res.get("facets") or {}).get("ip") or []
                             if isinstance(v, dict) and v.get("value") not in seen]

    if len(errors) == 2:
        out["error"] = "; ".join(f"{k}: {v}" for k, v in errors.items())
        if any(v.startswith(("http 401", "http 403")) for v in errors.values()):
            out["auth_hint"] = _auth_diagnostic(key)
        return out
    for label, msg in errors.items():
        out[f"{label}_search_error"] = msg
    pivots = []
    total = out.get("hostname_matches") or 0
    if out.get("search_skipped") or not out.get("banners_returned"):
        pivots.append(f"shodan search {hostname_q}")
    elif total > out["banners_returned"]:
        pivots.append(f"shodan search {hostname_q} page=2")
    if out.get("cert_cn_matches"):
        pivots.append(f"shodan search {cert_q}")
    out["pivot_queries"] = pivots
    return out


def _summarize_banners(domain: str, matches: list[dict[str, Any]], out: dict[str, Any]) -> None:
    """Group raw search banners per IP and pull out what an analyst looks at first."""
    from stealthops import noise

    hosts: dict[str, dict[str, Any]] = {}
    notable: list[str] = []
    subdomains: set[str] = set()
    suffix = "." + domain.lower()

    def add(lst: list, value: Any, cap: int) -> None:
        if value not in (None, "", []) and value not in lst and len(lst) < cap:
            lst.append(value)

    for raw in matches:
        b = banner(raw)
        ip = b.get("ip")
        if not ip:
            continue
        h = hosts.setdefault(ip, {"ip": ip, "ports": [], "hostnames": [], "titles": [], "products": [],
                                  "cert_cns": [], "vulns": [], "org": b.get("org"), "asn": b.get("asn"),
                                  "country": b.get("country"), "last_seen": b.get("timestamp"), "_edge": None})
        edge = _EDGE_SERVER_RE.search(f"{b.get('server') or ''} {b.get('product') or ''}")
        if edge and not h["_edge"]:
            h["_edge"] = f"{edge.group(0).capitalize()} edge server (banner)"
        port = b.get("port")
        add(h["ports"], port, 50)
        for name in b.get("hostnames") or []:
            add(h["hostnames"], name, 8)
            low = str(name).lower()
            if low == domain.lower() or low.endswith(suffix):
                subdomains.add(low)
        add(h["titles"], b.get("title"), 3)
        product = " ".join(str(b[k]) for k in ("product", "version") if b.get(k))
        add(h["products"], product, 5)
        add(h["cert_cns"], b.get("cert_cn"), 3)
        vulns = raw.get("vulns")
        for cve in sorted(vulns) if isinstance(vulns, dict) else []:
            add(h["vulns"], cve, 20)
        if str(b.get("timestamp") or "") > str(h.get("last_seen") or ""):
            h["last_seen"] = b.get("timestamp")
        if isinstance(port, int) and port not in WEB_PORTS and len(notable) < NOTABLE_CAP:
            first = (str(raw.get("data") or "").strip().splitlines() or [""])[0]
            what = product or first[:70]
            label = f"{ip}:{port}/{b.get('transport') or 'tcp'}" + (f" {what}" if what else "")
            if label not in notable:
                notable.append(label)

    for h in hosts.values():
        asn = str(h.get("asn") or "").upper().removeprefix("AS")
        cdn = noise.cdn_for_ip(h["ip"], int(asn) if asn.isdigit() else None, h.get("org")) or h.pop("_edge")
        h.pop("_edge", None)
        if cdn:
            h["cdn"] = cdn
        h["ports"].sort(key=lambda p: (not isinstance(p, int), p if isinstance(p, int) else 0))
    ordered = sorted(hosts.values(), key=lambda h: (bool(h.get("cdn")), -len(h["vulns"]), -len(h["ports"])))
    out["unique_hosts"] = len(ordered)
    out["non_cdn_hosts"] = sum(1 for h in ordered if not h.get("cdn"))
    out["vulnerable_hosts"] = sum(1 for h in ordered if h["vulns"])
    out["shodan_hosts"] = [{k: v for k, v in h.items() if v not in (None, "", [])} for h in ordered[:HOST_CAP]]
    if len(ordered) > HOST_CAP:
        out["hosts_not_shown"] = len(ordered) - HOST_CAP
    out["notable_services"] = notable
    out["subdomains"] = sorted(subdomains - {domain.lower()})


def summary(payload: dict[str, Any]) -> str:
    if str(payload.get("target_type")) == "domain":
        hosts = payload.get("unique_hosts")
        extra = f" hosts={hosts} non_cdn={payload.get('non_cdn_hosts')} vulnerable={payload.get('vulnerable_hosts')}" \
            if hosts is not None else ""
        return (f"shodan hostname matches={payload.get('hostname_matches')}{extra} "
                f"cert matches={payload.get('cert_cn_matches')}")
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
            return {}, request_error("shodan", exc)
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
        "cert_sha1": ((cert.get("fingerprint") or {}).get("sha1") if isinstance(cert.get("fingerprint"), dict) else None),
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


# host?history=true returns at most this many banners (checked live 2026-12-24: exactly 1,000 on a busy
# address, five days deep), so the window start depends on how often the IP is scanned.
HISTORY_BANNER_CAP = 1000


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
    banners = len(body.get("data") or [])
    current = sorted({int(x) for x in body.get("ports") or [] if str(x).isdigit()})
    window_start = min((s[0]["first_seen"] for s in ports.values() if s), default=None)
    summary = {}
    for name, spans in ports.items():
        if not spans:
            continue
        summary[name] = {"first_seen": spans[0]["first_seen"], "last_seen": spans[-1]["last_seen"],
                         "observations": sum(int(s.get("observations") or 0) for s in spans),
                         "in_current_data": int(spans[0].get("port") or 0) in current}
    out = {"source": "shodan", "ip": ip, "banners": banners,
           "first_seen": window_start,
           "last_seen": max((s[-1]["last_seen"] for s in ports.values() if s), default=None),
           "last_update": body.get("last_update"), "current_ports": current,
           "history_window_start": window_start, "banner_cap_hit": banners >= HISTORY_BANNER_CAP,
           "port_summary": summary,
           "hostnames": body.get("hostnames") or [], "org": body.get("org"), "asn": body.get("asn"),
           "ports": ports}
    if out["banner_cap_hit"]:
        out["history_note"] = (f"Shodan returned {banners} banners (its history cap): history reaches back only to "
                               f"{str(window_start)[:10]}, so a port missing here may simply be older than that")
    return out


# ---------------------------------------------------------------------------
# On-demand scans (scan credits, not query credits).  The key travels in the URL like every other
# call; errors report the HTTP status and Shodan's message only.
SCAN_STATUSES = ("SUBMITTING", "QUEUE", "PROCESSING", "DONE")


def scan_submit(ips: list[str], key: str) -> dict[str, Any]:
    """POST /shodan/scan for these IPs (form body `ips=a,b`).  Shodan answers {id, count, credits_left};
    each IP costs one scan credit."""
    for attempt in (1, 2):  # one retry on 429, like _call
        try:
            r = requests.post(f"{_API}/shodan/scan", params={"key": key}, data={"ips": ",".join(ips)},
                              timeout=SEARCH_TIMEOUT, headers={"accept": "application/json"})
        except requests.RequestException as exc:
            return {"source": "shodan", "error": request_error("shodan", exc)}
        if r.status_code != 429 or attempt == 2:
            break
        time.sleep(1.2)
    try:
        body = r.json()
    except ValueError:
        body = {}
    if not isinstance(body, dict):
        body = {}
    if r.status_code >= 400 or body.get("error"):
        message = body.get("error")
        code = r.status_code if r.status_code >= 400 else 400
        return {"source": "shodan", "error": f"http {code}: {message}" if message else short_http_error(r)}
    return {"source": "shodan", "id": body.get("id"), "count": body.get("count"),
            "credits_left": body.get("credits_left")}


def scan_status(scan_id: str, key: str) -> dict[str, Any]:
    """GET /shodan/scan/{id}: {id, status (SUBMITTING|QUEUE|PROCESSING|DONE), count, created}."""
    body, error = _call(f"/shodan/scan/{scan_id}", key)
    if error:
        return {"source": "shodan", "id": scan_id, "error": error}
    return {"source": "shodan", "id": body.get("id") or scan_id, "status": body.get("status"),
            "count": body.get("count"), "created": body.get("created")}


def host_now(ip: str, key: str) -> dict[str, Any]:
    """Current banners for one IP (no history; free): one service row per port, CVEs per banner."""
    body, error = _call(f"/shodan/host/{ip}", key)
    if error:
        if "404" in error:
            return {"source": "shodan", "ip": ip, "services": [], "note": "Shodan has no data for this IP yet"}
        return {"source": "shodan", "ip": ip, "error": error}
    services: list[dict[str, Any]] = []
    for raw in body.get("data") or []:
        if not isinstance(raw, dict):
            continue
        row = banner(raw)
        for drop in ("ip", "org", "asn", "country", "hostnames", "domains"):
            row.pop(drop, None)
        vulns = raw.get("vulns")
        if isinstance(vulns, dict) and vulns:
            row["vulns"] = sorted(vulns)[:20]
        first = str(raw.get("data") or "").strip().splitlines()
        if first and not row.get("title"):
            row["banner"] = first[0][:120]
        services.append(row)
    services.sort(key=lambda s: (int(s.get("port") or 0), str(s.get("transport") or "")))
    vulns = body.get("vulns") if isinstance(body.get("vulns"), list) else []
    return {"source": "shodan", "ip": ip, "last_update": body.get("last_update"), "org": body.get("org"),
            "asn": body.get("asn"), "hostnames": body.get("hostnames") or [], "ports": body.get("ports") or [],
            "vulns": sorted(vulns)[:50], "services": services}
