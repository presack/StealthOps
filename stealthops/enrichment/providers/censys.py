"""Censys enrichment adapter (Censys Platform API v3; legacy Search v2 API-ID/secret kept).

Platform notes (live-tested 2026-12):
- Without an organization ID a PAT is treated as Free: only host / web property /
  certificate lookups work; search, aggregate, history (at_time) and the timeline need
  CENSYS_ORGANIZATION_ID.  Almost every call costs one org credit.
- Timeline: start_time is the NEWER bound and end_time the OLDER one; fixed 100 events
  per page, newest first; ``scanned_to`` is the oldest time the page covers, so the next
  page starts there.
- Concurrency is per organization; a timed-out request keeps its slot server-side, and
  hosts with a lot of data answer 503 "under load" or 500 on long timelines.
"""

from __future__ import annotations

import os
import re
import time
from typing import Any

import requests

from ._shared import ENRICHMENT_TIMEOUT_SECONDS, classify_target, extract_domain_from_url, short_http_error
from .shodan import html_assets as _html_assets

API_ROOT = "https://api.platform.censys.io/v3"
PLATFORM_UI = "https://platform.censys.io"
HOST_ACCEPT = "application/vnd.censys.api.v3.host.v1+json"
TIMELINE_TIMEOUT = (8, 60)
RETRY_DELAYS = (1.5, 4.0)          # 429 "too many active requests" / 503 "under load"
TIMELINE_PAGE_EVENTS = 100
SAMPLE_SIZE = 25
VULN_CAP = 50                     # Censys lists at most 50 CVEs per service
ORG_REQUIRED_HINT = ("set your Censys organization ID (console: set-key censys_org <uuid>, or the "
                     "CENSYS_ORGANIZATION_ID environment variable): without it the API treats the "
                     "token as a free account")

_UUID_RE = re.compile(
    r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$",
    re.IGNORECASE,
)

WEB_FIELDS = ["web.hostname", "web.port", "web.endpoints.http.html_title", "web.endpoints.http.status_code",
              "web.cert.fingerprint_sha256", "web.software.vendor", "web.software.product", "web.scan_time"]
CERT_FIELDS = ["cert.fingerprint_sha256", "cert.names", "cert.parsed.issuer_dn",
               "cert.parsed.validity_period.not_before", "cert.parsed.validity_period.not_after", "cert.added_at"]
HOST_FIELDS = ["host.ip", "host.dns.names", "host.autonomous_system.asn", "host.autonomous_system.name",
               "host.location.country_code", "host.services.port", "host.services.protocol"]


def _read_org_id() -> str:
    value = str(os.environ.get("CENSYS_ORGANIZATION_ID", "")).strip()
    return value if _UUID_RE.match(value) else ""


def org_configured() -> bool:
    return bool(_read_org_id())


def _token(credentials: str) -> str:
    return credentials[len("pat:"):] if credentials.startswith("pat:") else credentials


def _ts(value: Any) -> str | None:
    """RFC 3339 with nanoseconds -> 'YYYY-MM-DDTHH:MM:SSZ' (sortable as text)."""
    text = str(value or "").strip()
    if not text or text.startswith("0001-"):
        return None
    m = re.match(r"^(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2})", text)
    return m.group(1) + "Z" if m else text


def _request(method: str, path: str, credentials: str, params: dict[str, Any] | None = None,
             body: dict[str, Any] | None = None, accept: str = "application/json",
             timeout: Any = ENRICHMENT_TIMEOUT_SECONDS, org: bool = True) -> tuple[dict[str, Any] | None, str]:
    """(json, "") or (None, error).  Retries 429/503 briefly; the org ID rides along when set."""
    params = dict(params or {})
    org_id = _read_org_id()
    if org and org_id:
        params["organization_id"] = org_id
    headers = {"accept": accept, "authorization": f"Bearer {_token(credentials)}"}
    if body is not None:
        headers["content-type"] = "application/json"
    response = None
    for delay in (*RETRY_DELAYS, None):
        try:
            response = requests.request(method, API_ROOT + path, headers=headers, params=params or None,
                                        json=body, timeout=timeout)
        except requests.RequestException as exc:
            return None, f"request failed: {type(exc).__name__}: {str(exc)[:160]}"
        if response.status_code in (429, 503, 504) and delay is not None:
            if response.status_code == 504 and delay != RETRY_DELAYS[0]:
                break  # a query that timed out twice will time out again
            time.sleep(delay)
            continue
        break
    assert response is not None
    if response.status_code >= 400:
        error = short_http_error(response)
        if response.status_code == 403 and not org_id:
            error += " (" + ORG_REQUIRED_HINT + ")"
        return None, error
    try:
        return response.json(), ""
    except ValueError:
        return None, "invalid JSON from Censys"


def run(target: str, credentials: str) -> dict[str, Any]:
    target_type, normalized = classify_target(target)
    if credentials.startswith("pat:"):
        if target_type == "url":
            host = extract_domain_from_url(normalized)
            sub_type, sub_value = classify_target(host)
            out = _pat_ip(sub_value, credentials) if sub_type == "ip" else _pat_domain(sub_value, credentials)
            out["target_type"] = "url"
            return out
        if target_type == "ip":
            return _pat_ip(normalized, credentials)
        if target_type == "asn":
            return _pat_asn(normalized, credentials)
        return _pat_domain(normalized, credentials)

    if credentials.startswith("basic:"):
        _, api_id, api_secret = credentials.split(":", 2)
        auth = (api_id, api_secret)
        if target_type == "asn":
            query = f"autonomous_system.asn: {normalized}"
            response = requests.get(
                "https://search.censys.io/api/v2/hosts/search",
                auth=auth,
                params={"q": query, "per_page": 25},
                headers={"accept": "application/json"},
                timeout=ENRICHMENT_TIMEOUT_SECONDS,
            )
            if response.status_code >= 400:
                return {"source": "censys", "target_type": target_type, "error": short_http_error(response)}
            payload = response.json().get("result", {})
            hits = payload.get("hits", []) if isinstance(payload, dict) else []
            sample_hosts = []
            if isinstance(hits, list):
                for item in hits[:20]:
                    if not isinstance(item, dict):
                        continue
                    sample_hosts.append({"ip": item.get("ip"), "name": item.get("name"), "services": item.get("services")})
            return {
                "source": "censys",
                "target_type": target_type,
                "auth_model": "legacy_basic",
                "asn": int(normalized),
                "query": query,
                "match_count": payload.get("total") if isinstance(payload, dict) else len(sample_hosts),
                "sample_hosts": sample_hosts,
            }
        if target_type == "ip":
            url = f"https://search.censys.io/api/v2/hosts/{normalized}"
            response = requests.get(url, auth=auth, headers={"accept": "application/json"}, timeout=ENRICHMENT_TIMEOUT_SECONDS)
            if response.status_code >= 400:
                return {"source": "censys", "target_type": target_type, "error": short_http_error(response)}
            payload = response.json().get("result", {})
            services = payload.get("services", []) if isinstance(payload, dict) else []
            return {
                "source": "censys",
                "target_type": target_type,
                "auth_model": "legacy_basic",
                "ip": payload.get("ip"),
                "autonomous_system": (payload.get("autonomous_system") or {}).get("name") if isinstance(payload, dict) else None,
                "location_country": (payload.get("location") or {}).get("country") if isinstance(payload, dict) else None,
                "service_count": len(services) if isinstance(services, list) else 0,
            }
        domain = normalized
        if target_type == "url":
            domain = normalized.split("://", 1)[-1].split("/", 1)[0].lower()
        query = f"names: {domain}"
        response = requests.get(
            "https://search.censys.io/api/v2/certificates/search",
            auth=auth,
            params={"q": query, "per_page": 5},
            headers={"accept": "application/json"},
            timeout=ENRICHMENT_TIMEOUT_SECONDS,
        )
        if response.status_code >= 400:
            return {"source": "censys", "target_type": target_type, "error": short_http_error(response)}
        payload = response.json().get("result", {})
        hits = payload.get("hits", []) if isinstance(payload, dict) else []
        first = hits[0] if isinstance(hits, list) and hits else {}
        return {
            "source": "censys",
            "target_type": target_type,
            "auth_model": "legacy_basic",
            "query": query,
            "match_count": len(hits) if isinstance(hits, list) else 0,
            "sample_fingerprint": first.get("fingerprint_sha256") if isinstance(first, dict) else None,
        }

    return {"source": "censys", "target_type": target_type, "error": "invalid_censys_credentials_format"}


def summary(payload: dict[str, Any]) -> str:
    if str(payload.get("target_type")) == "asn":
        asn = payload.get("asn")
        matches = payload.get("match_count", 0)
        return f"censys asn={asn} matches={matches}"
    if payload.get("domain"):
        parts = [f"{label}={(payload.get(label) or {}).get('total')}" for label in ("web_properties", "certificates", "hosts")
                 if isinstance(payload.get(label), dict)]
        return "censys " + " ".join(parts + [f"subdomains={len(payload.get('subdomains') or [])}"])
    svc = int(payload.get("service_count", 0) or 0)
    asn = payload.get("asn")
    vulns = (payload.get("vulnerabilities") or {})
    extra = f" vulns={vulns.get('count')} kev={vulns.get('kev')}" if vulns else ""
    return f"censys services={svc} asn={asn}{extra}"


def _extract_services(payload: Any) -> list[dict[str, Any]]:
    if not isinstance(payload, dict):
        return []
    for key in ("services", "host_services", "matched_services"):
        value = payload.get(key)
        if isinstance(value, list):
            return [item for item in value if isinstance(item, dict)]
    for value in payload.values():
        if isinstance(value, dict):
            nested = _extract_services(value)
            if nested:
                return nested
        if isinstance(value, list):
            as_dicts = [item for item in value if isinstance(item, dict)]
            if as_dicts and any("port" in item for item in as_dicts):
                return as_dicts
    return []


def _select_host_view(payload: Any) -> dict[str, Any]:
    if not isinstance(payload, dict):
        return {}
    resource = payload.get("resource")
    if isinstance(resource, dict):
        extensions = payload.get("extensions")
        if isinstance(extensions, dict):
            merged = dict(resource)
            for key, value in extensions.items():
                if key not in merged:
                    merged[key] = value
            return merged
        return resource
    return payload


def _extract_ports(services: list[dict[str, Any]], limit: int = 12) -> list[int]:
    ports: list[int] = []
    for item in services:
        if not isinstance(item, dict):
            continue
        port = item.get("port")
        if isinstance(port, int) and port not in ports:
            ports.append(port)
        if len(ports) >= limit:
            break
    return ports


def _top_services(services: list[dict[str, Any]], limit: int = 12) -> list[str]:
    out: list[str] = []
    for item in services:
        if not isinstance(item, dict):
            continue
        port = item.get("port")
        transport = str(item.get("transport_protocol") or item.get("transport") or "tcp")
        service_name = str(
            item.get("service_name") or item.get("extended_service_name")
            or (item.get("protocol") if item.get("protocol") not in (None, "", "UNKNOWN") else None) or "unknown"
        )
        software = item.get("software")
        if isinstance(software, list) and software:
            first = software[0]
            if isinstance(first, dict):
                vendor = str(first.get("vendor") or "").strip()
                product = str(first.get("product") or "").strip()
                if vendor or product:
                    service_name = (vendor + " " + product).strip()
        value = f"{port}/{transport} {service_name}"
        if value not in out:
            out.append(value)
        if len(out) >= limit:
            break
    return out


def _extract_org(host_view: dict[str, Any]) -> str | None:
    if not isinstance(host_view, dict):
        return None
    candidates = [host_view.get("organization"), host_view.get("registered_owner"), host_view.get("whois_organization")]
    network = host_view.get("network")
    if isinstance(network, dict):
        candidates.append(network.get("name"))
        candidates.append(network.get("organization"))
    for value in candidates:
        text = str(value or "").strip()
        if text:
            return text
    return None


# ------------------------------------------------------------------ Platform (PAT)

def _host_link(ip: str) -> str:
    return f"{PLATFORM_UI}/hosts/{ip}"


def _software_label(items: Any) -> list[str]:
    out: list[str] = []
    for item in items if isinstance(items, list) else []:
        if not isinstance(item, dict):
            continue
        label = " ".join(str(item.get(k) or "").strip() for k in ("vendor", "product", "version")).strip()
        label = label.replace("_", " ")
        if label and label not in out:
            out.append(label)
    return out


def _vuln_rows(vulns: Any) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    for v in vulns if isinstance(vulns, list) else []:
        if not isinstance(v, dict) or not v.get("id"):
            continue
        metrics = v.get("metrics") if isinstance(v.get("metrics"), dict) else {}
        epss = metrics.get("epss") if isinstance(metrics.get("epss"), dict) else {}
        cvss = next((metrics[k].get("score") for k in ("cvss_v40", "cvss_v31", "cvss_v30", "cvss_v2")
                     if isinstance(metrics.get(k), dict)), None)
        rows.append({"id": v["id"], "severity": v.get("severity"), "kev": bool(v.get("kev")),
                     "epss": epss.get("score"), "cvss": cvss, "confidence": v.get("confidence")})
    return rows


def _first_http(endpoints: Any) -> dict[str, Any]:
    for ep in endpoints if isinstance(endpoints, list) else []:
        if isinstance(ep, dict) and isinstance(ep.get("http"), dict):
            return ep["http"]
    return {}


def _header(http: dict[str, Any], name: str) -> str | None:
    headers = http.get("headers") if isinstance(http.get("headers"), dict) else {}
    for key, value in headers.items():
        if str(key).lower() == name.lower():
            vals = value.get("headers") if isinstance(value, dict) else value
            if isinstance(vals, list) and vals:
                return str(vals[0])
            if isinstance(vals, str):
                return vals
    return None


NETWORK_LOG_CAP = 20


def _http_detail(http: dict[str, Any]) -> dict[str, Any]:
    """Page detail that identifies a build: title, body hash, script/link asset URLs (query strings
    kept: ?v=<epoch> install stamps) and the SHA256 of every resource the scanner loaded."""
    if not isinstance(http, dict) or not http:
        return {}
    resources = [r for r in ((http.get("network_log") or {}).get("resources") or []) if isinstance(r, dict)]
    assets = _html_assets(http.get("body"))
    if not assets:  # no body in this view: fall back to the loaded resources' paths
        assets = [str(r.get("url")) for r in resources if r.get("url")][:50]
    out = {
        "title": http.get("html_title"),
        "status": http.get("status_code"),
        "body_sha256": http.get("body_hash_sha256"),
        "html_assets": assets,
        "resources": [{"url": r.get("url"), "sha256": r.get("sha256"), "mime": r.get("mime_type")}
                      for r in resources[:NETWORK_LOG_CAP]],
    }
    return {k: v for k, v in out.items() if v not in (None, "", [])}


def _ssh_host_key(svc: dict[str, Any]) -> str | None:
    """SHA256 fingerprint of an SSH service's host key: a new key on the same port means the
    server was reinstalled (or replaced), even when the banner/version stays the same.  Censys
    has it for some SSH services only (verified 2026-12-08); HASSH is there more often but names
    the SSH software/configuration, not the machine."""
    ssh = svc.get("ssh") if isinstance(svc.get("ssh"), dict) else {}
    key = ssh.get("server_host_key") if isinstance(ssh.get("server_host_key"), dict) else {}
    value = key.get("fingerprint_sha256")
    return str(value) if value else None


_RECORD_ROOTS = {"host": "host_v1", "web": "webproperty_v1", "cert": "certificate_v1"}
FIELD_VALUES_CAP = 50


def _field_values(hit: dict[str, Any], path: str) -> list[Any]:
    """Values of a CenQL field path (host.services.ssh.server_host_key.fingerprint_sha256) in one
    raw search hit.  Lists are walked; values found inside a service carry its port."""
    root, _, rest = path.partition(".")
    record = hit.get(_RECORD_ROOTS.get(root, ""))
    node = record.get("resource") if isinstance(record, dict) else None
    if node is None or not rest:
        return []
    found: list[Any] = []

    def walk(value: Any, parts: list[str], port: Any) -> None:
        if len(found) >= FIELD_VALUES_CAP or value is None:
            return
        if isinstance(value, list):
            for item in value:
                walk(item, parts, port)
            return
        if not parts:
            if value not in ("", {}, []):
                found.append({"port": port, "value": value} if port is not None else value)
            return
        if isinstance(value, dict):
            head = parts[0]
            if head == "services" and isinstance(value.get(head), list):
                for svc in value[head]:
                    if isinstance(svc, dict):
                        walk(svc, parts[1:], svc.get("port", port))
                return
            walk(value.get(head), parts[1:], port)

    walk(node, rest.split("."), None)
    unique: list[Any] = []
    for item in found:
        if item not in unique:
            unique.append(item)
    return unique


def _service_row(svc: dict[str, Any]) -> dict[str, Any]:
    http = _first_http(svc.get("endpoints"))
    tls = svc.get("tls") if isinstance(svc.get("tls"), dict) else {}
    cert = svc.get("cert") if isinstance(svc.get("cert"), dict) else {}
    vulns = _vuln_rows(svc.get("vulns"))
    row: dict[str, Any] = {
        "port": svc.get("port"),
        "transport": svc.get("transport_protocol") or "tcp",
        "protocol": svc.get("protocol"),
        "software": ", ".join(_software_label(svc.get("software"))) or None,
        "labels": ", ".join(str(l.get("value")) for l in svc.get("labels") or [] if isinstance(l, dict) and l.get("value")) or None,
        "title": http.get("html_title"),
        "status": http.get("status_code"),
        "server": _header(http, "Server"),
        "cert_sha256": cert.get("fingerprint_sha256") or tls.get("fingerprint_sha256"),
        "favicon_hash": next((f.get("hash_shodan") for f in http.get("favicons") or [] if isinstance(f, dict)), None),
        "body_sha256": http.get("body_hash_sha256"),
        "ssh_host_key_sha256": _ssh_host_key(svc),
        "ssh_hassh": (svc.get("ssh") or {}).get("hassh_fingerprint") if isinstance(svc.get("ssh"), dict) else None,
        "vulns": len(vulns),
        "kev": len([v for v in vulns if v["kev"]]),
        "scan_time": _ts(svc.get("scan_time")),
    }
    return {k: v for k, v in row.items() if v not in (None, "", [])}


def _pat_ip(ip: str, credentials: str) -> dict[str, Any]:
    data, error = _request("GET", f"/global/asset/host/{ip}", credentials, accept=HOST_ACCEPT)
    base: dict[str, Any] = {"source": "censys", "target_type": "ip", "auth_model": "pat", "ip": ip,
                            "organization_id_used": org_configured(), "calls_made": 1, "link": _host_link(ip)}
    if error:
        return {**base, "error": error}
    host = _select_host_view((data or {}).get("result", {}))
    services = [s for s in host.get("services") or [] if isinstance(s, dict)]
    asys = host.get("autonomous_system") if isinstance(host.get("autonomous_system"), dict) else {}
    loc = host.get("location") if isinstance(host.get("location"), dict) else {}
    dns = host.get("dns") if isinstance(host.get("dns"), dict) else {}
    rdns = dns.get("reverse_dns") if isinstance(dns.get("reverse_dns"), dict) else {}
    forward = dns.get("forward_dns") if isinstance(dns.get("forward_dns"), dict) else {}
    whois = host.get("whois") if isinstance(host.get("whois"), dict) else {}
    w_org = whois.get("organization") if isinstance(whois.get("organization"), dict) else {}
    w_net = whois.get("network") if isinstance(whois.get("network"), dict) else {}
    os_info = host.get("operating_system") if isinstance(host.get("operating_system"), dict) else {}
    vulns: list[dict[str, Any]] = []
    for svc in services:
        for v in _vuln_rows(svc.get("vulns")):
            v["port"] = svc.get("port")
            vulns.append(v)
    vulns.sort(key=lambda v: (not v["kev"], -(v.get("epss") or 0), -(v.get("cvss") or 0)))
    rows = [_service_row(s) for s in services]
    forward_names = [{"name": name, "record_type": (v or {}).get("record_type"),
                      "last_seen": _ts((v or {}).get("resolve_time"))}
                     for name, v in sorted(forward.items()) if isinstance(v, dict) or v is None]
    hosting = next((n.get("hosting") for n in host.get("network") or [] if isinstance(n, dict)
                    and n.get("hosting") is not None), None)
    out = {
        **base,
        "ip": host.get("ip") or ip,
        "reverse_dns": (rdns.get("names") or [None])[0],
        "reverse_dns_hostnames": list(rdns.get("names") or []),
        "asn": asys.get("asn"),
        "autonomous_system": asys.get("name"),
        "bgp_prefix": asys.get("bgp_prefix"),
        "organization": w_org.get("name") or w_net.get("name") or _extract_org(host),
        "network_name": w_net.get("name"),
        "location_city": loc.get("city"),
        "location_country": loc.get("country"),
        "hosting": hosting,
        "operating_system": " ".join(str(os_info.get(k) or "") for k in ("vendor", "product", "version")).strip() or None,
        "service_count": host.get("service_count") or len(services),
        "sample_ports": _extract_ports(services),
        "top_services": _top_services(services),
        "services": rows,
        "forward_dns_names": forward_names,
        "vulnerabilities": {"count": len(vulns), "kev": len([v for v in vulns if v["kev"]]),
                            "per_service_cap_hit": any(len(s.get("vulns") or []) >= VULN_CAP for s in services),
                            "top": vulns[:10]} if vulns else None,
    }
    return {k: v for k, v in out.items() if v not in (None, "", [])}


# With `fields`, Censys returns ONLY the fields asked for (checked live 2026-12-24: a hit asked for
# host.services.cert.names had no ip / asn / location).  These are always added so every host / web /
# cert row keeps what normalize_hit reads; types that don't apply to a hit are ignored by Censys.
BASE_FIELDS = (
    "host.ip", "host.autonomous_system.asn", "host.autonomous_system.name", "host.location.country_code",
    "host.services.port", "host.services.protocol", "host.services.transport_protocol", "host.dns.names",
    "web.hostname", "web.port", "web.endpoints.http.html_title", "web.endpoints.http.status_code",
    "web.cert.fingerprint_sha256", "web.scan_time",
    "cert.fingerprint_sha256", "cert.names", "cert.parsed.issuer_dn", "cert.parsed.validity_period.not_before",
    "cert.parsed.validity_period.not_after", "cert.added_at",
)
FIELDS_MATCHED_NOTE = ("with fields=, Censys leaves out matched_services (which service matched the query): "
                       "the fields values carry their port instead")


def search(query: str, credentials: str, page_size: int = SAMPLE_SIZE, page_token: str | None = None,
           fields: list[str] | None = None) -> dict[str, Any]:
    """One page of a CenQL search (1 credit).  Hits normalised to host / web / cert rows."""
    body: dict[str, Any] = {"query": query, "page_size": max(1, min(int(page_size or SAMPLE_SIZE), 100))}
    if page_token:
        body["page_token"] = page_token
    if fields:
        body["fields"] = list(dict.fromkeys([*BASE_FIELDS, *fields]))
    if not org_configured():
        return {"source": "censys", "query": query, "error": "organization_id_required", "hint": ORG_REQUIRED_HINT}
    data, error = _request("POST", "/global/search/query", credentials, body=body)
    if error:
        return {"source": "censys", "query": query, "error": error, "calls_made": 1}
    result = (data or {}).get("result") or {}
    rows: list[dict[str, Any]] = []
    for hit in result.get("hits") or []:
        if isinstance(hit, dict):
            row = normalize_hit(hit)
            if fields:
                # The fields asked for, as found in the raw hit (normalize_hit keeps a fixed set).
                row["fields"] = {f: _field_values(hit, f) for f in fields}
            rows.append(row)
    total = result.get("total_hits")
    out = {"source": "censys", "query": query, "total": int(total) if isinstance(total, (int, float)) else None,
           "hits": rows, "next_page_token": result.get("next_page_token") or None, "calls_made": 1}
    if fields and any(r.get("kind") == "host" for r in rows):
        out["fields_note"] = FIELDS_MATCHED_NOTE
    return out


def normalize_hit(hit: dict[str, Any]) -> dict[str, Any]:
    if isinstance(hit.get("host_v1"), dict):
        r = hit["host_v1"].get("resource") or {}
        asys = r.get("autonomous_system") or {}
        loc = r.get("location") or {}
        services = [s for s in r.get("services") or [] if isinstance(s, dict)]
        names = list((r.get("dns") or {}).get("names") or [])
        wanted = {(m.get("port"), m.get("transport_protocol") or "tcp")
                  for m in hit["host_v1"].get("matched_services") or [] if isinstance(m, dict)}
        matched = []
        for svc in services:
            if (svc.get("port"), svc.get("transport_protocol") or "tcp") not in wanted:
                continue
            row = {"port": svc.get("port"), "transport": svc.get("transport_protocol") or "tcp",
                   "protocol": svc.get("protocol"), "scan_time": _ts(svc.get("scan_time")),
                   "ssh_host_key_sha256": _ssh_host_key(svc),
                   **_http_detail(_first_http(svc.get("endpoints")))}
            matched.append({k: v for k, v in row.items() if v not in (None, "", [])})
        out = {"kind": "host", "ip": r.get("ip"), "asn": asys.get("asn"), "as_name": asys.get("name"),
               "country": loc.get("country_code") or loc.get("country"),
               "ports": sorted({s.get("port") for s in services if isinstance(s.get("port"), int)}),
               "protocols": sorted({str(s.get("protocol")) for s in services if s.get("protocol")}),
               "dns_names": names, "link": _host_link(r["ip"]) if r.get("ip") else None}
        if matched:
            out["matched_services"] = matched
        return out
    if isinstance(hit.get("webproperty_v1"), dict):
        r = hit["webproperty_v1"].get("resource") or {}
        http = _first_http(r.get("endpoints"))
        return {"kind": "web", "hostname": r.get("hostname"), "port": r.get("port"),
                "title": http.get("html_title"), "status": http.get("status_code"),
                "software": ", ".join(_software_label(r.get("software"))) or None,
                "cert_sha256": (r.get("cert") or {}).get("fingerprint_sha256"),
                "scan_time": _ts(r.get("scan_time")),
                **{k: v for k, v in _http_detail(http).items() if k not in ("title", "status")}}
    if isinstance(hit.get("certificate_v1"), dict):
        r = hit["certificate_v1"].get("resource") or {}
        parsed = r.get("parsed") or {}
        validity = parsed.get("validity_period") or {}
        return {"kind": "cert", "fingerprint_sha256": r.get("fingerprint_sha256"), "names": list(r.get("names") or []),
                "issuer": parsed.get("issuer_dn"), "not_before": _ts(validity.get("not_before")),
                "not_after": _ts(validity.get("not_after")), "added_at": _ts(r.get("added_at")),
                "link": f"{PLATFORM_UI}/certificates/{r['fingerprint_sha256']}" if r.get("fingerprint_sha256") else None}
    return {"kind": "unknown", "keys": sorted(hit)}


def aggregate(query: str, field: str, credentials: str, buckets: int = 10) -> dict[str, Any]:
    """Counts of `field` values among hits of `query` (1 credit)."""
    if not org_configured():
        return {"source": "censys", "query": query, "error": "organization_id_required", "hint": ORG_REQUIRED_HINT}
    body = {"query": query, "field": field, "number_of_buckets": max(1, min(int(buckets or 10), 100))}
    data, error = _request("POST", "/global/search/aggregate", credentials, body=body)
    if error:
        return {"source": "censys", "query": query, "field": field, "error": error, "calls_made": 1}
    result = (data or {}).get("result") or {}
    return {"source": "censys", "query": query, "field": field, "total": result.get("total_count"),
            "other_count": result.get("other_count"),
            "buckets": [{"value": b.get("key"), "count": b.get("count")} for b in result.get("buckets") or []
                        if isinstance(b, dict)], "calls_made": 1}


def credits(credentials: str) -> dict[str, Any]:
    """Organization credit balance (free call)."""
    org_id = _read_org_id()
    if not org_id:
        return {"error": "organization_id_required"}
    data, error = _request("GET", f"/accounts/organizations/{org_id}/credits", credentials, org=False)
    if error:
        return {"error": error}
    result = (data or {}).get("result") or {}
    expiries = [e for e in result.get("credit_expirations") or [] if isinstance(e, dict)]
    return {"balance": result.get("balance"),
            "auto_replenish": bool((result.get("auto_replenish_config") or {}).get("enabled")),
            "expires": [{"balance": e.get("balance"), "expires_at": _ts(e.get("expires_at"))} for e in expiries]}


def _under(name: str, domain: str) -> bool:
    name = str(name or "").lower().lstrip("*.").rstrip(".")
    return name == domain or name.endswith("." + domain)


def _pat_domain(domain: str, credentials: str) -> dict[str, Any]:
    domain = domain.lower().rstrip(".")
    base: dict[str, Any] = {"source": "censys", "target_type": "domain", "auth_model": "pat", "domain": domain,
                            "organization_id_used": org_configured()}
    if not org_configured():
        return {**base, "error": "organization_id_required", "hint": ORG_REQUIRED_HINT}
    queries = {"web_properties": (f'web.hostname:"{domain}"', WEB_FIELDS),
               "certificates": (f'cert.names:"{domain}"', CERT_FIELDS),
               "hosts": (f'host.dns.names:"{domain}"', HOST_FIELDS)}
    out: dict[str, Any] = dict(base)
    calls = 0
    errors: list[str] = []
    subdomains: list[str] = []
    host_ips: list[dict[str, Any]] = []
    for label, (query, fields) in queries.items():
        page = search(query, credentials, page_size=SAMPLE_SIZE, fields=fields)
        calls += int(page.get("calls_made") or 0)
        if page.get("error"):
            out[f"{label}_error"] = page["error"]
            errors.append(label)
            continue
        hits = page.get("hits") or []
        if label == "hosts":
            for h in hits:
                names = [n for n in h.pop("dns_names", []) if _under(n, domain)]
                h["matching_names"] = len(names)
                h.pop("link", None)
                subdomains.extend(names[:50])
                if h.get("ip"):
                    host_ips.append({"ip": h["ip"], "asn": h.get("asn"), "country": h.get("country")})
        elif label == "web_properties":
            subdomains.extend(str(h["hostname"]) for h in hits if h.get("hostname") and _under(h["hostname"], domain))
            # The ":" match is token-based: it also finds <domain>.<other suffix> and similar names
            # (look-alikes, security proxies); keep them apart from real subdomains.
            out["other_hostnames"] = sorted({str(h["hostname"]).lower() for h in hits
                                             if h.get("hostname") and not _under(h["hostname"], domain)})
        else:
            for h in hits:
                names = h.get("names") or []
                subdomains.extend(n.lstrip("*.") for n in names if _under(n, domain))
                h["name_count"] = len(names)
                h["names"] = names[:10]
        out[label] = {"total": page.get("total"), "query": query, "sample": hits}
    seen: set[str] = set()
    subs = []
    for name in subdomains:
        name = name.lower().lstrip("*.").rstrip(".")
        if name != domain and name not in seen:
            seen.add(name)
            subs.append(name)
    out["subdomains"] = sorted(subs)
    out["censys_hosts"] = host_ips
    out["calls_made"] = calls
    out["link"] = f"{PLATFORM_UI}/search?q=" + requests.utils.quote(f'web.hostname:"{domain}"')
    if len(errors) == len(queries):
        out["error"] = out.get(f"{errors[0]}_error")
    elif errors:
        out["partial"] = True
    return out


def _pat_asn(asn: str, credentials: str) -> dict[str, Any]:
    base: dict[str, Any] = {"source": "censys", "target_type": "asn", "auth_model": "pat", "asn": int(asn),
                            "organization_id_used": org_configured()}
    query = f"host.autonomous_system.asn={int(asn)}"
    page = search(query, credentials, page_size=SAMPLE_SIZE,
                  fields=["host.ip", "host.services.port", "host.services.protocol",
                          "host.location.country_code", "host.autonomous_system.name"])
    if page.get("error"):
        return {**base, "query": query, "error": page["error"], **({"hint": page["hint"]} if page.get("hint") else {}),
                "calls_made": page.get("calls_made", 0)}
    hits = page.get("hits") or []
    sample_hosts = [{"ip": h.get("ip"), "ports": ",".join(str(p) for p in h.get("ports") or []) or None,
                     "country": h.get("country")} for h in hits if h.get("ip")]
    countries: list[str] = []
    for h in hits:
        if h.get("country") and h["country"] not in countries:
            countries.append(h["country"])
    return {**base, "query": query, "match_count": page.get("total") or len(hits),
            "autonomous_system": next((h.get("as_name") for h in hits if h.get("as_name")), None),
            "sample_hosts": sample_hosts, "sample_countries": countries[:12], "calls_made": 1,
            "link": f"{PLATFORM_UI}/search?q=" + requests.utils.quote(query)}


# ------------------------------------------------------------------ timeline (history)

# A change in any of these starts a new span.  html_assets (script/link URLs with ?v= stamps) marks a
# new build behind the same title; the body hash is kept per span but doesn't split it: pages with
# per-visit tokens or nonces would otherwise start a span on every scan (`distinct_bodies` counts them).
_SPAN_ATTRS = ("protocol", "title", "status", "server", "software", "cert_sha256", "jarm", "ssh", "ssh_host_key",
               "html_assets")
MAX_SPANS_PER_PORT = 20
_PAGE_ATTRS = ("title", "server", "html_assets")   # read from the page an HTTP scan fetched


def _event_attrs(kind: str, body: dict[str, Any]) -> tuple[str | None, dict[str, Any]]:
    scan = body.get("scan") if isinstance(body.get("scan"), dict) else {}
    port = scan.get("port")
    if not isinstance(port, int):
        return None, {}
    key = f"{port}/{scan.get('transport_protocol') or 'tcp'}"
    attrs: dict[str, Any] = {}
    if kind == "service_scanned":
        if scan.get("protocol") and scan["protocol"] != "UNKNOWN":
            attrs["protocol"] = scan["protocol"]
        ssh = scan.get("ssh") if isinstance(scan.get("ssh"), dict) else {}
        ident = ssh.get("endpoint_id") if isinstance(ssh.get("endpoint_id"), dict) else {}
        if ident.get("raw"):
            attrs["ssh"] = ident["raw"]
        host_key = _ssh_host_key(scan)
        if host_key:  # a new key on the same port = reinstall / replaced server (splits the span)
            attrs["ssh_host_key"] = host_key
    elif kind == "endpoint_scanned":
        http = scan.get("http") if isinstance(scan.get("http"), dict) else {}
        if http:
            attrs["protocol"] = "HTTP"
            title = http.get("html_title")
            if not title:
                for tag in http.get("html_tags") or []:
                    m = re.match(r"(?is)<title>(.*?)</title>", str(tag))
                    if m:
                        title = m.group(1).strip()
                        break
            if title:
                attrs["title"] = title[:200]
            if http.get("status_code"):
                attrs["status"] = http["status_code"]
            server = _header(http, "Server")
            if server:
                attrs["server"] = server
            detail = _http_detail(http)
            if detail.get("body_sha256"):
                attrs["body_sha256"] = detail["body_sha256"]
            if detail.get("html_assets"):
                attrs["html_assets"] = detail["html_assets"]
    elif kind == "jarm_scanned":
        fp = str(scan.get("fingerprint") or "")
        if fp and set(fp) != {"0"}:
            attrs["jarm"] = fp
    tls = scan.get("tls") if isinstance(scan.get("tls"), dict) else {}
    if tls.get("fingerprint_sha256"):
        attrs["cert_sha256"] = tls["fingerprint_sha256"]
    software = _software_label(scan.get("software"))
    if software:
        attrs["software"] = ", ".join(software)
    return key, attrs


def summarize_timeline(events: list[dict[str, Any]]) -> dict[str, Any]:
    """Events (any order) -> per-port spans, forward/reverse DNS spans, change list."""
    rows: list[tuple[str, str, dict[str, Any]]] = []
    for e in events:
        res = e.get("resource") if isinstance(e.get("resource"), dict) else e
        when = _ts(res.get("event_time"))
        for kind, body in res.items():
            if kind != "event_time" and isinstance(body, dict) and when:
                rows.append((when, kind, body))
    rows.sort(key=lambda r: r[0])
    counts: dict[str, int] = {}
    ports: dict[str, list[dict[str, Any]]] = {}
    fwd: dict[str, dict[str, Any]] = {}
    rev: dict[str, dict[str, Any]] = {}
    changes: list[dict[str, Any]] = []
    for when, kind, body in rows:
        counts[kind] = counts.get(kind, 0) + 1
        if kind == "forward_dns_resolved":
            name = str(body.get("name") or "").lower().rstrip(".")
            if name:
                item = fwd.setdefault(name, {"name": name, "first_seen": when, "last_seen": when, "resolutions": 0})
                item["last_seen"] = when
                item["resolutions"] += 1
            continue
        if kind == "reverse_dns_resolved":
            for name in body.get("names") or []:
                name = str(name).lower().rstrip(".")
                item = rev.setdefault(name, {"name": name, "first_seen": when, "last_seen": when})
                item["last_seen"] = when
            continue
        if kind in ("location_updated", "route_updated", "whois_updated"):
            detail = body.get("location") or body.get("route") or body.get("whois") or body
            changes.append({"time": when, "type": kind, "detail": _short(detail)})
            continue
        key, attrs = _event_attrs(kind, body)
        if not key or (kind == "jarm_scanned" and not attrs):
            continue  # an all-zero JARM means nothing answered TLS: not an observation of the port
        if isinstance(body.get("diff"), dict) and body["diff"]:
            changes.append({"time": when, "type": "service_changed", "port": key,
                            "fields": sorted(body["diff"])[:20]})
        spans = ports.setdefault(key, [])
        span = spans[-1] if spans else None
        clash = span is not None and any(a in span and a in attrs and span[a] != attrs[a] for a in _SPAN_ATTRS)
        if span is None or clash:
            if clash:
                changed = [a for a in _SPAN_ATTRS if a in span and a in attrs and span[a] != attrs[a]]
                changes.append({"time": when, "type": "service_changed", "port": key,
                                "fields": changed, "before": {a: span[a] for a in changed},
                                "after": {a: attrs[a] for a in changed}})
                carried = {a: span[a] for a in _SPAN_ATTRS if a in span and a not in attrs}
                if kind == "endpoint_scanned" and attrs.get("protocol") == "HTTP":
                    # an HTTP scan saw the whole page: a title / server / build file it lacks is not on
                    # the new page (a nginx 400 page must not inherit the panel's assets)
                    carried = {a: v for a, v in carried.items() if a not in _PAGE_ATTRS}
            else:
                carried = {}
            span = {"first_seen": when, "last_seen": when, "observations": 0, **carried}
            spans.append(span)
        span.update(attrs)
        if attrs.get("body_sha256"):
            span.setdefault("_bodies", set()).add(attrs["body_sha256"])
        span["last_seen"] = when
        span["observations"] += 1
    for key in list(ports):
        spans = ports[key]
        for span in spans:
            bodies = span.pop("_bodies", None)
            if bodies:
                span["distinct_bodies"] = len(bodies)
        if len(spans) > MAX_SPANS_PER_PORT:
            ports[key] = spans[-MAX_SPANS_PER_PORT:]
    return {"event_counts": counts, "ports": ports,
            "forward_dns": sorted(fwd.values(), key=lambda x: x["last_seen"], reverse=True),
            "reverse_dns": sorted(rev.values(), key=lambda x: x["last_seen"], reverse=True),
            "changes": changes[-100:]}


def _short(value: Any, limit: int = 300) -> Any:
    text = str(value)
    return value if len(text) <= limit else text[:limit] + "..."


def timeline(ip: str, credentials: str, start: str, end: str, max_pages: int = 6) -> dict[str, Any]:
    """Walk the host timeline from `start` (newer, RFC 3339) back to `end` (older), up to
    max_pages pages of 100 events (1 credit each)."""
    base: dict[str, Any] = {"source": "censys", "ip": ip, "window": {"from": end, "to": start},
                            "link": _host_link(ip)}
    if not org_configured():
        return {**base, "error": "organization_id_required", "hint": ORG_REQUIRED_HINT}
    events: list[dict[str, Any]] = []
    cursor, pages, complete, error = start, 0, False, ""
    covered_to: str | None = None
    while pages < max(1, int(max_pages)):
        data, error = _request("GET", f"/global/asset/host/{ip}/timeline", credentials,
                               params={"start_time": cursor, "end_time": end}, timeout=TIMELINE_TIMEOUT)
        pages += 1
        if error:
            break
        result = (data or {}).get("result") or {}
        page = [e for e in result.get("events") or [] if isinstance(e, dict)]
        events.extend(page)
        scanned_to = _ts(result.get("scanned_to"))
        if not page or len(page) < TIMELINE_PAGE_EVENTS or not scanned_to or scanned_to <= _ts(end) \
                or scanned_to >= (_ts(cursor) or ""):
            complete = True
            covered_to = _ts(end) if (not page or len(page) < TIMELINE_PAGE_EVENTS) else scanned_to
            break
        covered_to = scanned_to
        cursor = scanned_to
    out = {**base, **summarize_timeline(events), "events": len(events), "pages": pages, "calls_made": pages,
           "covered_back_to": covered_to or (_ts(end) if complete else None), "complete": complete}
    if error:
        if events:
            out["partial"] = True
            out["page_error"] = error
        else:
            out["error"] = error
    return out
