"""crt.sh certificate-transparency search (keyless; never contacts the domain).

crt.sh is slow (10-30 s for a busy domain) and often answers 502/503 (or 404) under load: one retry
after a fast failure, none after a timeout.  When it still fails, Cert Spotter (SSLMate's keyless
API, rate-limited) supplies the first page of issuances in the same shape (`source: certspotter`,
`crtsh_error` kept).  Measured 2026-12-07: crt.sh answered 1 of 8 tries; Cert Spotter every time.
Verified live 2026-12-05: `?q=%.<domain>&output=json[&exclude=expired]` returns one row per
(certificate, matching identity) with issuer_name, common_name, name_value (SANs, newline
separated), id, not_before, not_after, serial_number.
"""

from __future__ import annotations

import re
import time
from typing import Any

import requests

from ._shared import request_error

URL = "https://crt.sh/"
TIMEOUT = (6, 90)
MAX_CERTS = 5000


_RDN_RE = re.compile(r'(?:^|,)\s*([A-Za-z.]+)=("(?:[^"\\]|\\.)*"|[^,]*)')


def _issuer_org(issuer: str) -> str:
    """O= of an issuer DN; handles quoted values with commas (O="Cloudflare, Inc.")."""
    for key, value in _RDN_RE.findall(str(issuer or "")):
        if key == "O":
            value = value.strip()
            return value[1:-1].replace('\\"', '"') if value.startswith('"') and value.endswith('"') else value
    return str(issuer or "")[:80]


CERTSPOTTER_URL = "https://api.certspotter.com/v1/issuances"
CERTSPOTTER_TIMEOUT = (6, 30)


def _certspotter(domain: str) -> tuple[dict[int, dict[str, Any]], str | None]:
    try:
        r = requests.get(CERTSPOTTER_URL, timeout=CERTSPOTTER_TIMEOUT, params=[
            ("domain", domain), ("include_subdomains", "true"), ("expand", "dns_names"), ("expand", "issuer")])
    except requests.RequestException as exc:
        return {}, request_error("certspotter", exc)
    if r.status_code == 429:
        return {}, "certspotter: rate limited (keyless quota), retry later"
    if r.status_code >= 400:
        return {}, f"certspotter: http {r.status_code}"
    try:
        rows = r.json()
    except ValueError:
        return {}, "certspotter: invalid JSON"
    certs: dict[int, dict[str, Any]] = {}
    for i, row in enumerate(rows if isinstance(rows, list) else []):
        if not isinstance(row, dict):
            continue
        issuer = row.get("issuer") or {}
        certs[i] = {"id": row.get("id"), "sha256": row.get("cert_sha256"),
                    "issuer": _issuer_org(issuer.get("name")) if issuer.get("name") else str(issuer.get("friendly_name") or ""),
                    "not_before": str(row.get("not_before") or "").rstrip("Z") or None,
                    "not_after": str(row.get("not_after") or "").rstrip("Z") or None,
                    "serial": None,
                    "names": {str(n).strip().lower().rstrip(".") for n in row.get("dns_names") or [] if n}}
    return certs, None


def search(domain: str, include_expired: bool = False, timeout: tuple[float, float] = TIMEOUT,
           fallback: bool = True) -> dict[str, Any]:
    params = {"q": f"%.{domain}", "output": "json"}
    if not include_expired:
        params["exclude"] = "expired"
    rows: Any = None
    error = None
    for attempt in (1, 2):
        try:
            r = requests.get(URL, params=params, timeout=timeout, headers={"accept": "application/json"})
        except requests.Timeout:
            error = "crt.sh: timed out"
            break  # a slow crt.sh stays slow: don't wait twice
        except requests.RequestException as exc:
            error = request_error("crt.sh", exc)
        else:
            if r.status_code < 400:
                try:
                    rows = r.json()
                    error = None
                    break
                except ValueError:
                    error = "crt.sh: invalid JSON (overloaded?)"
            else:
                error = f"crt.sh: http {r.status_code}"
        if attempt == 1:
            time.sleep(2)
    if error:
        if fallback:
            certs, cs_error = _certspotter(domain)
            if not cs_error:
                out = _summarize(domain, certs, include_expired)
                out.update(source="certspotter", crtsh_error=error, truncated=False,
                           certspotter_note="first page of Cert Spotter issuances (crt.sh was unavailable)")
                return out
            error = f"{error}; {cs_error}"
        return {"source": "crtsh", "domain": domain, "error": error}
    rows = rows if isinstance(rows, list) else []
    certs: dict[int, dict[str, Any]] = {}
    for row in rows[:MAX_CERTS * 4]:
        if not isinstance(row, dict) or row.get("id") is None:
            continue
        cert = certs.setdefault(int(row["id"]), {
            "id": int(row["id"]), "issuer": _issuer_org(row.get("issuer_name")),
            "not_before": row.get("not_before"), "not_after": row.get("not_after"),
            "serial": row.get("serial_number"), "names": set()})
        for name in [row.get("common_name"), *str(row.get("name_value") or "").splitlines()]:
            name = str(name or "").strip().lower().rstrip(".")
            if name and " " not in name and "." in name:
                cert["names"].add(name)
        if len(certs) >= MAX_CERTS:
            break
    return _summarize(domain, certs, include_expired)


def _summarize(domain: str, certs: dict[Any, dict[str, Any]], include_expired: bool) -> dict[str, Any]:
    apex = domain.lower()
    names: dict[str, dict[str, Any]] = {}
    co_names: dict[str, dict[str, Any]] = {}
    issuers: dict[str, int] = {}
    for cert in certs.values():
        issuers[cert["issuer"]] = issuers.get(cert["issuer"], 0) + 1
        outside = [n for n in cert["names"] if not (n.lstrip("*.") == apex or n.lstrip("*.").endswith("." + apex))]
        for n in cert["names"]:
            bucket = co_names if n in outside else names
            item = bucket.setdefault(n, {"name": n, "first_seen": cert["not_before"], "last_seen": cert["not_after"],
                                         "certificates": 0, "last_cert_id": cert["id"], "issuers": []})
            if cert.get("sha256") and "last_cert_sha256" not in item:
                item["last_cert_sha256"] = cert["sha256"]
            item["certificates"] += 1
            if cert["not_before"] and (not item["first_seen"] or cert["not_before"] < item["first_seen"]):
                item["first_seen"] = cert["not_before"]
            if cert["not_after"] and (not item["last_seen"] or cert["not_after"] > item["last_seen"]):
                item["last_seen"] = cert["not_after"]
                item["last_cert_id"] = cert["id"]
                if cert.get("sha256"):
                    item["last_cert_sha256"] = cert["sha256"]
            if cert["issuer"] not in item["issuers"]:
                item["issuers"].append(cert["issuer"])
            if bucket is co_names:
                item["shared_cert_names"] = max(item.get("shared_cert_names", 0), len(outside))
    order = lambda d: sorted(d.values(), key=lambda x: str(x.get("last_seen") or ""), reverse=True)  # noqa: E731
    return {"source": "crtsh", "domain": domain, "include_expired": include_expired,
            "certificate_count": len(certs), "truncated": len(certs) >= MAX_CERTS,
            "names": order(names), "wildcards": sorted(n for n in names if n.startswith("*.")),
            "co_certificate_names": order(co_names),
            "issuers": dict(sorted(issuers.items(), key=lambda kv: -kv[1]))}


# ---------------------------------------------------------------------------
# Enrichment adapter: free, so the web UI runs it on every domain and `enrich all` includes it.

NAMES_CAP = 200
# The automatic run (every web domain query, `enrich all`) waits less than the ct_search tool.
ENRICH_TIMEOUT = (6, 25)


def run(target: str, key: str | None = None) -> dict[str, Any]:
    from urllib.parse import urlparse

    from ._shared import classify_target

    target_type, value = classify_target(target)
    if target_type == "url":
        value = (urlparse(value).hostname or "").lower()
        target_type = "domain" if value else target_type
    if target_type != "domain":
        return {"error": f"unsupported_target_type:{target_type}"}
    out = search(value.lstrip("*.").rstrip("."), timeout=ENRICH_TIMEOUT)
    if out.get("error"):
        return out
    names = out.get("names") or []
    co_names = out.get("co_certificate_names") or []
    out["name_count"] = len(names)
    out["co_certificate_name_count"] = len(co_names)
    def row(n: dict[str, Any], link: bool) -> dict[str, Any]:
        r = {k: v for k, v in n.items() if k not in ("last_cert_id", "last_cert_sha256")}
        r["issuers"] = ", ".join(n.get("issuers") or [])
        if link:  # crt.sh finds a certificate by SHA256 too, so Cert Spotter rows link there as well
            r["cert"] = (f"https://crt.sh/?sha256={n['last_cert_sha256']}" if n.get("last_cert_sha256")
                         else f"https://crt.sh/?id={n['last_cert_id']}")
        return r
    # Distinct keys from search()'s names/co_certificate_names, so entity extraction can map them.
    out.pop("names", None)
    out.pop("co_certificate_names", None)
    out["ct_names"] = [row(n, True) for n in names[:NAMES_CAP]]
    out["ct_co_certificate_names"] = [row(n, False) for n in co_names[:NAMES_CAP]]
    if len(names) > NAMES_CAP or len(co_names) > NAMES_CAP:
        out["names_truncated"] = True
    out["link"] = f"https://crt.sh/?q=%25.{value}"
    return out


def summary(payload: dict[str, Any]) -> str:
    if payload.get("error"):
        return f"crtsh: {payload['error']}"
    top = next(iter(payload.get("issuers") or {}), "-")
    return (f"crtsh certs={payload.get('certificate_count', 0)} names={payload.get('name_count', 0)} "
            f"wildcards={len(payload.get('wildcards') or [])} top_issuer={top}")
