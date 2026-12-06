"""crt.sh certificate-transparency search (keyless; never contacts the domain).

crt.sh is slow (10-30 s for a busy domain) and sometimes answers 502/503 under load: one retry.
Verified live 2026-12-05: `?q=%.<domain>&output=json[&exclude=expired]` returns one row per
(certificate, matching identity) with issuer_name, common_name, name_value (SANs, newline
separated), id, not_before, not_after, serial_number.
"""

from __future__ import annotations

import re
import time
from typing import Any

import requests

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


def search(domain: str, include_expired: bool = False) -> dict[str, Any]:
    params = {"q": f"%.{domain}", "output": "json"}
    if not include_expired:
        params["exclude"] = "expired"
    rows: Any = None
    error = None
    for attempt in (1, 2):
        try:
            r = requests.get(URL, params=params, timeout=TIMEOUT, headers={"accept": "application/json"})
        except requests.RequestException as exc:
            error = f"crt.sh: {type(exc).__name__}"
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
            item["certificates"] += 1
            if cert["not_before"] and (not item["first_seen"] or cert["not_before"] < item["first_seen"]):
                item["first_seen"] = cert["not_before"]
            if cert["not_after"] and (not item["last_seen"] or cert["not_after"] > item["last_seen"]):
                item["last_seen"] = cert["not_after"]
                item["last_cert_id"] = cert["id"]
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
