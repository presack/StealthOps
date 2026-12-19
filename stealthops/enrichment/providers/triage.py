"""Recorded Future Triage (tria.ge) public sandbox, TRIAGE_API_KEY.

Passive: searches and reads reports of samples others submitted; nothing is submitted from here.
Built from the public API documentation (https://tria.ge/docs/) WITHOUT a key to check against:
field names are read tolerantly, and every shape below still needs a live check.

API v0, `Authorization: Bearer <key>`:
- GET /search?query=<q>&limit=N   -> {data: [sample], next}; queries such as sha256:<h>, md5:<h>,
                                     sha1:<h>, domain:<d>, ip:<a>, url:<u>, family:<f>
- GET /samples/<id>/overview.json -> sample (hashes, score, target), analysis (score, family, tags),
                                     targets (signatures with ATT&CK ids, iocs urls/domains/ips),
                                     extracted (malware configs: family, c2, botnet, campaign,
                                     version, mutex, keys; dropper urls; credentials)
Sample page: https://tria.ge/<id>.  Triage's strength over the other sandboxes is the extracted
malware configuration (C2 servers, botnet / campaign ids) from its family parsers.

run(target, key)       domain / IP / URL: samples whose analysis contacted it (1 call)
file_report(hash, key) hash: newest reported sample's overview (2 calls)
"""

from __future__ import annotations

import os
import re
from typing import Any
from urllib.parse import quote

import requests

from ._shared import classify_target, short_http_error

API = os.environ.get("TRIAGE_API_ROOT", "https://tria.ge/api/v0").rstrip("/")
WEB = "https://tria.ge"
TIMEOUT = (6, 30)
ROW_CAP = 25
SEARCH_LIMIT = 50
_HASH_KIND = {32: "md5", 40: "sha1", 64: "sha256", 128: "sha512"}
_HASH_RE = re.compile(r"^[a-f0-9]+$")


def _request(path: str, key: str, calls: list[str], params: dict[str, Any] | None = None) -> tuple[Any, str]:
    calls.append(path)
    try:
        response = requests.get(f"{API}{path}", params=params, timeout=TIMEOUT,
                                headers={"Authorization": f"Bearer {key}", "accept": "application/json"})
    except Exception as exc:
        return None, (str(exc).splitlines() or [exc.__class__.__name__])[0][:200]
    if response.status_code == 404:
        return None, "not_found"
    if response.status_code >= 400:
        return None, short_http_error(response)
    try:
        return response.json(), ""
    except ValueError:
        return None, "unexpected_non_json_response"


def sample_link(sample_id: str) -> str:
    return f"{WEB}/{sample_id}"


def _list(value: Any) -> list[Any]:
    if value is None:
        return []
    return value if isinstance(value, list) else [value]


def _strs(value: Any, cap: int = 50) -> list[str]:
    out: list[str] = []
    for item in _list(value):
        text = str(item or "").strip()
        if text and text not in out:
            out.append(text)
    return out[:cap]


def _sample_row(s: dict[str, Any]) -> dict[str, Any]:
    sid = str(s.get("id") or "")
    row = {
        "id": sid or None, "submitted": s.get("submitted") or s.get("created"),
        "status": s.get("status"), "kind": s.get("kind"),
        "name": str(s.get("filename") or s.get("target") or s.get("url") or "")[:200] or None,
        "score": s.get("score"), "family": ", ".join(_strs(s.get("family"), 5)) or None,
        "tags": _strs(s.get("tags"), 10) or None, "sha256": s.get("sha256"),
        "link": sample_link(sid) if sid else None,
    }
    return {k: v for k, v in row.items() if v not in (None, "", [])}


def search(query: str, key: str, limit: int = SEARCH_LIMIT) -> dict[str, Any]:
    calls: list[str] = []
    body, error = _request("/search", key, calls, {"query": query, "limit": limit})
    out: dict[str, Any] = {"query": query, "calls_made": len(calls)}
    if error:
        out["error"] = error
        return out
    rows = [r for r in _list((body or {}).get("data")) if isinstance(r, dict)]
    out["samples"] = [_sample_row(r) for r in rows]
    out["more"] = bool((body or {}).get("next"))
    return out


def run(target: str, key: str) -> dict[str, Any]:
    target_type, normalized = classify_target(target)
    if target_type not in ("ip", "domain", "url"):
        return {"source": "triage", "target_type": target_type, "error": "unsupported_target_type"}
    field = {"ip": "ip", "domain": "domain", "url": "url"}[target_type]
    found = search(f"{field}:{normalized}", key)
    out: dict[str, Any] = {"source": "triage", "target_type": target_type, "query": found["query"],
                           "calls_made": found["calls_made"],
                           "search_link": f"{WEB}/s?q={quote(found['query'])}"}
    if found.get("error"):
        out["error"] = found["error"]
        return out
    samples = sorted(found["samples"], key=lambda r: str(r.get("submitted") or ""), reverse=True)
    families: dict[str, int] = {}
    for r in samples:
        for fam in _strs((r.get("family") or "").split(", ")):
            families[fam] = families.get(fam, 0) + 1
    high = [r for r in samples if isinstance(r.get("score"), (int, float)) and r["score"] >= 8]
    out.update(sample_count=len(samples), high_score_count=len(high),
               families=dict(sorted(families.items(), key=lambda kv: -kv[1])[:10]), samples=samples[:ROW_CAP])
    if found.get("more"):
        out["note"] = f"more than {SEARCH_LIMIT} samples: the newest page is shown"
    if high or families:
        out["risk"] = "medium"
    return out


def summary(payload: dict[str, Any]) -> str:
    if payload.get("error"):
        return f"Triage: {payload['error']}"
    if "sample_count" in payload:
        fams = ", ".join(list(payload.get("families") or {})[:3])
        return (f"Triage: {payload.get('sample_count', 0)} sandbox samples ({payload.get('high_score_count', 0)} "
                f"scored 8+{'; ' + fams if fams else ''})")
    return "Triage: no data"


# --------------------------------------------------------------------------- file report

def _config(item: dict[str, Any]) -> dict[str, Any] | None:
    """One extracted malware configuration (Triage's family parsers)."""
    cfg = item.get("config") if isinstance(item.get("config"), dict) else None
    out: dict[str, Any] = {}
    if cfg:
        keys = []
        for k in _list(cfg.get("keys"))[:10]:
            if isinstance(k, dict):
                keys.append({"kind": k.get("kind"), "key": k.get("key"),
                             "value": str(k.get("value") or "")[:200] or None})
        attr = cfg.get("attr") if isinstance(cfg.get("attr"), dict) else {}
        out = {k: v for k, v in {
            "family": cfg.get("family"), "rule": cfg.get("rule"), "c2": _strs(cfg.get("c2")),
            "decoy": _strs(cfg.get("decoy"), 20), "botnet": cfg.get("botnet"), "campaign": cfg.get("campaign"),
            "version": cfg.get("version"), "mutex": _strs(cfg.get("mutex"), 10), "dns": _strs(cfg.get("dns"), 20),
            "listen_addr": cfg.get("listen_addr"), "listen_port": cfg.get("listen_port"),
            "keys": [{a: b for a, b in k.items() if b} for k in keys] or None,
            "attributes": {str(a)[:60]: str(b)[:200] for a, b in list(attr.items())[:20]} or None,
        }.items() if v not in (None, "", [], {})}
    dropper = item.get("dropper") if isinstance(item.get("dropper"), dict) else None
    if dropper:
        urls = [str(u.get("url") if isinstance(u, dict) else u) for u in _list(dropper.get("urls"))]
        out["dropper"] = {k: v for k, v in {"family": dropper.get("family"), "language": dropper.get("language"),
                                             "urls": [u for u in urls if u][:20]}.items() if v}
    creds = item.get("credentials") if isinstance(item.get("credentials"), dict) else None
    if creds:  # exfiltration accounts (SMTP/FTP/Telegram): host and user only, never the password
        out["credentials"] = {k: v for k, v in {"protocol": creds.get("protocol"), "host": creds.get("host"),
                                                 "port": creds.get("port"), "username": creds.get("username"),
                                                 "email_to": creds.get("email_to")}.items() if v}
    if not out:
        return None
    out["tasks"] = _strs(item.get("tasks"), 5) or None
    return {k: v for k, v in out.items() if v}


def _overview(ov: dict[str, Any], sample_id: str) -> dict[str, Any]:
    sample = ov.get("sample") if isinstance(ov.get("sample"), dict) else {}
    analysis = ov.get("analysis") if isinstance(ov.get("analysis"), dict) else {}
    targets = [t for t in _list(ov.get("targets")) if isinstance(t, dict)]
    signatures: list[dict[str, Any]] = []
    seen_sig: set[str] = set()
    for sig in _list(ov.get("signatures")) + [s for t in targets for s in _list(t.get("signatures"))]:
        if not isinstance(sig, dict):
            continue
        name = str(sig.get("name") or sig.get("label") or "")
        if not name or name in seen_sig:
            continue
        seen_sig.add(name)
        signatures.append({k: v for k, v in {"name": name[:200], "score": sig.get("score"),
                                              "attck": _strs(sig.get("ttp"), 5) or None,
                                              "tags": _strs(sig.get("tags"), 5) or None}.items() if v not in (None, "")})
    signatures.sort(key=lambda s: -(s.get("score") or 0))
    iocs: dict[str, list[str]] = {"domains": [], "ips": [], "urls": []}
    for source in [sample.get("iocs")] + [t.get("iocs") for t in targets]:
        if isinstance(source, dict):
            for kind in iocs:
                for value in _strs(source.get(kind), 200):
                    if value not in iocs[kind]:
                        iocs[kind].append(value)
    configs = [c for c in (_config(x) for x in _list(ov.get("extracted")) if isinstance(x, dict)) if c]
    families = _strs(analysis.get("family"), 10) or sorted({c["family"] for c in configs if c.get("family")})
    out = {
        "id": sample_id, "link": sample_link(sample_id),
        "score": analysis.get("score", sample.get("score")), "family": families or None,
        "tags": _strs(analysis.get("tags"), 20) or None,
        "target": str(sample.get("target") or "")[:200] or None, "size": sample.get("size"),
        "md5": sample.get("md5"), "sha1": sample.get("sha1"), "sha256": sample.get("sha256"),
        "ssdeep": sample.get("ssdeep"), "created": sample.get("created"), "completed": sample.get("completed"),
        "signatures": signatures[:ROW_CAP], "signature_count": len(signatures),
        "attack_techniques": sorted({t for s in signatures for t in s.get("attck") or []})[:40] or None,
        "contacted_domains": iocs["domains"][:50], "contacted_ips": iocs["ips"][:50], "urls": iocs["urls"][:50],
        "malware_configs": configs[:10],
    }
    return {k: v for k, v in out.items() if v not in (None, "", [])}


def file_report(file_hash: str, key: str) -> dict[str, Any]:
    """Newest reported sample with this hash, and its overview (malware configs included)."""
    value = str(file_hash or "").strip().lower()
    kind = _HASH_KIND.get(len(value))
    if not kind or not _HASH_RE.match(value):
        return {"source": "triage", "error": "file_hash must be an MD5, SHA-1, SHA-256 or SHA-512"}
    found = search(f"{kind}:{value}", key, limit=20)
    out: dict[str, Any] = {"source": "triage", "calls_made": found["calls_made"]}
    if found.get("error"):
        out["error"] = found["error"]
        return out
    samples = sorted(found["samples"], key=lambda r: str(r.get("submitted") or ""), reverse=True)
    reported = [s for s in samples if str(s.get("status") or "reported") == "reported"]
    if not samples:
        out["found"] = False
        return out
    out.update(found=True, submissions=len(samples), other_submissions=[s["link"] for s in samples[1:6] if s.get("link")])
    if not reported:
        out["report_error"] = "no finished analysis yet (status: " + str(samples[0].get("status")) + ")"
        out["sample"] = samples[0]
        return out
    sid = reported[0]["id"]
    calls: list[str] = []
    ov, error = _request(f"/samples/{sid}/overview.json", key, calls)
    out["calls_made"] += len(calls)
    if error or not isinstance(ov, dict):
        out["report_error"] = f"overview: {error or 'unexpected answer'}"
        out["sample"] = reported[0]
        return out
    out["report"] = _overview(ov, sid)
    return out
