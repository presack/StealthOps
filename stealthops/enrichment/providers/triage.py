"""Recorded Future Triage (tria.ge) public sandbox, TRIAGE_API_KEY.

Passive: searches and reads reports of samples others submitted; nothing is submitted from here.

API v0, `Authorization: Bearer <key>` (shapes checked live 2026-12-24 with a researcher key; no
rate-limit headers are sent):
- GET /search?query=<q>&limit=N[&offset=<next>] -> {data: [{id, status, kind, filename, submitted,
  completed, sha256}], next}.  Rows carry NO score / family / tags.  `next` is set even on a short
  last page, so "more" = a full page.  Fields that work: sha256/sha1/md5, domain, ip, family, tag;
  tlsh / ssdeep / imphash answer INVALID_QUERY; url: took > 60 s (not used: URL targets search
  their host).  ip: finds config / C2 IPs and some contacts only: CDN and many contacted IPs of a
  day-old sample gave 0, so zero hits mean little for an IP.
- GET /samples/<id>/summary -> {score, tasks: {<id>-<task>: {kind, status, score, tags}}} (~1 s);
  family comes from "family:<x>" tags.
- GET /samples/<id>/overview.json -> sample (md5/sha1/sha256/sha512, ssdeep, tlsh, size, created,
  completed), analysis (score, family, tags), signatures (name, score, tags, desc, ttp,
  indicators), targets (iocs domains/ips/urls, signatures), tasks {<id>-<task>: {kind, status, ...}},
  extracted [{config {family, rule, c2, botnet, version, mutex, keys, attr}, dropper, credentials,
  resource, tasks}]
- GET /samples/<id>/<task>/report_triage.json (behavioral tasks) -> network.flows [{dst "ip:port",
  proto, protocols, domain, procid, tx/rx bytes}], network.requests [{flow, dns_request,
  dns_response {answers [{name, type, value}]}, http_request {method, url}, http_response}],
  processes [{procid, image, cmd, orig}], analysis.ttp
Sample page: https://tria.ge/<id>.  Triage's strength over the other sandboxes is the extracted
malware configuration (C2 servers, botnet / campaign ids) from its family parsers.

run(target, key)       domain / IP / URL: samples whose analysis contacted it (1 search + a summary
                       for each of the ENRICH_SAMPLES newest reported samples)
file_report(hash, key) hash: newest reported sample's overview + its behavioral reports' network
                       (1 search + 1 overview + up to MAX_TASK_REPORTS reports)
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
ENRICH_SAMPLES = 5        # summaries fetched per domain / IP search (score, family, tags)
MAX_TASK_REPORTS = 2      # behavioral task reports read per file report
SCAN_THRESHOLD = 100      # more distinct connections than this = scanning / worm spreading
IP_INDEX_NOTE = ("Triage's ip: search finds config / C2 IPs and only some contacted IPs (CDN and many "
                 "contacted addresses are not indexed): no hits says little")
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


def _families_from_tags(tags: list[str]) -> list[str]:
    return [t.split(":", 1)[1] for t in tags if t.startswith("family:") and t.split(":", 1)[1]]


def _parallel(fn: Any, items: list[Any], workers: int = 4) -> list[Any]:
    if len(items) <= 1:
        return [fn(i) for i in items]
    from concurrent.futures import ThreadPoolExecutor
    from contextvars import copy_context
    with ThreadPoolExecutor(max_workers=min(workers, len(items))) as pool:
        return [f.result() for f in [pool.submit(copy_context().run, fn, i) for i in items]]


def enrich(rows: list[dict[str, Any]], key: str, calls: list[str], count: int = ENRICH_SAMPLES) -> int:
    """Score / tags / family for the first `count` reported rows (search rows carry none): one
    /summary call each.  Returns how many rows were enriched."""
    todo = [r for r in rows if r.get("id") and str(r.get("status") or "reported") == "reported"][:count]

    def one(row: dict[str, Any]) -> tuple[Any, str, list[str]]:
        local: list[str] = []
        body, err = _request(f"/samples/{row['id']}/summary", key, local)
        return body, err, local
    done = 0
    for row, (body, err, local) in zip(todo, _parallel(one, todo)):
        calls.extend(local)
        if err or not isinstance(body, dict):
            continue
        tags: list[str] = []
        for task in (body.get("tasks") or {}).values():
            if isinstance(task, dict):
                tags += [t for t in _strs(task.get("tags"), 30) if t not in tags]
        if body.get("score") is not None:
            row["score"] = body["score"]
        if tags:
            row["tags"] = tags[:10]
            fams = _families_from_tags(tags)
            if fams:
                row["family"] = ", ".join(fams[:5])
        done += 1
    return done


def search(query: str, key: str, limit: int = SEARCH_LIMIT, enrich_count: int = 0,
           offset: str | None = None) -> dict[str, Any]:
    calls: list[str] = []
    params: dict[str, Any] = {"query": query, "limit": limit}
    if offset:
        params["offset"] = offset
    body, error = _request("/search", key, calls, params)
    out: dict[str, Any] = {"query": query}
    if error:
        out.update(error=error, calls_made=len(calls))
        return out
    rows = [r for r in _list((body or {}).get("data")) if isinstance(r, dict)]
    out["samples"] = [_sample_row(r) for r in rows]
    out["more"] = len(rows) >= limit and bool((body or {}).get("next"))
    if out["more"]:
        out["next"] = (body or {}).get("next")
    if enrich_count:
        out["enriched"] = enrich(out["samples"], key, calls, enrich_count)
    out["calls_made"] = len(calls)
    return out


def run(target: str, key: str) -> dict[str, Any]:
    target_type, normalized = classify_target(target)
    if target_type not in ("ip", "domain", "url"):
        return {"source": "triage", "target_type": target_type, "error": "unsupported_target_type"}
    query_value = normalized
    if target_type == "url":   # url: searches took over a minute (live): search the URL's host
        from urllib.parse import urlsplit
        host = (urlsplit(normalized if "://" in normalized else "http://" + normalized).hostname or "").lower()
        query_value = host
    field = "ip" if target_type == "ip" or (target_type == "url" and classify_target(query_value)[0] == "ip") \
        else "domain"
    found = search(f"{field}:{query_value}", key, enrich_count=ENRICH_SAMPLES)
    out: dict[str, Any] = {"source": "triage", "target_type": target_type, "query": found["query"],
                           "calls_made": found["calls_made"],
                           "search_link": f"{WEB}/s?q={quote(found['query'])}"}
    if found.get("error"):
        out["error"] = found["error"]
        return out
    samples = sorted(found["samples"], key=lambda r: str(r.get("submitted") or ""), reverse=True)
    scored = [r for r in samples if isinstance(r.get("score"), (int, float))]
    families: dict[str, int] = {}
    for r in scored:
        for fam in _strs((r.get("family") or "").split(", ")):
            families[fam] = families.get(fam, 0) + 1
    high = [r for r in scored if r["score"] >= 8]
    out.update(sample_count=len(samples), scored_count=len(scored), high_score_count=len(high),
               families=dict(sorted(families.items(), key=lambda kv: -kv[1])[:10]), samples=samples[:ROW_CAP])
    notes = []
    if target_type == "url":
        notes.append(f"searched the URL's host ({field}:{query_value}): Triage's url: search is too slow")
    if found.get("more"):
        notes.append(f"more than {SEARCH_LIMIT} samples: the newest page is shown")
    if len(samples) > len(scored):
        notes.append(f"score and family read for the {len(scored)} newest reported samples")
    if field == "ip" and not samples:
        notes.append(IP_INDEX_NOTE)
    if notes:
        out["note"] = "; ".join(notes)
    return out


def summary(payload: dict[str, Any]) -> str:
    if payload.get("error"):
        return f"Triage: {payload['error']}"
    if "sample_count" in payload:
        fams = ", ".join(list(payload.get("families") or {})[:3])
        scored = payload.get("scored_count", payload.get("sample_count", 0))
        return (f"Triage: {payload.get('sample_count', 0)} sandbox samples ({payload.get('high_score_count', 0)} "
                f"of {scored} scored 8+{'; ' + fams if fams else ''})")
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
                                              "tags": _strs(sig.get("tags"), 5) or None,
                                              "desc": str(sig.get("desc") or "")[:200] or None}.items()
                           if v not in (None, "")})
    signatures.sort(key=lambda s: -(s.get("score") or 0))
    iocs: dict[str, list[str]] = {"domains": [], "ips": [], "urls": []}
    for source in [sample.get("iocs")] + [t.get("iocs") for t in targets]:
        if isinstance(source, dict):
            for kind in iocs:
                for value in _strs(source.get(kind), 200):
                    if value not in iocs[kind]:
                        iocs[kind].append(value)
    configs = [c for c in (_config(x) for x in _list(ov.get("extracted")) if isinstance(x, dict)) if c]
    families = (_strs(analysis.get("family"), 10) or _families_from_tags(_strs(analysis.get("tags"), 30))
                or sorted({c["family"] for c in configs if c.get("family")}))
    out = {
        "id": sample_id, "link": sample_link(sample_id),
        "score": analysis.get("score", sample.get("score")), "family": families or None,
        "tags": _strs(analysis.get("tags"), 20) or None,
        "target": str(sample.get("target") or "")[:200] or None, "size": sample.get("size"),
        "md5": sample.get("md5"), "sha1": sample.get("sha1"), "sha256": sample.get("sha256"),
        "ssdeep": sample.get("ssdeep"), "tlsh": sample.get("tlsh"),
        "created": sample.get("created"), "completed": sample.get("completed"),
        "signatures": signatures[:ROW_CAP], "signature_count": len(signatures),
        "attack_techniques": sorted({t for s in signatures for t in s.get("attck") or []})[:40] or None,
        "contacted_domains": iocs["domains"][:50], "contacted_ips": iocs["ips"][:50], "urls": iocs["urls"][:50],
        "malware_configs": configs[:10],
    }
    return {k: v for k, v in out.items() if v not in (None, "", [])}


def behavioral_tasks(ov: dict[str, Any], sample_id: str) -> list[str]:
    """Task names ("behavioral1") of finished dynamic analyses, from overview.tasks."""
    out: list[str] = []
    for name, task in (ov.get("tasks") or {}).items():
        if not isinstance(task, dict) or task.get("kind") != "behavioral":
            continue
        if str(task.get("status") or "reported") not in ("reported", "completed"):
            continue
        short = str(name).removeprefix(f"{sample_id}-")
        if short and short not in out:
            out.append(short)
    return out


def network(reports: list[tuple[str, dict[str, Any]]]) -> dict[str, Any]:
    """Merged network view of behavioral reports: connections (dst ip:port, domain, protocols,
    process), DNS answers, HTTP requests, the sandbox's resolvers and the processes' command lines."""
    conns: dict[tuple[str, str], dict[str, Any]] = {}
    dns: dict[str, list[str]] = {}
    chains: dict[str, list[str]] = {}
    http: list[dict[str, Any]] = []
    resolvers: list[str] = []
    procs: list[dict[str, Any]] = []
    for task, rep in reports:
        images = {p.get("procid"): str(p.get("image") or "") for p in _list(rep.get("processes"))
                  if isinstance(p, dict)}
        for p in _list(rep.get("processes")):
            if isinstance(p, dict) and p.get("cmd") and len(procs) < 20:
                cmd = p["cmd"]   # Linux reports give argv lists
                cmd = " ".join(str(c) for c in cmd) if isinstance(cmd, list) else str(cmd)
                row = {"task": task, "image": str(p.get("image") or "")[:200] or None,
                       "cmd": cmd[:400], "original": True if p.get("orig") else None}
                if not any(r["cmd"] == row["cmd"] for r in procs):
                    procs.append({k: v for k, v in row.items() if v})
        net = rep.get("network") if isinstance(rep.get("network"), dict) else {}
        responses: dict[Any, Any] = {}
        for req in _list(net.get("requests")):
            if not isinstance(req, dict):
                continue
            response = req.get("dns_response") if isinstance(req.get("dns_response"), dict) else {}
            names = [str(n).lower().rstrip(".") for n in _list(response.get("domains")) if n]
            asked = names[0] if names else None   # the queried name; CNAME targets follow it
            for ans in _list(response.get("answers")):
                if not (isinstance(ans, dict) and ans.get("name") and ans.get("value")):
                    continue
                if "CNAME" in str(ans.get("type") or "").upper():
                    continue
                owner = asked or str(ans["name"]).lower().rstrip(".")
                values = dns.setdefault(owner, [])
                if str(ans["value"]) not in values:
                    values.append(str(ans["value"]))
                chain = chains.setdefault(owner, [])
                for n in names[1:]:
                    if n != owner and n not in chain:
                        chain.append(n)
            if isinstance(req.get("http_response"), dict):
                responses[(req.get("flow"), req.get("index"))] = req["http_response"].get("status")
        for req in _list(net.get("requests")):
            hr = req.get("http_request") if isinstance(req, dict) else None
            if isinstance(hr, dict) and hr.get("url") and len(http) < 50:
                row = {"method": hr.get("method"), "url": str(hr["url"])[:300],
                       "status": responses.get((req.get("flow"), req.get("index")))}
                if not any(r["url"] == row["url"] and r["method"] == row["method"] for r in http):
                    http.append({k: v for k, v in row.items() if v is not None})
        for flow in _list(net.get("flows")):
            if not isinstance(flow, dict) or not flow.get("dst"):
                continue
            dst = str(flow["dst"])
            protocols = _strs(flow.get("protocols"), 5)
            ip, _, port = dst.rpartition(":")
            ip = ip.strip("[]")
            if port == "53" and "dns" in protocols:
                if ip and ip not in resolvers:
                    resolvers.append(ip)
                continue
            domain = str(flow.get("domain") or "").lower().rstrip(".")
            if domain == ip or classify_target(domain)[0] != "domain":
                domain = ""        # scans carry the address itself as the "domain"
            key_ = (dst, domain)
            row = conns.get(key_)
            if row is None:
                row = conns[key_] = {k: v for k, v in {
                    "dst": dst, "ip": ip or None, "port": port or None, "domain": domain or None,
                    "proto": flow.get("proto"), "protocols": protocols or None,
                    "process": images.get(flow.get("procid")) or None, "tasks": [task]}.items() if v}
            elif task not in row["tasks"]:
                row["tasks"].append(task)
            row["tx_bytes"] = row.get("tx_bytes", 0) + int(flow.get("tx_bytes") or 0)
            row["rx_bytes"] = row.get("rx_bytes", 0) + int(flow.get("rx_bytes") or 0)
    rows = list(conns.values())
    scanning = len(rows) > SCAN_THRESHOLD
    if scanning:   # keep the named destinations (C2 by name) first; the rest are scan targets
        rows.sort(key=lambda r: (not r.get("domain"), -(r.get("tx_bytes") or 0)))
    out = {"connections": rows[:60], "connection_count": len(rows), "scanning": scanning or None,
           "dns": [{k: x for k, x in {"name": n, "answers": v[:10], "chain": chains.get(n) or None}.items() if x}
                   for n, v in list(dns.items())[:60]],
           "http_requests": http, "resolvers": resolvers, "processes": procs,
           "tasks_read": [t for t, _ in reports]}
    return {k: v for k, v in out.items() if v not in ([], None)}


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
    tasks = behavioral_tasks(ov, sid)[:MAX_TASK_REPORTS]

    def read(task: str) -> tuple[Any, str, list[str]]:
        local: list[str] = []
        body, err = _request(f"/samples/{sid}/{task}/report_triage.json", key, local)
        return body, err, local
    reports: list[tuple[str, dict[str, Any]]] = []
    for task, (body, err, local) in zip(tasks, _parallel(read, tasks)):
        out["calls_made"] += len(local)
        if err or not isinstance(body, dict):
            out["network_error"] = f"{task}: {err or 'unexpected answer'}"
            continue
        reports.append((task, body))
        ttp = _strs((body.get("analysis") or {}).get("ttp"), 40)
        if ttp:
            merged = sorted(set(out["report"].get("attack_techniques") or []) | set(ttp))
            out["report"]["attack_techniques"] = merged[:40]
    if reports:
        out["report"]["network"] = network(reports)
    return out
