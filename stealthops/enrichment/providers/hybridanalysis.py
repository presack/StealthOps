"""Hybrid Analysis (CrowdStrike Falcon Sandbox), HYBRIDANALYSIS_API_KEY.

Passive: searches and reports on samples others submitted; nothing is submitted from here.
The API requires the User-Agent "Falcon Sandbox".  A free ("restricted") key allows 200 calls a
minute and 2,000 an hour (shapes checked live 2026-12-19).

run(target, key)       domain / IP: samples whose sandbox run contacted it (search/terms, 1 call)
file_report(hash, key) hash: overview (verdict, family, AV share, names) + the newest successful
                       sandbox report summary (contacted domains/hosts, dropped files, MITRE ATT&CK,
                       signatures, process command lines, certificates): up to 3 calls
"""

from __future__ import annotations

import re
from typing import Any

import requests

from ._shared import classify_target, short_http_error

API = "https://hybrid-analysis.com/api/v2"
WEB = "https://hybrid-analysis.com"
TIMEOUT = (6, 30)
ROW_CAP = 25
_HASH_RE = re.compile(r"^(?:[a-f0-9]{32}|[a-f0-9]{40}|[a-f0-9]{64})$")


def _headers(key: str) -> dict[str, str]:
    return {"User-Agent": "Falcon Sandbox", "api-key": key, "accept": "application/json"}


def _request(method: str, path: str, key: str, calls: list[str], **kw: Any) -> tuple[Any, str]:
    calls.append(path)
    try:
        response = requests.request(method, f"{API}{path}", headers=_headers(key), timeout=TIMEOUT, **kw)
    except Exception as exc:
        return None, str(exc)[:200]
    if response.status_code == 404:
        return None, "not_found"
    if response.status_code >= 400:
        return None, short_http_error(response)
    try:
        return response.json(), ""
    except ValueError:
        return None, "unexpected_non_json_response"


def sample_link(sha256: str) -> str:
    return f"{WEB}/sample/{sha256}"


# Spam bots (Phorpiex and the like) look up and connect to the mail servers of every domain on their
# recipient list, so a sandbox run "contacts" hundreds of unrelated domains: any organisation with real
# mailboxes then turns up in a domain search as if it were part of the operation.  The report that
# matched is read (one call per flagged sample) and marked when it has that shape.
SPAMBOT_MIN_CONTACTS = 100      # domains (or hosts, for IP targets) contacted in the matching report
SPAMBOT_CHECK_MAX = 5           # malicious / suspicious samples checked per lookup, newest first
SPAMBOT_MAIL_SHARE = 0.10       # share of mail-server names, when no mail-traffic signature fired
_MAIL_HOST_RE = re.compile(r"(^|\.)(mx|mail|smtp|aspmx|mta|mx\d+|mail\d+|smtp\d+|mx-\w+)[\d-]*\.|"
                           r"mail\.protection\.outlook\.com$|googlemail\.com$|\.mxmail\.|\.mx\.", re.I)
_MAIL_SIGNALS = ("mail related port", "mail protocols", "smtp", "sends emails", "spam")
SPAMBOT_NOISE = "spam_bot_recipient_list"


def recipient_list_shape(report: dict[str, Any], target: str, target_type: str) -> dict[str, Any] | None:
    """{domains_contacted, hosts_contacted, mail_server_names, mail_signal} when a sandbox report looks like a
    spam bot working through its recipient list (many contacts, mail traffic), else None."""
    domains = [str(d).lower() for d in report.get("domains") or []]
    hosts = [str(h) for h in report.get("hosts") or []]
    contacts = hosts if target_type == "ip" else domains
    if len(contacts) < SPAMBOT_MIN_CONTACTS:
        return None
    texts = [str(s.get(k) or "") for s in report.get("signatures") or [] if isinstance(s, dict)
             for k in ("name", "description")]
    texts += [str(m.get("technique") or "") for m in report.get("mitre_attcks") or [] if isinstance(m, dict)]
    mail_signal = any(word in t.lower() for t in texts for word in _MAIL_SIGNALS)
    mail_names = sum(1 for d in domains if _MAIL_HOST_RE.search(d))
    if not (mail_signal or (domains and mail_names >= len(domains) * SPAMBOT_MAIL_SHARE)):
        return None
    target = target.lower()
    return {"domains_contacted": len(domains), "hosts_contacted": len(hosts), "mail_server_names": mail_names,
            "mail_signal": mail_signal, "target_in_report": target in (hosts if target_type == "ip" else domains)}


def _search_row(r: dict[str, Any]) -> dict[str, Any]:
    sha = str(r.get("sha256") or "").lower()
    row = {
        "analysed": r.get("analysis_start_time"), "verdict": r.get("verdict"),
        "threat_score": r.get("threat_score"), "family": r.get("vx_family"),
        "name": str(r.get("submit_name") or "")[:200] or None, "type": r.get("type_short") or r.get("type"),
        "environment": r.get("environment_description"), "sha256": sha or None,
        "link": sample_link(sha) if sha else None, "report_id": r.get("job_id"),
    }
    return {k: v for k, v in row.items() if v not in (None, "", [])}


def run(target: str, key: str) -> dict[str, Any]:
    target_type, normalized = classify_target(target)
    if target_type not in ("ip", "domain", "url"):
        return {"source": "hybridanalysis", "target_type": target_type, "error": "unsupported_target_type"}
    if target_type == "url":
        from urllib.parse import urlparse
        normalized = urlparse(normalized).hostname or normalized
        target_type = classify_target(normalized)[0]
    field = "host" if target_type == "ip" else "domain"
    calls: list[str] = []
    body, error = _request("POST", "/search/terms", key, calls, data={field: normalized})
    out: dict[str, Any] = {"source": "hybridanalysis", "target_type": target_type, "query": f"{field}:{normalized}",
                           "calls_made": len(calls)}
    if error:
        out["error"] = error
        return out
    rows = [r for r in (body or {}).get("result") or [] if isinstance(r, dict)]
    samples = [_search_row(r) for r in rows]
    samples.sort(key=lambda r: str(r.get("analysed") or ""), reverse=True)
    _mark_recipient_lists(samples, normalized, target_type, key, calls, out)
    out["calls_made"] = len(calls)
    malicious = [r for r in samples if r.get("verdict") == "malicious"]
    flagged = [r for r in samples if r.get("noise") == SPAMBOT_NOISE]
    families: dict[str, int] = {}
    for r in samples:
        if r.get("family") and r.get("noise") != SPAMBOT_NOISE:
            families[r["family"]] = families.get(r["family"], 0) + 1
    samples.sort(key=lambda r: r.get("noise") == SPAMBOT_NOISE)  # stable: newest first, noise last
    out.update({
        "sample_count": int((body or {}).get("count") or len(samples)),
        "malicious_count": len(malicious),
        "families": dict(sorted(families.items(), key=lambda kv: -kv[1])[:10]),
        "samples": samples[:ROW_CAP],
        "search_link": f"{WEB}/search?query={field}%3A{normalized}",
    })
    if out["sample_count"] >= 50 and len(samples) >= 50:
        out["note"] = ("search answers at most 50 samples: popular names and shared IPs are contacted by many "
                       "unrelated samples")
    if flagged:
        out["recipient_list_samples"] = len(flagged)
        out["recipient_list_families"] = sorted({r["family"] for r in flagged if r.get("family")})
    if malicious and all(r.get("noise") == SPAMBOT_NOISE for r in malicious):
        out["recipient_note"] = ("every malicious sample is a spam bot that contacted hundreds of domains: this name "
                                 "was on its recipient list, not part of its infrastructure")
    return out


def _mark_recipient_lists(samples: list[dict[str, Any]], target: str, target_type: str, key: str,
                          calls: list[str], out: dict[str, Any]) -> None:
    """Read the matching report of up to SPAMBOT_CHECK_MAX malicious / suspicious samples; mark spam-bot runs."""
    checked = 0
    errors = []
    for row in samples:
        if row.get("verdict") not in ("malicious", "suspicious") or not row.get("report_id"):
            continue
        if checked >= SPAMBOT_CHECK_MAX:
            out["recipient_check_note"] = f"spam-bot check ran on the newest {SPAMBOT_CHECK_MAX} flagged samples"
            break
        checked += 1
        report, error = _request("GET", f"/report/{row['report_id']}/summary", key, calls)
        if error or not isinstance(report, dict):
            errors.append(f"{row.get('sha256', '?')[:12]}: {error or 'no summary'}")
            continue
        shape = recipient_list_shape(report, target, target_type)
        if shape:
            row["noise"] = SPAMBOT_NOISE
            row["noise_reason"] = (f"spam bot: contacted {shape['domains_contacted']} domains / "
                                   f"{shape['hosts_contacted']} hosts with mail traffic; this name was likely "
                                   "on its recipient list")
            row["domains_contacted"] = shape["domains_contacted"]
    if errors:
        out["recipient_check_error"] = "partial: " + "; ".join(errors[:3])


def summary(payload: dict[str, Any]) -> str:
    if payload.get("error"):
        return f"Hybrid Analysis: {payload['error']}"
    if "sample_count" in payload and payload.get("recipient_list_samples"):
        return (f"Hybrid Analysis: {payload.get('sample_count', 0)} sandbox samples contacted it "
                f"({payload.get('malicious_count', 0)} malicious, {payload['recipient_list_samples']} of them "
                "spam bots with it on a recipient list)")
    if "sample_count" in payload:
        fams = ", ".join(list(payload.get("families") or {})[:3])
        return (f"Hybrid Analysis: {payload.get('sample_count', 0)} sandbox samples contacted it "
                f"({payload.get('malicious_count', 0)} malicious{'; ' + fams if fams else ''})")
    return "Hybrid Analysis: no data"


def _report_summary(s: dict[str, Any]) -> dict[str, Any]:
    """Trim a /report/{id}/summary to what an analyst pivots on."""
    files = []
    for f in s.get("extracted_files") or []:
        if not isinstance(f, dict):
            continue
        files.append({k: v for k, v in {
            "name": f.get("name"), "path": f.get("file_path"), "sha256": str(f.get("sha256") or "").lower() or None,
            "type": ", ".join(f.get("type_tags") or []) or None, "threat": f.get("threat_level_readable"),
            "av_label": f.get("av_label"), "av": (f"{f.get('av_matched')}/{f.get('av_total')}"
                                                  if f.get("av_total") else None),
        }.items() if v not in (None, "", [])})
    files.sort(key=lambda f: (f.get("threat") in (None, "no specific threat"), not f.get("av_label")))
    mitre = []
    for m in s.get("mitre_attcks") or []:
        if isinstance(m, dict) and m.get("attck_id"):
            hits = int(m.get("malicious_identifiers_count") or 0) + int(m.get("suspicious_identifiers_count") or 0)
            mitre.append({"id": m["attck_id"], "technique": m.get("technique"), "tactic": m.get("tactic"),
                          "malicious_or_suspicious": hits})
    mitre.sort(key=lambda m: -m["malicious_or_suspicious"])
    signatures = []
    for sig in s.get("signatures") or []:
        if isinstance(sig, dict) and int(sig.get("threat_level") or 0) >= 1:
            signatures.append({k: v for k, v in {
                "name": sig.get("name"), "level": sig.get("threat_level_human"), "category": sig.get("category"),
                "attck_id": sig.get("attck_id"), "description": str(sig.get("description") or "")[:300] or None,
            }.items() if v not in (None, "")})
    signatures.sort(key=lambda g: g.get("level") != "malicious")
    commands = []
    for p in s.get("processes") or []:
        if isinstance(p, dict) and p.get("command_line"):
            line = str(p["command_line"])[:1000]
            if line not in commands:
                commands.append(line)
    certs = []
    for c in s.get("certificates") or []:
        if isinstance(c, dict):
            certs.append({k: v for k, v in {
                "owner": c.get("owner"), "issuer": c.get("issuer"), "serial": c.get("serial_number"),
                "sha1": c.get("sha1"), "valid_from": c.get("valid_from"), "valid_until": c.get("valid_until"),
            }.items() if v not in (None, "")})
    out = {
        "report_id": s.get("job_id"), "environment": s.get("environment_description"),
        "analysed": s.get("analysis_start_time"), "verdict": s.get("verdict"),
        "threat_score": s.get("threat_score"), "family": s.get("vx_family"),
        "tags": list(s.get("classification_tags") or s.get("tags") or [])[:15],
        "contacted_domains": [str(d) for d in s.get("domains") or []][:50],
        "contacted_hosts": [str(h) for h in s.get("hosts") or []][:50],
        "compromised_hosts": [str(h) for h in s.get("compromised_hosts") or []][:50],
        "network_connections": s.get("total_network_connections"),
        "processes": s.get("total_processes"), "signature_count": s.get("total_signatures"),
        "imphash": s.get("imphash"), "ssdeep": s.get("ssdeep"),
        "signed": bool(s.get("certificates")), "certificates": certs[:5],
        "certificate_check": s.get("certificates_validation_message"),
        "dropped_files": files[:ROW_CAP], "dropped_file_count": len(files),
        "mitre_attack": mitre[:ROW_CAP], "signatures": signatures[:ROW_CAP],
        "command_lines": commands[:15],
        "link": f"{WEB}/sample/{s.get('sha256')}/{s.get('job_id')}" if s.get("sha256") and s.get("job_id") else None,
    }
    return {k: v for k, v in out.items() if v not in (None, "", [])}


def file_report(file_hash: str, key: str) -> dict[str, Any]:
    """{found, file, report?, reports_available, calls_made} | {found: False} | {error}."""
    value = str(file_hash or "").strip().lower()
    calls: list[str] = []
    if not _HASH_RE.match(value):
        return {"source": "hybridanalysis", "error": "file_hash must be an MD5, SHA-1 or SHA-256"}
    found, error = _request("GET", "/search/hash", key, calls, params={"hash": value})
    if error and error != "not_found":
        return {"source": "hybridanalysis", "error": f"hybridanalysis: {error}", "calls_made": len(calls)}
    sha256s = [str(h).lower() for h in (found or {}).get("sha256s") or []]
    reports = [r for r in (found or {}).get("reports") or [] if isinstance(r, dict)]
    if not sha256s and not reports:
        return {"source": "hybridanalysis", "found": False, "calls_made": len(calls)}
    sha256 = sha256s[0] if sha256s else (value if len(value) == 64 else "")
    file: dict[str, Any] = {"sha256": sha256 or None}
    partial: dict[str, str] = {}
    if sha256:
        ov, error = _request("GET", f"/overview/{sha256}", key, calls)
        if error:
            partial["overview_error"] = f"partial: overview: {error}"
        elif isinstance(ov, dict):
            scanners = {}
            for name, sc in (ov.get("scanners_v2") or {}).items():
                if isinstance(sc, dict) and sc.get("status"):
                    scanners[name] = {k: v for k, v in {"status": sc.get("status"), "positives": sc.get("positives"),
                                                        "total": sc.get("total")}.items() if v is not None}
            file.update({k: v for k, v in {
                "name": ov.get("last_file_name"), "other_names": list(ov.get("other_file_name") or [])[:20],
                "size": ov.get("size"), "type": ov.get("type"), "verdict": ov.get("verdict"),
                "threat_score": ov.get("threat_score"), "family": ov.get("vx_family"),
                "multiscan_percent": ov.get("multiscan_result"), "tags": list(ov.get("tags") or [])[:15],
                "submitted": ov.get("submitted_at"), "last_multiscan": ov.get("last_multi_scan"),
                "scanners": scanners, "whitelisted": ov.get("whitelisted") or None,
                "related_parent_hashes": [str(h).lower() for h in ov.get("related_parent_hashes") or []][:20],
                "related_children_hashes": [str(h).lower() for h in ov.get("related_children_hashes") or []][:20],
            }.items() if v not in (None, "", [], {})})
    file["link"] = sample_link(sha256) if sha256 else None
    out: dict[str, Any] = {"source": "hybridanalysis", "found": True, "file": {k: v for k, v in file.items() if v},
                           "reports_available": len(reports)}
    done = [r for r in reports if str(r.get("state") or "").upper() == "SUCCESS" and r.get("id")]
    if done:
        summary_body, error = _request("GET", f"/report/{done[0]['id']}/summary", key, calls)
        if error:
            partial["report_error"] = f"partial: report summary: {error}"
        elif isinstance(summary_body, dict):
            out["report"] = _report_summary(summary_body)
            envs: dict[str, int] = {}
            for r in done:
                if r.get("environment_description"):
                    envs[r["environment_description"]] = envs.get(r["environment_description"], 0) + 1
            out["environments"] = {name: count for name, count in sorted(envs.items(), key=lambda kv: -kv[1])}
    elif reports:
        out["note"] = "sandbox reports exist but none finished successfully"
    else:
        out["note"] = "no sandbox report: the file was scanned (overview) but not detonated"
    out.update(partial)
    out["calls_made"] = len(calls)
    return out


# kind -> search/terms field
HA_PIVOTS = {"similar_to": "similar_to", "imphash": "imp_hash", "ssdeep": "ssdeep", "authentihash": "authentihash",
             "family": "vx_family", "filename": "filename", "tag": "tag", "domain": "domain", "ip": "host",
             "url": "url"}


def search_terms(kind: str, value: str, key: str) -> dict[str, Any]:
    """Samples by one search/terms field (similar_to = sha256 of a file; at most 50).  1 call."""
    calls: list[str] = []
    body, error = _request("POST", "/search/terms", key, calls, data={HA_PIVOTS[kind]: value})
    if error:
        return {"source": "hybridanalysis", "error": error}
    rows = [r for r in (body or {}).get("result") or [] if isinstance(r, dict)]
    samples = sorted((_search_row(r) for r in rows), key=lambda r: str(r.get("analysed") or ""), reverse=True)
    return {"source": "hybridanalysis", "samples": samples, "count": int((body or {}).get("count") or len(samples))}
