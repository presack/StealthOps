"""MXToolbox enrichment adapter.

What MXToolbox adds next to the core mail checks: its blocklist check (one call checks an IP against its
DNS blocklists: a network lookup, paid plans only), the mail servers with their IPs and networks, the
mail / DNS service providers it recognises, and its own DNS health problems.  MXToolbox, not StealthOps,
queries the target's name servers (traffic class "resolver").

Plans: `/api/v1/Usage` (free, checked live 2026-12-22) reports DnsMax / NetworkMax per day; the free plan
has 64 DNS lookups and no network lookups, and a network command then answers 429 "API limit exceeded".
Every command is one lookup.  `MXTOOLBOX_DOMAIN_COMMANDS` / `MXTOOLBOX_IP_COMMANDS` override the defaults.
"""

from __future__ import annotations

import json
import os
import threading
import time
from typing import Any

import requests

from ._shared import ENRICHMENT_TIMEOUT_SECONDS, classify_target, extract_domain_from_url, short_http_error

API = "https://api.mxtoolbox.com/api/v1"
DOMAIN_COMMANDS = "mx,dns,blacklist"
IP_COMMANDS = "blacklist,ptr"
NETWORK_COMMANDS = {"blacklist", "smtp", "http", "https", "ping", "trace", "tcp"}
# Commands that make MXToolbox connect to the target (third-party active): never run by default.
CONTACTS_TARGET = {"smtp", "http", "https", "ping", "trace", "tcp"}
MAX_BLACKLIST_IPS = 2
USAGE_TTL = 600.0
_usage_cache: dict[str, tuple[float, dict[str, Any]]] = {}
_usage_lock = threading.Lock()
_PLAN_NOTE = "your MXToolbox plan has no network lookups (the free plan allows 64 DNS lookups a day)"


def _commands(target_type: str) -> list[str]:
    var, default = (("MXTOOLBOX_IP_COMMANDS", IP_COMMANDS) if target_type == "ip"
                    else ("MXTOOLBOX_DOMAIN_COMMANDS", DOMAIN_COMMANDS))
    raw = str(os.environ.get(var, default)).strip()
    out = [c.strip().lower() for c in raw.split(",") if c.strip()]
    return out or [c for c in default.split(",")]


def usage(key: str) -> dict[str, Any]:
    """The key's daily allowance and use (free call, cached 10 min in-process)."""
    with _usage_lock:
        hit = _usage_cache.get(key)
        if hit and time.monotonic() - hit[0] < USAGE_TTL:
            return dict(hit[1])
    try:
        response = requests.get(f"{API}/Usage/", headers={"accept": "application/json", "Authorization": key},
                                timeout=ENRICHMENT_TIMEOUT_SECONDS)
        data = response.json() if response.status_code < 400 else {}
    except (requests.RequestException, ValueError):
        data = {}
    out = {k: data[k] for k in ("DnsRequests", "DnsMax", "NetworkRequests", "NetworkMax") if isinstance(data.get(k), int)}
    if out:
        with _usage_lock:
            _usage_cache[key] = (time.monotonic(), out)
    return out


def _items(group: Any) -> list[dict[str, Any]]:
    rows = []
    for item in group if isinstance(group, list) else []:
        if isinstance(item, dict):
            name, info = str(item.get("Name") or "").strip(), str(item.get("Info") or "").strip()
            if name or info:
                rows.append({k: v for k, v in {"name": name, "info": info, "url": item.get("Url")}.items() if v})
        elif str(item or "").strip():
            rows.append({"name": str(item).strip()})
    return rows


def _asn(raw: Any) -> tuple[str | None, str | None]:
    """Information rows carry Asn as a JSON string: '[{"asname": ..., "asn": ...}]'."""
    try:
        rows = json.loads(raw) if isinstance(raw, str) else raw
        row = rows[0] if isinstance(rows, list) and rows else {}
        return (f"AS{row['asn']}" if row.get("asn") else None), (row.get("asname") or None)
    except (ValueError, TypeError, KeyError):
        return None, None


def _lookup(command: str, argument: str, api_key: str) -> tuple[dict[str, Any], str]:
    url = f"{API}/Lookup/{command}/{argument}/"
    try:
        response = requests.get(url, headers={"accept": "application/json", "Authorization": api_key},
                                timeout=ENRICHMENT_TIMEOUT_SECONDS)
        if response.status_code in {401, 403}:
            response = requests.get(url, params={"apikey": api_key}, headers={"accept": "application/json"},
                                    timeout=ENRICHMENT_TIMEOUT_SECONDS)
    except requests.RequestException as exc:
        return {}, (str(exc).splitlines() or [exc.__class__.__name__])[0][:160]
    if response.status_code == 429:
        return {}, ("MXToolbox lookup limit reached (daily allowance, or a network lookup your plan doesn't include)")
    if response.status_code >= 400:
        return {}, short_http_error(response)
    try:
        payload = response.json()
    except ValueError:
        return {}, "unexpected_non_json_response"
    if not isinstance(payload, dict):
        return {}, str(payload)[:160] or "unexpected_response"
    return payload, ""


def _check(command: str, argument: str, payload: dict[str, Any]) -> dict[str, Any]:
    """One command's result, reduced to what a reader needs (records kept as rows)."""
    errors = _items(payload.get("Errors"))
    check: dict[str, Any] = {
        "command": str(payload.get("Command") or command), "argument": str(payload.get("CommandArgument") or argument),
        "failed": _items(payload.get("Failed")), "warnings": _items(payload.get("Warnings")),
        "passed_count": len(payload.get("Passed") or []) if isinstance(payload.get("Passed"), list) else 0,
        "timeouts": _items(payload.get("Timeouts")),
    }
    if errors or payload.get("IsError"):
        check["errors"] = [e.get("name") or e.get("info") for e in errors] or ["MXToolbox reported an error"]
    if payload.get("ReportingNameServer"):
        check["reporting_nameserver"] = str(payload["ReportingNameServer"])
    for key, field in (("email_service_provider", "EmailServiceProvider"), ("dns_service_provider", "DnsServiceProvider")):
        if payload.get(field):
            check[key] = str(payload[field])
    if isinstance(payload.get("MxRep"), int) and payload["MxRep"] > 0:
        check["mx_reputation"] = payload["MxRep"]
    info = payload.get("Information")
    if isinstance(info, list):
        check["records"] = [r for r in info if isinstance(r, dict)][:25]
    return check


def run(target: str, key: str) -> dict[str, Any]:
    target_type, normalized = classify_target(target)
    argument = normalized if target_type in ("ip", "domain") else extract_domain_from_url(normalized)
    if not argument:
        return {"source": "mxtoolbox", "target_type": target_type, "error": "unable_to_extract_lookup_argument"}
    commands = _commands(target_type)
    skipped: dict[str, str] = {}
    for cmd in [c for c in commands if c in CONTACTS_TARGET]:
        commands.remove(cmd)
        skipped[cmd] = "makes MXToolbox connect to the target: not run from enrichment"
    if any(c in NETWORK_COMMANDS for c in commands):
        plan = usage(key)
        if plan.get("NetworkMax") == 0:
            for cmd in [c for c in commands if c in NETWORK_COMMANDS]:
                commands.remove(cmd)
                skipped[cmd] = _PLAN_NOTE
    else:
        plan = {}

    checks: list[dict[str, Any]] = []
    mail_servers: list[dict[str, Any]] = []
    for command in commands:
        if command == "blacklist" and target_type != "ip":
            continue   # run per mail-server IP below
        payload, err = _lookup(command, argument, key)
        if err:
            checks.append({"command": command, "argument": argument, "errors": [err]})
            continue
        check = _check(command, argument, payload)
        checks.append(check)
        if command == "mx":
            for row in check.get("records") or []:
                asn, as_name = _asn(row.get("Asn"))
                if ":" in str(row.get("IP Address") or "") or str(row.get("IsIpV6")).lower() == "true":
                    # MXToolbox's network for IPv6 addresses was wrong when checked live (2026-12-22: a US
                    # network's v6 mail servers shown as an APNIC-region AS): leave it to the core lookups.
                    asn, as_name = None, None
                mail_servers.append({k: v for k, v in {
                    "preference": row.get("Pref"), "host": row.get("Hostname"), "ip": row.get("IP Address"),
                    "asn": asn, "as_name": as_name}.items() if v not in (None, "")})
    if "blacklist" in commands and target_type != "ip":
        # IPv4 only: DNS blocklists are almost all IPv4, and each address costs a network lookup
        ips = list(dict.fromkeys(s["ip"] for s in mail_servers if s.get("ip") and ":" not in s["ip"]))[:MAX_BLACKLIST_IPS]
        if not ips:
            skipped["blacklist"] = "no mail-server IP to check (run with mx, or the domain has no MX)"
        for ip in ips:
            payload, err = _lookup("blacklist", ip, key)
            checks.append({"command": "blacklist", "argument": ip, "errors": [err]} if err
                          else _check("blacklist", ip, payload))

    if not checks and not skipped:
        return {"source": "mxtoolbox", "target_type": target_type, "error": "no_mxtoolbox_checks_executed"}
    return _summarize(target_type, argument, commands, checks, mail_servers, skipped, plan)


def _summarize(target_type: str, argument: str, commands: list[str], checks: list[dict[str, Any]],
               mail_servers: list[dict[str, Any]], skipped: dict[str, str], plan: dict[str, Any]) -> dict[str, Any]:
    blocklists = [c for c in checks if c["command"] == "blacklist" and not c.get("errors")]
    other = [c for c in checks if c["command"] != "blacklist"]
    problems = [dict(p, check=c["command"]) for c in other for p in c.get("failed") or []]
    warnings = [dict(w, check=c["command"]) for c in other for w in c.get("warnings") or []]
    listed = [dict(item, ip=c["argument"]) for c in blocklists for item in c.get("failed") or []]
    errors = {f"{c['command']} {c['argument']}": "; ".join(c["errors"]) for c in checks if c.get("errors")}
    out: dict[str, Any] = {
        "source": "mxtoolbox", "target_type": target_type, "argument": argument,
        "commands_run": [c["command"] for c in checks],
        "problems": problems, "warnings": warnings,
        "failed_count": len(problems) + len(listed), "warning_count": len(warnings),
        "passed_count": sum(c.get("passed_count") or 0 for c in checks),
    }
    if mail_servers:
        out["mail_servers"] = mail_servers
    for field in ("email_service_provider", "dns_service_provider", "mx_reputation"):
        value = next((c[field] for c in checks if c.get(field)), None)
        if value:
            out[field] = value
    ptr = [r.get("Domain Name") or r.get("Hostname") or r.get("PTR") for c in checks if c["command"] == "ptr"
           for r in c.get("records") or []]
    if [p for p in ptr if p]:
        out["ptr"] = [p for p in ptr if p]
    if blocklists:
        out["blocklists"] = {
            "ips_checked": [c["argument"] for c in blocklists],
            "lists_checked": max(len(c.get("failed") or []) + (c.get("passed_count") or 0) for c in blocklists),
            "listed": listed,
            "timeouts": sum(len(c.get("timeouts") or []) for c in blocklists),
        }
    nameservers = list(dict.fromkeys(c["reporting_nameserver"] for c in checks if c.get("reporting_nameserver")))
    if nameservers:
        out["reporting_nameservers"] = nameservers
    if skipped:
        out["skipped_checks"] = skipped
    if errors:
        out["errors"] = errors
        if len(errors) == len(checks):
            out["error"] = "; ".join(errors.values())[:300]
        else:
            out["partial"] = True
    if plan:
        out["plan_usage"] = plan
    out["verdict"] = verdict(out)
    out["checks"] = checks          # per-command detail (records, passed counts) for MCP / JSON
    if out["failed_count"]:
        out["risk_level"] = "high" if listed else "medium"
    return out


def verdict(payload: dict[str, Any]) -> str:
    parts = []
    bl = payload.get("blocklists")
    if bl:
        n = len(bl.get("listed") or [])
        parts.append(f"listed on {n} of {bl.get('lists_checked') or '?'} blocklists" if n
                     else f"on none of {bl.get('lists_checked') or '?'} blocklists")
    problems, warnings = len(payload.get("problems") or []), len(payload.get("warnings") or [])
    if problems or warnings:
        parts.append(f"{problems} problem{'s' if problems != 1 else ''}, {warnings} warning{'s' if warnings != 1 else ''}")
    elif payload.get("commands_run"):
        parts.append("no DNS / mail problems found")
    if payload.get("errors"):
        parts.append(f"{len(payload['errors'])} check(s) failed")
    return "; ".join(parts) or "nothing checked"


def summary(payload: dict[str, Any]) -> str:
    return f"mxtoolbox: {payload.get('verdict') or verdict(payload)}"
