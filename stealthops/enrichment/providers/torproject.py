"""Is an IP part of the Tor network?  Keyless, from the Tor Project's own data.

- Exit list (check.torproject.org/torbulkexitlist): addresses exits are seen leaving from.
- Onionoo summary (onionoo.torproject.org/summary): every relay of the last week with its
  OR addresses (~1 MB).
Both are downloaded once per FEED_TTL into memory and matched locally; only a match costs one
Onionoo details request (nickname, flags, AS, first/last seen, contact, family, exit policy).
An exit's traffic leaves from the exit list address, which can differ from its OR address, so
both are checked.  Not on either list = not a relay in the last week (ExoneraTor answers for
older dates).
"""

from __future__ import annotations

import ipaddress
import threading
import time
from typing import Any

import requests

from ._shared import classify_target, short_http_error

EXIT_LIST = "https://check.torproject.org/torbulkexitlist"
ONIONOO = "https://onionoo.torproject.org"
FEED_TTL = 3600
TIMEOUT = (6, 30)

_lock = threading.Lock()
_feeds: dict[str, Any] = {}


def _norm(ip: str) -> str:
    try:
        return str(ipaddress.ip_address(str(ip).strip().strip("[]")))
    except ValueError:
        return ""


def _exits() -> tuple[set[str], str]:
    with _lock:
        hit = _feeds.get("exits")
        if hit and time.time() - hit[0] < FEED_TTL:
            return hit[1], ""
    try:
        response = requests.get(EXIT_LIST, timeout=TIMEOUT)
    except Exception as exc:
        return set(), f"exit list: {str(exc)[:160]}"
    if response.status_code >= 400:
        return set(), f"exit list: {short_http_error(response)}"
    rows = {_norm(line) for line in response.text.splitlines() if line.strip() and not line.startswith("#")}
    rows.discard("")
    if not rows:
        return set(), "exit list: empty"
    with _lock:
        _feeds["exits"] = (time.time(), rows)
    return rows, ""


def _relays() -> tuple[dict[str, list[dict[str, Any]]], str]:
    """{address: [{nickname, fingerprint, running}]} from the Onionoo summary."""
    with _lock:
        hit = _feeds.get("relays")
        if hit and time.time() - hit[0] < FEED_TTL:
            return hit[1], ""
    try:
        response = requests.get(f"{ONIONOO}/summary", params={"type": "relay"}, timeout=TIMEOUT)
        body = response.json() if response.status_code < 400 else None
    except Exception as exc:
        return {}, f"onionoo: {str(exc)[:160]}"
    if not isinstance(body, dict):
        return {}, f"onionoo: {short_http_error(response)}"
    table: dict[str, list[dict[str, Any]]] = {}
    for relay in body.get("relays") or []:
        if not isinstance(relay, dict):
            continue
        for addr in relay.get("a") or []:
            ip = _norm(addr)
            if ip:
                table.setdefault(ip, []).append({"nickname": relay.get("n"), "fingerprint": relay.get("f"),
                                                 "running": relay.get("r")})
    if not table:
        return {}, "onionoo: empty relay list"
    with _lock:
        _feeds["relays"] = (time.time(), table)
    return table, ""


def _details(fingerprint: str) -> dict[str, Any]:
    try:
        response = requests.get(f"{ONIONOO}/details", params={"lookup": fingerprint}, timeout=TIMEOUT)
        body = response.json() if response.status_code < 400 else {}
    except Exception:
        return {}
    relays = body.get("relays") if isinstance(body, dict) else None
    if not relays or not isinstance(relays[0], dict):
        return {}
    r = relays[0]
    out = {
        "nickname": r.get("nickname"), "fingerprint": r.get("fingerprint"), "running": r.get("running"),
        "flags": r.get("flags"), "or_addresses": r.get("or_addresses"), "exit_addresses": r.get("exit_addresses"),
        "as": r.get("as"), "as_name": r.get("as_name"), "country": r.get("country"),
        "first_seen": r.get("first_seen"), "last_seen": r.get("last_seen"), "contact": r.get("contact"),
        "platform": r.get("platform"), "verified_host_names": r.get("verified_host_names"),
        "family_size": len(r.get("effective_family") or []) or None,
        "exit_policy_summary": r.get("exit_policy_summary"),
        "link": f"https://metrics.torproject.org/rs.html#details/{r.get('fingerprint')}",
    }
    return {k: v for k, v in out.items() if v not in (None, "", [], {})}


def run(target: str, key: str = "") -> dict[str, Any]:
    target_type, normalized = classify_target(target)
    if target_type != "ip":
        return {"source": "torproject", "target_type": target_type, "error": "unsupported_target_type"}
    ip = _norm(normalized)
    exits, exit_err = _exits()
    relays, relay_err = _relays()
    out: dict[str, Any] = {"source": "torproject", "target_type": "ip", "ip": ip,
                           "tor_exit": ip in exits, "tor_relay": ip in relays}
    if exit_err and relay_err:
        out["error"] = f"{exit_err}; {relay_err}"
        out["transient"] = True
        return out
    for label, err in (("exit_list_error", exit_err), ("relay_list_error", relay_err)):
        if err:
            out[label] = f"partial: {err}"
            out["transient"] = True
    out["checked"] = {"exit_addresses": len(exits), "relay_addresses": len(relays)}
    matches = relays.get(ip) or []
    details = [d for d in (_details(m["fingerprint"]) for m in matches[:3] if m.get("fingerprint")) if d]
    if details:
        out["relays"] = details
        out["calls_made"] = len(details)
    elif matches:
        out["relays"] = matches[:3]
    if out["tor_exit"] or out["tor_relay"]:
        role = "exit" if out["tor_exit"] else "relay"
        out["note"] = (f"Tor {role}: traffic from this IP comes from Tor users, not the relay operator; "
                       "the operator contact and family are public relay metadata")
    else:
        out["note"] = "not a Tor exit or relay in the last week (ExoneraTor answers for older dates)"
    return out


def summary(payload: dict[str, Any]) -> str:
    if payload.get("error"):
        return str(payload["error"])
    if payload.get("tor_exit"):
        return "Tor: exit relay address"
    if payload.get("tor_relay"):
        return "Tor: relay (not an exit)"
    return "Tor: not a relay"
