"""Is an IP part of the Tor network?  Keyless, from the Tor Project's own data.

- Exit list (check.torproject.org/torbulkexitlist): addresses exits are seen leaving from.
- Onionoo summary (onionoo.torproject.org/summary): every relay of the last week with its
  OR addresses (~1 MB).
Both are kept on disk by stealthops.feeds (downloaded at launch, refreshed after FEED_TTL) and
matched locally; only a match costs one
Onionoo details request (nickname, flags, AS, first/last seen, contact, family, exit policy).
An exit's traffic leaves from the exit list address, which can differ from its OR address, so
both are checked.  Not on either list = not a relay in the last week (ExoneraTor answers for
older dates).
"""

from __future__ import annotations

import ipaddress
import json
import threading
from typing import Any, Callable

import requests

from stealthops import feeds

from ._shared import classify_target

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


def _parse_exits(text: str) -> set[str]:
    rows = {_norm(line) for line in str(text or "").splitlines() if line.strip() and not line.startswith("#")}
    rows.discard("")
    return rows


def _parse_relays(text: str) -> dict[str, list[dict[str, Any]]]:
    try:
        body = json.loads(text)
    except ValueError:
        return {}
    table: dict[str, list[dict[str, Any]]] = {}
    for relay in (body.get("relays") if isinstance(body, dict) else None) or []:
        if not isinstance(relay, dict):
            continue
        for addr in relay.get("a") or []:
            ip = _norm(addr)
            if ip:
                table.setdefault(ip, []).append({"nickname": relay.get("n"), "fingerprint": relay.get("f"),
                                                 "running": relay.get("r")})
    return table


def _cached(name: str, parse: Callable[[str], Any], label: str) -> tuple[Any, str]:
    text, fetched, error = feeds.get(name)
    if text is None:
        return parse(""), f"{label}: {error}"
    with _lock:
        hit = _feeds.get(name)
        if hit and hit[0] == fetched:
            return hit[1], ""
    value = parse(text)
    if not value:
        return value, f"{label}: empty or unexpected list"
    with _lock:
        _feeds[name] = (fetched, value)
    return value, ""


def _exits() -> tuple[set[str], str]:
    return _cached("tor_exits", _parse_exits, "exit list")


def _relays() -> tuple[dict[str, list[dict[str, Any]]], str]:
    """{address: [{nickname, fingerprint, running}]} from the Onionoo summary."""
    return _cached("tor_relays", _parse_relays, "onionoo")


feeds.register("tor_exits", EXIT_LIST, FEED_TTL, validate=lambda text: bool(_parse_exits(text)))
feeds.register("tor_relays", f"{ONIONOO}/summary", FEED_TTL, params={"type": "relay"},
               validate=lambda text: bool(_parse_relays(text)))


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
