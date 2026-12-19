"""Spamhaus DROP lists: ASN-DROP for AS numbers, DROP v4/v6 netblocks for IP addresses.

DROP ("Don't Route Or Peer") lists netblocks and ASNs Spamhaus considers hijacked or operated by
criminals.  The files are free, small (DROP v4 ~1,800 lines) and refreshed by Spamhaus about once a
day: stealthops.feeds keeps them on disk (refreshed after FEED_TTL, downloaded at launch).
"""

from __future__ import annotations

import ipaddress
import json
import threading
from typing import Any


from stealthops import feeds

from ._shared import classify_target

FEEDS = {
    "asndrop": "https://www.spamhaus.org/drop/asndrop.json",
    "drop_v4": "https://www.spamhaus.org/drop/drop_v4.json",
    "drop_v6": "https://www.spamhaus.org/drop/drop_v6.json",
}
FEED_TTL = 6 * 3600
_feeds: dict[str, tuple[float, list[dict[str, Any]], str | None]] = {}
_lock = threading.Lock()


def _parse(text: str) -> tuple[list[dict[str, Any]], str | None]:
    """NDJSON (one object per line, a final {"type": "metadata"} line) or a JSON document."""
    rows: list[dict[str, Any]] = []
    feed_type = None
    text = str(text or "").strip()
    for line in text.splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            obj = json.loads(line)
        except ValueError:
            continue
        if isinstance(obj, dict):
            if obj.get("type") == "metadata":
                feed_type = "ndjson"
                continue
            rows.append(obj)
    if not rows and text:
        try:
            payload = json.loads(text)
        except ValueError:
            payload = None
        if isinstance(payload, dict):
            feed_type = payload.get("type")
            rows = [r for r in payload.get("records") or [] if isinstance(r, dict)]
        elif isinstance(payload, list):
            rows = [r for r in payload if isinstance(r, dict)]
    return rows, feed_type or "ndjson"


def _feed(name: str) -> tuple[list[dict[str, Any]], str | None, str]:
    """(rows, feed_type, error) for one DROP file (disk/memory copy from stealthops.feeds)."""
    text, fetched, error = feeds.get(name)
    if text is None:
        return [], None, f"{name}: {error}"
    with _lock:
        hit = _feeds.get(name)
        if hit and hit[0] == fetched:
            return hit[1], hit[2], ""
    rows, feed_type = _parse(text)
    if not rows:
        return [], None, f"{name}: empty or unreadable list"
    with _lock:
        _feeds[name] = (fetched, rows, feed_type)
    return rows, feed_type, ""


for _name, _url in FEEDS.items():
    feeds.register(_name, _url, FEED_TTL, headers={"accept": "application/json"},
                   validate=lambda text: bool(_parse(text)[0]))


def run(target: str, key: str) -> dict[str, Any]:
    target_type, normalized = classify_target(target)
    if target_type == "ip":
        return _ip(normalized)
    if target_type != "asn":
        return {"source": "spamhaus", "target_type": target_type, "error": "spamhaus_drop_requires_ip_or_asn_target"}

    rows, feed_type, error = _feed("asndrop")
    if error:
        return {"source": "spamhaus", "target_type": target_type, "asn": int(normalized), "error": error}
    matches: list[dict[str, Any]] = []
    for row in rows:
        asn_raw = str(row.get("asn") or row.get("asn_number") or row.get("autonomous_system_number") or "").strip().upper()
        if asn_raw.startswith("AS"):
            asn_raw = asn_raw[2:].strip()
        if asn_raw == normalized:
            matches.append(row)

    listed = bool(matches)
    first = matches[0] if matches else {}
    return {
        "source": "spamhaus",
        "target_type": target_type,
        "list": "ASN-DROP",
        "asn": int(normalized),
        "listed": listed,
        "risk_level": "high" if listed else "low",
        "match_count": len(matches),
        "as_name": first.get("asname") if isinstance(first, dict) else None,
        "domain": first.get("domain") if isinstance(first, dict) else None,
        "country_code": first.get("cc") if isinstance(first, dict) else None,
        "rir": first.get("rir") if isinstance(first, dict) else None,
        "feed_type": feed_type or "ndjson",
    }


def _ip(ip: str) -> dict[str, Any]:
    addr = ipaddress.ip_address(ip)
    name = "drop_v4" if addr.version == 4 else "drop_v6"
    out: dict[str, Any] = {"source": "spamhaus", "target_type": "ip", "ip": ip, "list": f"DROP (IPv{addr.version})"}
    rows, _feed_type, error = _feed(name)
    if error:
        out["error"] = error
        return out
    matches = []
    for row in rows:
        try:
            net = ipaddress.ip_network(str(row.get("cidr") or ""), strict=False)
        except ValueError:
            continue
        if addr in net:
            matches.append({"cidr": str(net), "sblid": row.get("sblid"), "rir": row.get("rir")})
    matches.sort(key=lambda m: -ipaddress.ip_network(m["cidr"]).prefixlen)  # most specific first
    out.update(listed=bool(matches), risk_level="high" if matches else "low", entries_checked=len(rows))
    if matches:
        out["drop_matches"] = matches
        out["drop_note"] = ("Spamhaus DROP: netblock hijacked or operated by criminals (its SBL record, sblid, "
                            "says why); traffic to or from it is dropped by many networks")
    return out


def summary(payload: dict[str, Any]) -> str:
    listed = "yes" if payload.get("listed") else "no"
    if payload.get("target_type") == "ip":
        return f"spamhaus ip={payload.get('ip')} drop_listed={listed}"
    return f"spamhaus asn=AS{payload.get('asn')} listed={listed}"
