"""PeeringDB adapter (ASN targets): what kind of network an AS is and where it physically connects.

PeeringDB is the operator-maintained registry of networks, internet exchanges (IXPs) and data-centre
facilities.  Free, no key needed for reads (anonymous queries are rate limited; an optional
PEERINGDB_API_KEY raises the limit).  Two calls: the network with its sets expanded (depth=2) and its
organisation.  Entries are self-reported by the operator: networks that never registered are absent.
"""

from __future__ import annotations

import os
from typing import Any

import requests

from ._shared import classify_target, short_http_error

API = "https://www.peeringdb.com/api"
TIMEOUT = (6, 20)
LIST_CAP = 40
NOTES_CAP = 600


def _get(path: str, key: str) -> tuple[list[dict[str, Any]], str]:
    headers = {"accept": "application/json"}
    if key:
        headers["Authorization"] = f"Api-Key {key}"
    try:
        response = requests.get(f"{API}/{path}", headers=headers, timeout=TIMEOUT)
    except Exception as exc:
        return [], str(exc)[:200]
    if response.status_code >= 400:
        return [], short_http_error(response)
    try:
        data = response.json().get("data")
    except ValueError:
        return [], "unexpected_non_json_response"
    return [d for d in data or [] if isinstance(d, dict)], ""


def run(target: str, key: str | None = None) -> dict[str, Any]:
    target_type, normalized = classify_target(target)
    if target_type != "asn":
        return {"source": "peeringdb", "target_type": target_type, "error": f"unsupported_target_type:{target_type}"}
    token = key or os.environ.get("PEERINGDB_API_KEY", "")
    out: dict[str, Any] = {"source": "peeringdb", "target_type": "asn", "asn": int(normalized), "calls_made": 1}
    nets, error = _get(f"net?asn={normalized}&depth=2", token)
    if error:
        out["error"] = error
        return out
    if not nets:
        out.update(found=False, note="not registered in PeeringDB (common for small, hosting-only or abuse-run networks)")
        return out
    net = nets[0]
    out["found"] = True
    out["link"] = f"https://www.peeringdb.com/net/{net.get('id')}"
    for field, name in (("name", "name"), ("aka", "aka"), ("name_long", "name_long"), ("website", "website"),
                        ("info_types", "network_types"), ("info_scope", "scope"), ("info_ratio", "traffic_ratio"),
                        ("info_traffic", "traffic_level"), ("info_prefixes4", "prefixes4_declared"),
                        ("info_prefixes6", "prefixes6_declared"), ("irr_as_set", "irr_as_set"),
                        ("policy_general", "peering_policy"), ("policy_url", "policy_url"),
                        ("looking_glass", "looking_glass"), ("route_server", "route_server"),
                        ("rir_status", "rir_status"), ("status", "status"), ("ix_count", "ix_count"),
                        ("fac_count", "facility_count"), ("created", "created"), ("updated", "updated")):
        value = net.get(field)
        if value not in (None, "", []):
            out[name] = value
    if not out.get("network_types") and net.get("info_type"):
        out["network_types"] = [net["info_type"]]
    notes = str(net.get("notes") or "").strip()
    if notes:
        out["notes"] = notes[:NOTES_CAP] + ("..." if len(notes) > NOTES_CAP else "")
    exchanges = []
    for row in net.get("netixlan_set") or []:
        if isinstance(row, dict):
            exchanges.append({k: v for k, v in {
                "exchange": row.get("name"), "speed_mbps": row.get("speed"), "ipaddr4": row.get("ipaddr4"),
                "ipaddr6": row.get("ipaddr6"), "route_server_peer": row.get("is_rs_peer"),
                "operational": row.get("operational"),
            }.items() if v not in (None, "")})
    if exchanges:
        out["exchanges"] = exchanges[:LIST_CAP]
        if len(exchanges) > LIST_CAP:
            out["exchanges_total"] = len(exchanges)
    facilities = []
    for row in net.get("netfac_set") or []:
        if isinstance(row, dict):
            facilities.append({k: v for k, v in {"facility": row.get("name"), "city": row.get("city"),
                                                 "country": row.get("country")}.items() if v})
    if facilities:
        out["facilities"] = facilities[:LIST_CAP]
        if len(facilities) > LIST_CAP:
            out["facilities_total"] = len(facilities)
    contacts = [{k: v for k, v in {"role": c.get("role"), "name": c.get("name"), "email": c.get("email"),
                                   "phone": c.get("phone"), "url": c.get("url")}.items() if v}
                for c in net.get("poc_set") or [] if isinstance(c, dict)]
    contacts = [c for c in contacts if len(c) > 1]
    if contacts:
        out["contacts"] = contacts[:10]
        out["contact_emails"] = sorted({c["email"] for c in contacts if c.get("email")})
    if net.get("org_id"):
        orgs, org_error = _get(f"org/{net['org_id']}", token)
        out["calls_made"] = 2
        if org_error:
            out["organization_error"] = org_error
        elif orgs:
            org = orgs[0]
            out["organization"] = {k: v for k, v in {
                "name": org.get("name"), "aka": org.get("aka"), "website": org.get("website"),
                "address": ", ".join(x for x in (org.get("address1"), org.get("address2")) if x) or None,
                "city": org.get("city"), "state": org.get("state"), "zipcode": org.get("zipcode"),
                "country": org.get("country"), "created": org.get("created"),
            }.items() if v}
    return out


def summary(payload: dict[str, Any]) -> str:
    if not payload.get("found"):
        return f"peeringdb asn=AS{payload.get('asn')} not registered"
    kinds = "/".join(payload.get("network_types") or []) or "-"
    return (f"peeringdb asn=AS{payload.get('asn')} name={payload.get('name')} type={kinds} "
            f"ix={payload.get('ix_count', 0)} facilities={payload.get('facility_count', 0)}")
