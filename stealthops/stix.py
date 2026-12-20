"""A case as a STIX 2.1 bundle (zero project imports, no stix2 dependency).

Every exportable entity becomes a STIX Cyber-observable (deterministic id, so re-exports and other
tools agree on the same object); pivot- and detect-tier entities also get an indicator (pattern +
"based-on" relationship); each queried target is linked to what it produced with a "related-to"
relationship carrying StealthOps' relation text; analyst notes become note objects; one grouping
(the case) references everything.  Values are never defanged: STIX consumers (MISP, OpenCTI) need
the real values.  Types STIX has no observable for (tracker IDs, contact handles, OTX pulses,
registrars) are counted in `not_exported`, not invented as custom objects.
"""

from __future__ import annotations

import ipaddress
import json
import re
import uuid
from datetime import datetime, timezone
from typing import Any
from urllib.parse import quote

# STIX 2.1 namespace for deterministic SCO ids (spec section 2.9).
SCO_NAMESPACE = uuid.UUID("00abedb4-aa42-466c-9c01-fed23315a9b7")
# Our own namespace for SDO / SRO ids (UUIDv5, where the spec suggests v4): a re-export of the same case
# keeps its ids, so MISP / OpenCTI update the objects instead of duplicating them.
SDO_NAMESPACE = uuid.uuid5(uuid.NAMESPACE_URL, "https://github.com/presack/StealthOps/stix")
HASH_NAMES = {32: "MD5", 40: "SHA-1", 64: "SHA-256", 128: "SHA-512"}
INDICATOR_TYPES = {"detect": ["malicious-activity"], "pivot": ["attribution"]}


def _ts(value: Any = None) -> str:
    """STIX timestamp (UTC, millisecond precision, Z)."""
    if value:
        text = str(value).strip().replace(" ", "T")
        try:
            moment = datetime.fromisoformat(text.replace("Z", "+00:00"))
        except ValueError:
            try:
                moment = datetime.strptime(text[:10], "%Y-%m-%d")
            except ValueError:
                moment = None
        if moment is not None:
            if moment.tzinfo is None:
                moment = moment.replace(tzinfo=timezone.utc)
            return moment.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"


def _canonical(obj: dict[str, Any]) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def _quote(value: str) -> str:
    return "'" + str(value).replace("\\", "\\\\").replace("'", "\\'") + "'"


def classify(value: str) -> str | None:
    """Our entity type for a raw value (targets are stored as typed by the analyst)."""
    text = str(value or "").strip().rstrip(".")
    if not text:
        return None
    if re.match(r"(?i)^https?://", text):
        return "url"
    if re.fullmatch(r"(?i)AS\d{1,10}", text):
        return "asn"
    try:
        ipaddress.ip_address(text)
        return "ip"
    except ValueError:
        pass
    if re.fullmatch(r"[^@\s]+@[^@\s]+\.[^@\s]+", text):
        return "email"
    if re.fullmatch(r"(?i)[0-9a-f]+", text) and len(text) in HASH_NAMES:
        return "hash"
    if re.fullmatch(r"(?i)[a-z0-9_-]+(\.[a-z0-9_-]+)+", text):
        return "domain"
    return None


def observable(etype: str, value: str) -> tuple[dict[str, Any], str] | None:
    """(SCO, pattern) for one of our entities, or None when STIX has no observable for the type."""
    value = str(value or "").strip()
    if etype == "ip":
        try:
            version = ipaddress.ip_address(value).version
        except ValueError:
            return None
        stype, props = ("ipv4-addr" if version == 4 else "ipv6-addr"), {"value": value}
        pattern = f"[{stype}:value = {_quote(value)}]"
    elif etype == "domain":
        stype, props = "domain-name", {"value": value.lower().rstrip(".")}
        pattern = f"[domain-name:value = {_quote(props['value'])}]"
    elif etype == "url":
        # STIX url values must be valid URIs: percent-encode what a URI can't carry (spaces, backslashes...)
        value = quote(value, safe=":/?#[]@!$&'()*+,;=%~")
        stype, props = "url", {"value": value}
        pattern = f"[url:value = {_quote(value)}]"
    elif etype == "email":
        stype, props = "email-addr", {"value": value}
        pattern = f"[email-addr:value = {_quote(value)}]"
    elif etype == "hash":
        name = HASH_NAMES.get(len(value))
        if not name or not re.fullmatch(r"(?i)[0-9a-f]+", value):
            return None
        stype, props = "file", {"hashes": {name: value.lower()}}
        pattern = f"[file:hashes.{_quote(name)} = {_quote(value.lower())}]"
    elif etype == "asn":
        digits = re.sub(r"(?i)^AS", "", value)
        if not digits.isdigit():
            return None
        stype, props = "autonomous-system", {"number": int(digits)}
        pattern = f"[autonomous-system:number = {int(digits)}]"
    else:
        return None
    sco = {"type": stype, "spec_version": "2.1",
           "id": f"{stype}--{uuid.uuid5(SCO_NAMESPACE, _canonical(props))}", **props}
    return sco, pattern


def _sdo_id(stype: str, *parts: str) -> str:
    return f"{stype}--{uuid.uuid5(SDO_NAMESPACE, chr(0).join(parts))}"


def bundle(rows: list[dict[str, Any]], meta: dict[str, Any]) -> tuple[dict[str, Any], dict[str, Any]]:
    """(bundle, stats) for case entities (cases.get_entities); meta: case, description, exported_at.
    stats: object counts per STIX type and `not_exported` per entity type."""
    case = str(meta.get("case") or "case")
    now = _ts(meta.get("exported_at"))
    objects: dict[str, dict[str, Any]] = {}
    not_exported: dict[str, int] = {}
    sco_by_key: dict[tuple[str, str], str] = {}

    def add(obj: dict[str, Any]) -> str:
        objects.setdefault(obj["id"], obj)
        return obj["id"]

    for row in rows:
        made = observable(str(row.get("type")), str(row.get("value")))
        if not made:
            not_exported[str(row.get("type"))] = not_exported.get(str(row.get("type")), 0) + 1
            continue
        sco, pattern = made
        sco_id = add(sco)
        sco_by_key[(str(row["type"]), str(row["value"]).lower())] = sco_id
        tier = str(row.get("tier") or "")
        labels = [f"tier:{tier}"] if tier else []
        if row.get("noise"):
            labels.append(f"noise:{row['noise']}")
        relations = [str(r) for r in row.get("relations") or [] if r]
        if tier in INDICATOR_TYPES and not row.get("noise"):
            created = _ts(row.get("added_at") or now)
            indicator = {
                "type": "indicator", "spec_version": "2.1",
                "id": _sdo_id("indicator", case, str(row["type"]), str(row["value"]).lower()),
                "created": created, "modified": _ts(row.get("updated_at") or created),
                "name": str(row["value"]), "indicator_types": INDICATOR_TYPES[tier],
                "pattern": pattern, "pattern_type": "stix",
                "valid_from": _ts(row.get("first_seen") or row.get("added_at") or now), "labels": labels,
            }
            text = "; ".join(relations)
            if row.get("sources"):
                text += (" | " if text else "") + "sources: " + ", ".join(str(s) for s in row["sources"][:10])
            if text:
                indicator["description"] = text[:2000]
            ind_id = add(indicator)
            add({"type": "relationship", "spec_version": "2.1", "id": _sdo_id("relationship", ind_id, sco_id),
                 "created": indicator["created"], "modified": indicator["modified"],
                 "relationship_type": "based-on", "source_ref": ind_id, "target_ref": sco_id})
        if row.get("note"):
            add({"type": "note", "spec_version": "2.1", "id": _sdo_id("note", case, sco_id, str(row["note"])),
                 "created": _ts(row.get("updated_at") or now), "modified": _ts(row.get("updated_at") or now),
                 "content": str(row["note"]), "object_refs": [sco_id]})
        row["_sco_id"] = sco_id

    for row in rows:   # queried target -> what it produced
        sco_id = row.pop("_sco_id", None)
        if not sco_id:
            continue
        relations = [str(r) for r in row.get("relations") or [] if r]
        for target in row.get("targets") or []:
            ttype = classify(target)
            made = observable(ttype, target) if ttype else None
            if not made or made[0]["id"] == sco_id:
                continue
            target_id = add(made[0])
            stamp = _ts(row.get("added_at") or now)
            rel = {"type": "relationship", "spec_version": "2.1",
                   "id": _sdo_id("relationship", target_id, sco_id), "created": stamp, "modified": stamp,
                   "relationship_type": "related-to", "source_ref": target_id, "target_ref": sco_id}
            if relations:
                rel["description"] = "; ".join(relations)[:1000]
            for key, field in (("first_seen", "start_time"), ("last_seen", "stop_time")):
                if row.get(key):
                    rel[field] = _ts(row[key])
            if rel.get("start_time") and rel.get("stop_time") and rel["stop_time"] <= rel["start_time"]:
                rel.pop("stop_time")   # STIX: stop_time must be later than start_time
            add(rel)

    grouping = {"type": "grouping", "spec_version": "2.1", "id": _sdo_id("grouping", case),
                "created": now, "modified": now, "name": case, "context": "suspicious-activity",
                "object_refs": list(objects) or [], "labels": ["stealthops-case"]}
    if meta.get("description"):
        grouping["description"] = str(meta["description"])
    out_objects = list(objects.values())
    if out_objects:
        out_objects.append(grouping)   # a grouping must reference at least one object
    counts: dict[str, int] = {}
    for obj in out_objects:
        counts[obj["type"]] = counts.get(obj["type"], 0) + 1
    return ({"type": "bundle", "id": f"bundle--{uuid.uuid4()}", "objects": out_objects},
            {"objects": counts, "not_exported": not_exported})
