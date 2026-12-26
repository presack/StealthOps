"""Malpedia (Fraunhofer FKIE): malware family and threat actor reference, not an indicator database.

There is no IP / domain / URL search: Malpedia answers "what is this family / actor" (names used by
vendors, attribution, curated reports, YARA rules) and, with a registered key, "is this sample in the
corpus".  Used on demand (`malware_family`, `threat_actor`, `malpedia_sample`) and to give file_lookup's
family names context; never run per indicator.

Shapes checked live 2026-12-25 on public names (no key):
  get/family/<id>  -> {common_name, alt_names[], attribution[], description, urls[], updated, uuid,
                       notes[], sources[], library_entries[]}; unknown id -> 404 {"detail": ...}
  find/family/<s>  -> [{name, alt_names[]}] (substring match; [] when none)
  find/actor/<s>   -> [{name, common_name, synonyms[]}]
  get/actor/<id>   -> {value, description, meta{synonyms, country, refs, attribution-confidence, ...},
                       families{...}, related, uuid}
  get/yara/<id>    -> {tlp_white: {<rule file>: <text>}, ...} (green / amber with a key)
  get/version      -> {version, date};  check/apikey without a token -> 403 "No token provided."
Registered-only (NOT checked yet, waiting for a key): get/sample/<md5|sha256>/info, list/samples/<id>.
Auth: header `Authorization: apitoken <key>`.  No rate-limit headers were seen.
"""

from __future__ import annotations

import os
import re
from typing import Any
from urllib.parse import quote

import requests

from stealthops.enrichment.providers._shared import request_error

API = os.environ.get("MALPEDIA_API_ROOT", "https://malpedia.caad.fkie.fraunhofer.de/api").rstrip("/")
SITE = "https://malpedia.caad.fkie.fraunhofer.de"
TIMEOUT = (6, 20)
MAX_REFERENCES = 15


def _get(path: str, key: str | None = None) -> tuple[Any, str | None]:
    headers = {"accept": "application/json", "user-agent": "StealthOps"}
    if key:
        headers["authorization"] = f"apitoken {key}"
    try:
        r = requests.get(f"{API}/{path}", headers=headers, timeout=TIMEOUT)
    except requests.RequestException as exc:
        return None, request_error("malpedia", exc)
    if r.status_code == 404:
        return None, "not_found"
    try:
        body = r.json()
    except ValueError:
        body = None
    if r.status_code >= 400:
        detail = body.get("detail") if isinstance(body, dict) else None
        return None, f"http {r.status_code}: {detail}" if detail else f"http {r.status_code}"
    return body, None


def family_link(fid: str) -> str:
    return f"{SITE}/details/{fid}"


def actor_link(aid: str) -> str:
    return f"{SITE}/actor/{aid}"


def _norm(text: Any) -> str:
    return re.sub(r"[^a-z0-9]", "", str(text or "").lower())


def find_family(needle: str) -> tuple[list[dict[str, Any]], str | None]:
    body, err = _get(f"find/family/{quote(str(needle).lower(), safe='')}")
    if err:
        return [], None if err == "not_found" else err
    return [r for r in body or [] if isinstance(r, dict) and r.get("name")], None


def find_actor(needle: str) -> tuple[list[dict[str, Any]], str | None]:
    body, err = _get(f"find/actor/{quote(str(needle).lower(), safe='')}")
    if err:
        return [], None if err == "not_found" else err
    return [r for r in body or [] if isinstance(r, dict) and r.get("name")], None


def exact_families(needle: str, rows: list[dict[str, Any]]) -> list[str]:
    """Family ids whose name (after the platform prefix) or an alt name equals the needle, ignoring case
    and punctuation.  find/family is a substring search: "emotet" also returns unrelated ids."""
    want = _norm(needle.split(".", 1)[1] if re.match(r"^[a-z0-9]+\.", needle.lower()) else needle)
    out = []
    for row in rows:
        name = str(row["name"])
        if want and (_norm(name.split(".", 1)[-1]) == want or any(_norm(a) == want for a in row.get("alt_names") or [])):
            out.append(name)
    return out


def exact_actors(needle: str, rows: list[dict[str, Any]]) -> list[str]:
    want = _norm(needle)
    return [str(r["name"]) for r in rows
            if want and want in {_norm(r.get("name")), _norm(r.get("common_name")),
                                 *(_norm(s) for s in r.get("synonyms") or [])}]


def family(fid: str, key: str | None = None) -> dict[str, Any]:
    body, err = _get(f"get/family/{quote(fid, safe='.')}", key)
    if err:
        return {"source": "malpedia", "id": fid, "error": err}
    urls = [u for u in body.get("urls") or [] if isinstance(u, str)]
    out = {"source": "malpedia", "id": fid, "common_name": body.get("common_name"),
           "alt_names": list(body.get("alt_names") or []), "attribution": list(body.get("attribution") or []),
           "description": str(body.get("description") or "")[:2000], "updated": body.get("updated"),
           "reference_count": len(urls), "references": urls[-MAX_REFERENCES:][::-1], "link": family_link(fid)}
    rules, rule_err = _get(f"get/yara/{quote(fid, safe='.')}", key)
    if isinstance(rules, dict):
        out["yara_rules"] = {tlp: sorted(v) for tlp, v in rules.items() if isinstance(v, dict) and v}
    elif rule_err and rule_err != "not_found":
        out["yara_error"] = rule_err
    return out


def actor(aid: str, key: str | None = None) -> dict[str, Any]:
    body, err = _get(f"get/actor/{quote(aid, safe='')}", key)
    if err:
        return {"source": "malpedia", "id": aid, "error": err}
    meta = body.get("meta") if isinstance(body.get("meta"), dict) else {}
    families = body.get("families")
    fams = sorted(families) if isinstance(families, dict) else [str(f) for f in families or []]
    refs = [r for r in meta.get("refs") or [] if isinstance(r, str)]
    return {"source": "malpedia", "id": aid, "common_name": body.get("value"),
            "synonyms": list(meta.get("synonyms") or []), "country": meta.get("country"),
            "suspected_state_sponsor": meta.get("cfr-suspected-state-sponsor"),
            "attribution_confidence": meta.get("attribution-confidence"),
            "target_categories": meta.get("cfr-target-category") or meta.get("targeted-sector"),
            "description": str(body.get("description") or "")[:2000],
            "families": fams[:60], "family_count": len(fams), "reference_count": len(refs),
            "references": refs[:MAX_REFERENCES], "link": actor_link(aid)}


def sample_info(file_hash: str, key: str) -> dict[str, Any]:
    """get/sample/<hash>/info (registered key).  Answer shape unverified: passed through, bounded."""
    body, err = _get(f"get/sample/{file_hash}/info", key)
    if err == "not_found":
        return {"source": "malpedia", "found": False}
    if err:
        return {"source": "malpedia", "error": err}
    return {"source": "malpedia", "found": True, "info": _bounded(body),
            "shape_note": "Malpedia's sample answer is not yet checked against a live key: fields passed through"}


def check_key(key: str) -> dict[str, Any]:
    body, err = _get("check/apikey", key)
    return {"valid": err is None, "error": err, "detail": body.get("detail") if isinstance(body, dict) else None}


def _bounded(value: Any, depth: int = 0) -> Any:
    if depth > 4:
        return "…"
    if isinstance(value, dict):
        return {str(k)[:80]: _bounded(v, depth + 1) for k, v in list(value.items())[:60]}
    if isinstance(value, list):
        return [_bounded(v, depth + 1) for v in value[:50]]
    if isinstance(value, str):
        return value[:500]
    return value


def run(target: str, key: str | None = None) -> dict[str, Any]:
    """Malpedia has no indicator search: never runs on IPs / domains / URLs (on demand tools only)."""
    return {"source": "malpedia", "error": "unsupported_target_type",
            "note": "Malpedia is a family / actor reference: use malware_family, threat_actor or malpedia_sample"}


def summary(payload: dict[str, Any]) -> str:
    if payload.get("error"):
        return f"Malpedia: {payload['error']}"
    return f"Malpedia: {payload.get('common_name') or payload.get('id')}"
