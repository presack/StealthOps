"""RIPE database: hints about who held an ASN whose aut-num object is gone (keyless).

RIPEstat's as-overview answers an empty holder for a deleted aut-num, and the RIPE database keeps no
versions of a deleted object.  What still names the ASN: as-sets that list it (now, or in an earlier
revision: as-set revisions are kept and dated) and other networks' aut-nums whose import / export
policy names it.  Used by ripestat (ASNs with no holder, origin ASNs of an IP's prefix) and the
`asn_as_sets` tool (any ASN).

Endpoints (shapes checked live 2026-12-24 on RIPE NCC's own AS3333 / AS-RIPENCC):
- full-text search  apps.db.ripe.net/db-web-ui/api/rest/fulltextsearch/select?q=AS<n> AND object-type:as-set
  -> result.docs[].doc.strs[].str {name, value}; the object-type filter keeps route objects out
- rest.db.ripe.net/ripe/as-set/<name>/versions -> versions.version[] {revision, date, operation, deleted}
- rest.db.ripe.net/ripe/as-set/<name>/versions/<rev> and /ripe/aut-num/AS<n>
  -> objects.object[0].attributes.attribute[] {name, value}; 404 = no such object
Leads, not attribution: an as-set lists the networks its maintainer meant to announce or accept.
"""

from __future__ import annotations

import re
from contextvars import ContextVar
from typing import Any

import requests

from stealthops.enrichment.providers._shared import request_error

FULLTEXT_URL = "https://apps.db.ripe.net/db-web-ui/api/rest/fulltextsearch/select"
REST_URL = "https://rest.db.ripe.net/ripe"
TIMEOUT = (6, 30)           # the full-text search can be slow
FULLTEXT_ROWS = 50
MAX_AS_SETS = 8
MAX_REVISIONS = 12
MAX_PEERS = 10
FULLTEXT_TTL = 7 * 86400
VERSIONS_TTL = 86400
REVISION_TTL = 30 * 86400   # a past revision never changes
OBJECT_TTL = 86400
HEADERS = {"Accept": "application/json", "User-Agent": "stealthops"}
POLICY_ATTRS = ("import", "export", "mp-import", "mp-export", "default", "mp-default")
_FRESH: ContextVar[bool] = ContextVar("ripedb_fresh", default=False)
LEAD_NOTE = ("as-sets list the networks their maintainer announces or accepts, and peers name the ASN in "
             "their routing policy: leads to the former holder, not proof of who it was")


def _cached(scope: str, key: str, ttl: int, fetch: Any) -> tuple[Any, str | None]:
    """(value, error) through the result cache; errors are not cached."""
    from stealthops import cache
    hit = None if _FRESH.get() else cache.get(key, scope, ttl=ttl)
    if hit:
        return hit[0].get("value"), None
    value, err = fetch()
    if err is None:
        cache.put(key, scope, {"value": value})
    return value, err


def _get_json(url: str, params: dict[str, Any] | None = None) -> tuple[Any, str | None, int]:
    try:
        response = requests.get(url, params=params, headers=HEADERS, timeout=TIMEOUT)
    except requests.RequestException as exc:
        return None, request_error("ripedb", exc, TIMEOUT[1]), 0
    if response.status_code == 404:
        return None, None, 404
    if response.status_code >= 400:
        return None, f"ripedb: http {response.status_code}", response.status_code
    try:
        return response.json(), None, response.status_code
    except ValueError:
        return None, "ripedb: non-JSON answer", response.status_code


def asn_token(asn: int) -> re.Pattern[str]:
    return re.compile(rf"(?i)(?<![\w-])AS{int(asn)}(?![\w-])")


def fulltext(asn: int, object_type: str) -> tuple[list[str], str | None]:
    """Primary keys of the RIPE objects of one type whose text mentions AS<n> (current objects)."""
    def fetch() -> tuple[list[str], str | None]:
        body, err, _ = _get_json(FULLTEXT_URL, {"q": f"AS{int(asn)} AND object-type:{object_type}",
                                                "wt": "json", "rows": FULLTEXT_ROWS})
        if err or not isinstance(body, dict):
            return [], err or "ripedb: empty full-text answer"
        keys: list[str] = []
        for doc in (body.get("result") or {}).get("docs") or []:
            fields = {s.get("str", {}).get("name"): s.get("str", {}).get("value")
                      for s in (doc.get("doc") or {}).get("strs") or [] if isinstance(s, dict)}
            if fields.get("object-type") == object_type and fields.get("lookup-key"):
                keys.append(str(fields["lookup-key"]))
        return keys, None
    value, err = _cached("ripedb:fulltext", f"{object_type}:AS{int(asn)}", FULLTEXT_TTL, fetch)
    return list(value or []), err


def _attributes(body: Any) -> list[tuple[str, str]]:
    try:
        attrs = body["objects"]["object"][0]["attributes"]["attribute"]
    except (KeyError, IndexError, TypeError):
        return []
    return [(str(a.get("name") or ""), str(a.get("value") or "")) for a in attrs if isinstance(a, dict)]


def get_object(object_type: str, key: str) -> tuple[list[tuple[str, str]] | None, str | None]:
    """Current object attributes; (None, None) when the database has no such object."""
    def fetch() -> tuple[Any, str | None]:
        body, err, status = _get_json(f"{REST_URL}/{object_type}/{key}", {"unfiltered": ""})
        if status == 404:
            return {"missing": True}, None
        return ({"attributes": _attributes(body)} if not err else None), err
    value, err = _cached("ripedb:object", f"{object_type}:{key}", OBJECT_TTL, fetch)
    if err or not value or value.get("missing"):
        return None, err
    return [tuple(a) for a in value.get("attributes") or []], None


def versions(object_type: str, key: str) -> tuple[list[dict[str, Any]], str | None]:
    """[{revision, date, operation, deleted}] oldest first; [] when none are kept."""
    def fetch() -> tuple[Any, str | None]:
        body, err, status = _get_json(f"{REST_URL}/{object_type}/{key}/versions")
        if status == 404:
            return [], None
        if err:
            return None, err
        rows = ((body or {}).get("versions") or {}).get("version") or []
        return [{"revision": r.get("revision"), "date": str(r.get("date") or "")[:10] or None,
                 "operation": r.get("operation"), "deleted": r.get("deleted")}
                for r in rows if isinstance(r, dict)], None
    value, err = _cached("ripedb:versions", f"{object_type}:{key}", VERSIONS_TTL, fetch)
    return list(value or []), err


def revision(object_type: str, key: str, rev: Any) -> tuple[list[tuple[str, str]] | None, str | None]:
    def fetch() -> tuple[Any, str | None]:
        body, err, status = _get_json(f"{REST_URL}/{object_type}/{key}/versions/{rev}")
        if status == 404:
            return {"missing": True}, None
        return ({"attributes": _attributes(body)} if not err else None), err
    value, err = _cached("ripedb:revision", f"{object_type}:{key}:{rev}", REVISION_TTL, fetch)
    if err or not value or value.get("missing"):
        return None, err
    return [tuple(a) for a in value.get("attributes") or []], None


def _parallel(fn: Any, items: list[Any], workers: int = 6) -> list[Any]:
    """fn over items on a small pool, results in order (the _FRESH flag goes with each call)."""
    if len(items) <= 1:
        return [fn(i) for i in items]
    from concurrent.futures import ThreadPoolExecutor
    from contextvars import copy_context
    with ThreadPoolExecutor(max_workers=min(workers, len(items))) as pool:
        futures = [pool.submit(copy_context().run, fn, i) for i in items]
        return [f.result() for f in futures]


def _values(attrs: list[tuple[str, str]], *names: str) -> list[str]:
    out: list[str] = []
    for name, value in attrs:
        if name in names:
            for part in re.split(r"[,\s]+", value):
                if part and part not in out:
                    out.append(part)
    return out


def _pick_revisions(rows: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Every revision when there are few; else the oldest and newest halves of MAX_REVISIONS."""
    usable = [r for r in rows if r.get("revision") is not None]
    if len(usable) <= MAX_REVISIONS:
        return usable
    half = MAX_REVISIONS // 2
    return usable[:half] + usable[-half:]


def as_set_history(name: str, asn: int) -> dict[str, Any]:
    """One as-set: maintainer / contacts / org and the dated windows in which AS<n> was a member."""
    token = asn_token(asn)
    out: dict[str, Any] = {"as_set": name}
    rows, err = versions("as-set", name)
    if err:
        out["error"] = err
        return out
    picked = _pick_revisions(rows)
    if len(picked) < len([r for r in rows if r.get("revision") is not None]):
        out["revisions_skipped"] = len(rows) - len(picked)
    windows: list[dict[str, Any]] = []
    current: dict[str, Any] | None = None
    latest_attrs: list[tuple[str, str]] = []
    fetched = _parallel(lambda r: revision("as-set", name, r["revision"]), picked)
    for row, (attrs, rev_err) in zip(picked, fetched):
        if rev_err:
            out.setdefault("revision_errors", []).append(f"revision {row['revision']}: {rev_err}")
            continue
        if attrs is None:
            continue
        latest_attrs = attrs
        listed = any(token.search(v) for n, v in attrs if n in ("members", "mp-members"))
        if listed and current is None:
            current = {"from": row.get("date"), "from_revision": row["revision"]}
        elif not listed and current is not None:
            current.update({"to": row.get("date"), "to_revision": row["revision"]})
            windows.append(current)
            current = None
    deleted = any(r.get("deleted") or str(r.get("operation") or "").upper() == "DEL" for r in rows)
    if current is not None:
        current.update({"to": None, "still_listed": not deleted})
        windows.append(current)
    attrs_now, _ = get_object("as-set", name)
    source = attrs_now or latest_attrs
    out.update({
        "mnt_by": _values(source, "mnt-by"),
        "admin_c": _values(source, "admin-c"),
        "tech_c": _values(source, "tech-c"),
        "org": _values(source, "org"),
        "revisions": len(rows),
        "member_windows": windows,
        "as_set_deleted": attrs_now is None and bool(rows),
    })
    return out


def peers(asn: int) -> tuple[list[dict[str, Any]], str | None]:
    """Other aut-nums whose routing policy names AS<n>: {aut_num, as_name, org, mnt_by, policy}."""
    token = asn_token(asn)
    keys, err = fulltext(asn, "aut-num")
    found: list[dict[str, Any]] = []
    others = [k for k in keys if k.upper() != f"AS{int(asn)}"][:FULLTEXT_ROWS]
    for key, (attrs, obj_err) in zip(others, _parallel(lambda k: get_object("aut-num", k), others)):
        if len(found) >= MAX_PEERS:
            break
        if obj_err or not attrs:
            continue
        lines = [f"{n}: {v}"[:200] for n, v in attrs if n in POLICY_ATTRS and token.search(v)]
        if not lines:
            continue
        found.append({"aut_num": key.upper(), "as_name": (_values(attrs, "as-name") or [None])[0],
                      "org": (_values(attrs, "org") or [None])[0], "mnt_by": _values(attrs, "mnt-by"),
                      "policy": lines[:4]})
    return found, err


def holder_hints(asn: int, fresh: bool = False) -> dict[str, Any]:
    """former_holder_hints for AS<n>: as-sets (with dated membership), peers and the aut-num's state."""
    token = _FRESH.set(bool(fresh))
    try:
        return _holder_hints(int(asn))
    finally:
        _FRESH.reset(token)


def _holder_hints(asn: int) -> dict[str, Any]:
    out: dict[str, Any] = {"asn": asn, "note": LEAD_NOTE}
    attrs, obj_err = get_object("aut-num", f"AS{asn}")
    if obj_err:
        out["aut_num_error"] = obj_err
    elif attrs is None:
        rows, _ = versions("aut-num", f"AS{asn}")
        out["aut_num_deleted"] = True
        out["aut_num_note"] = ("no aut-num object for this ASN in the RIPE database now (deleted, or never "
                               "registered there); RIPE keeps no versions of a deleted object"
                               + (f" ({len(rows)} versions listed)" if rows else ""))
    else:
        out["aut_num"] = {"as_name": (_values(attrs, "as-name") or [None])[0], "org": _values(attrs, "org"),
                          "mnt_by": _values(attrs, "mnt-by")}
    names, err = fulltext(asn, "as-set")
    if err:
        out["as_sets_error"] = err
    sets = _parallel(lambda n: as_set_history(n, asn), names[:MAX_AS_SETS], workers=4)
    out["as_sets"] = [s for s in sets if s.get("member_windows") or s.get("error")]
    if len(names) > MAX_AS_SETS:
        out["as_sets_not_checked"] = len(names) - MAX_AS_SETS
    peer_rows, peer_err = peers(asn)
    out["peers"] = peer_rows
    if peer_err:
        out["peers_error"] = peer_err
    return out


def window_text(window: dict[str, Any]) -> str:
    start = window.get("from") or "?"
    end = window.get("to") or ("now" if window.get("still_listed") else "?")
    return f"{start}-{end}"


def hint_for_period(hints: dict[str, Any], first: str | None, last: str | None) -> list[str]:
    """as-set windows overlapping [first, last] (ISO dates) as short strings: 'AS-X (mnt-by M, 2020-01-01-now)'."""
    out: list[str] = []
    lo, hi = (first or "")[:10], (last or "9999")[:10]
    for item in hints.get("as_sets") or []:
        for w in item.get("member_windows") or []:
            w_lo, w_hi = w.get("from") or "", w.get("to") or "9999"
            if w_lo <= hi and lo <= w_hi:
                mnt = ", ".join(item.get("mnt_by") or []) or "?"
                out.append(f"{item['as_set']} (mnt-by {mnt}, {window_text(w)})")
    return out
