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
- rest.db.ripe.net/search.json?query-string=<mntner>&inverse-attribute=mnt-by&type-filter=as-set&flags=r
  -> objects.object[] {type, primary-key.attribute[0].value}; 404 = none (checked 2026-12-24 on RIPE-NCC-MNT)
The full-text search indexes CURRENT objects only: an as-set whose members no longer name the ASN is
not found by the ASN.  Leads (an as-set name, a maintainer, an organisation or a holder name) reach
it another way: as-sets maintained by the lead, whose revisions are then checked for the ASN.
Leads, not attribution: an as-set lists the networks its maintainer meant to announce or accept.
"""

from __future__ import annotations

import re
from contextvars import ContextVar
from typing import Any

import requests

from stealthops.enrichment.providers._shared import request_error

FULLTEXT_URL = "https://apps.db.ripe.net/db-web-ui/api/rest/fulltextsearch/select"
INVERSE_URL = "https://rest.db.ripe.net/search.json"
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
INVERSE_TTL = 86400
MAX_LEADS = 4               # leads checked per ASN
MAX_LEAD_AS_SETS = 8        # as-sets reached through leads whose revisions are checked
LEAD_FANOUT = 3             # maintainers / organisations followed per free-text lead
LEAD_ROWS = 100
_AS_SET_RE = re.compile(r"(?i)^(?:AS\d+:)?AS-[A-Z0-9_:-]+$")
_ORG_RE = re.compile(r"(?i)^ORG-[A-Z0-9-]+$")
_MNT_RE = re.compile(r"(?i)^(?:[A-Z0-9][A-Z0-9_-]*-MNT|MNT-[A-Z0-9_-]+)$")
# Registry maintainers sit on every allocation: never a lead to the holder.
RIR_MNT_RE = re.compile(r"(?i)^(?:RIPE-NCC|RIPE-DBM|APNIC|AFRINIC|LACNIC|ARIN|IANA)\b|-HM-MNT$|^RIPE-NCC-")
_COMPANY_SUFFIX_RE = re.compile(r"(?i)[\s,]+(?:O[UÜ]|LLC|LTD\.?|LIMITED|GMBH|S\.?R\.?L\.?|S\.?A\.?|AB|B\.?V\.?|"
                                r"INC\.?|CORP\.?|CO\.?|OOO|LLP|SIA|UAB|SP\. Z O\.O\.|KFT|S\.?R\.?O\.?)$")
NO_PAST_SEARCH = "no current as-set lists it (the search can't see past revisions)"
HEADERS = {"Accept": "application/json", "User-Agent": "stealthops"}
POLICY_ATTRS = ("import", "export", "mp-import", "mp-export", "default", "mp-default")
_FRESH: ContextVar[bool] = ContextVar("ripedb_fresh", default=False)
LEAD_NOTE = ("as-sets list the networks their maintainer announces or accepts, and peers name the ASN in "
             "their routing policy: leads to the former holder, not proof of who it was")
ELSEWHERE_NOTE = ("as-sets list the networks their maintainer announces or accepts, and peers name the ASN in "
                  "their routing policy: transit and peering leads, not proof of who holds it")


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


def _fulltext_hits(query: str, rows: int) -> tuple[list[list[str]], str | None]:
    """[[object-type, lookup-key]] for a full-text query (current objects only)."""
    def fetch() -> tuple[Any, str | None]:
        body, err, _ = _get_json(FULLTEXT_URL, {"q": query, "wt": "json", "rows": rows})
        if err or not isinstance(body, dict):
            return None, err or "ripedb: empty full-text answer"
        hits: list[list[str]] = []
        for doc in (body.get("result") or {}).get("docs") or []:
            fields = {s.get("str", {}).get("name"): s.get("str", {}).get("value")
                      for s in (doc.get("doc") or {}).get("strs") or [] if isinstance(s, dict)}
            if fields.get("object-type") and fields.get("lookup-key"):
                hits.append([str(fields["object-type"]), str(fields["lookup-key"])])
        return hits, None
    value, err = _cached("ripedb:fulltext", f"q:{rows}:{query}", FULLTEXT_TTL, fetch)
    return [list(h) for h in value or []], err


def fulltext(asn: int, object_type: str) -> tuple[list[str], str | None]:
    """Primary keys of the RIPE objects of one type whose text mentions AS<n> (current objects)."""
    hits, err = _fulltext_hits(f"AS{int(asn)} AND object-type:{object_type}", FULLTEXT_ROWS)
    return [k for t, k in hits if t == object_type], err


def inverse(attribute: str, value: str, object_type: str) -> tuple[list[str], str | None]:
    """Primary keys of current objects of one type whose `attribute` is `value` (e.g. as-sets with
    mnt-by X).  Exact, unlike the full-text search; [] when there are none."""
    def fetch() -> tuple[Any, str | None]:
        body, err, status = _get_json(INVERSE_URL, {"query-string": value, "inverse-attribute": attribute,
                                                    "type-filter": object_type, "flags": "r"})
        if status == 404:
            return [], None
        if err:
            return None, err
        keys: list[str] = []
        for obj in ((body or {}).get("objects") or {}).get("object") or []:
            if not isinstance(obj, dict) or obj.get("type") != object_type:
                continue
            attrs = ((obj.get("primary-key") or {}).get("attribute")) or [{}]
            key = attrs[0].get("value") if isinstance(attrs[0], dict) else None
            if key and key not in keys:
                keys.append(str(key))
        return keys, None
    found, err = _cached("ripedb:inverse", f"{attribute}:{object_type}:{value.upper()}", INVERSE_TTL, fetch)
    return list(found or []), err


def name_token(text: str) -> str:
    """A holder name without its company suffix ("Example OU" -> "Example")."""
    name = re.sub(r"\s+", " ", str(text or "")).strip().strip("\"'")
    for _ in range(2):
        name = _COMPANY_SUFFIX_RE.sub("", name).strip()
    return name


def _squash(text: str) -> str:
    return re.sub(r"[^a-z0-9]", "", text.lower())


def lead_kind(lead: str) -> str:
    text = str(lead or "").strip()
    if _AS_SET_RE.match(text):
        return "as-set"
    if _ORG_RE.match(text):
        return "organisation"
    if _MNT_RE.match(text):
        return "maintainer"
    return "name"


def resolve_lead(lead: str) -> dict[str, Any]:
    """as-sets a lead reaches: {lead, kind, as_sets, via?, error?}.  as-set name -> itself; maintainer ->
    as-sets it maintains; organisation -> as-sets naming it or maintained by its maintainers; a name ->
    the full-text search's as-sets / maintainers / organisations whose key contains the name."""
    text = str(lead or "").strip()
    kind = lead_kind(text)
    out: dict[str, Any] = {"lead": text, "kind": kind, "as_sets": []}
    sets: list[str] = out["as_sets"]
    errors: list[str] = []

    def add(keys: list[str]) -> None:
        for key in keys:
            if key.upper() not in (k.upper() for k in sets):
                sets.append(key)

    def by_mntner(mnt: str) -> None:
        if RIR_MNT_RE.search(mnt):
            return
        keys, err = inverse("mnt-by", mnt, "as-set")
        if err:
            errors.append(err)
        add(keys)

    def by_org(org: str) -> None:
        keys, err = inverse("org", org, "as-set")
        if err:
            errors.append(err)
        add(keys)
        mnts, err = inverse("org", org, "mntner")
        if err:
            errors.append(err)
        for mnt in mnts[:LEAD_FANOUT]:
            by_mntner(mnt)

    if kind == "as-set":
        add([text.upper()])
    elif kind == "maintainer":
        by_mntner(text.upper())
    elif kind == "organisation":
        by_org(text.upper())
    else:
        token = name_token(text)
        squashed = _squash(token)
        if len(squashed) < 3:
            out["error"] = "name too short to search"
            return out
        phrase = token.replace('"', " ")
        hits, err = _fulltext_hits(f'"{phrase}" AND (object-type:as-set OR object-type:mntner OR '
                                   "object-type:organisation)", LEAD_ROWS)
        if err:
            errors.append(err)
        named = [(t, k) for t, k in hits if squashed in _squash(k)]
        orgs = [k for t, k in hits if t == "organisation"]
        add([k for t, k in named if t == "as-set"])
        mnts = [k for t, k in named if t == "mntner" and not RIR_MNT_RE.search(k)]
        for mnt in mnts[:LEAD_FANOUT]:
            by_mntner(mnt)
        for org in orgs[:LEAD_FANOUT]:
            by_org(org)
        out["via"] = {"as_sets": [k for t, k in named if t == "as-set"][:10], "maintainers": mnts[:LEAD_FANOUT],
                      "organisations": orgs[:LEAD_FANOUT]}
    if errors:
        out["error"] = errors[0]
    return out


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


def holder_hints(asn: int, fresh: bool = False, candidates: list[str] | None = None,
                 lead_fn: Any = None) -> dict[str, Any]:
    """former_holder_hints for AS<n>: as-sets (with dated membership), peers and the aut-num's state.
    candidates: as-set names / maintainers / organisations / names to check through their revision
    history (always).  lead_fn() -> [{value, basis}]: automatic leads, asked only when the aut-num
    is gone (the full-text search cannot see an as-set that no longer lists the ASN)."""
    token = _FRESH.set(bool(fresh))
    try:
        return _holder_hints(int(asn), candidates or [], lead_fn)
    finally:
        _FRESH.reset(token)


def _clean_leads(leads: list[Any]) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    seen: set[str] = set()
    for item in leads:
        lead = dict(item) if isinstance(item, dict) else {"value": item}
        value = re.sub(r"\s+", " ", str(lead.get("value") or "")).strip()
        if not value or value.upper() in seen or RIR_MNT_RE.search(value):
            continue
        seen.add(value.upper())
        out.append(dict(lead, value=value))
    return out


def _check_leads(asn: int, leads: list[dict[str, Any]], skip: set[str], out: dict[str, Any]) -> None:
    """Follow leads to as-sets, check those as-sets' revisions for the ASN; hits join out["as_sets"]
    with found_via."""
    resolved = _parallel(lambda lead: resolve_lead(lead["value"]), leads, workers=4)
    origin: dict[str, dict[str, Any]] = {}
    rows: list[dict[str, Any]] = []
    for lead, res in zip(leads, resolved):
        row = {k: v for k, v in {"lead": lead["value"], "kind": res.get("kind"), "basis": lead.get("basis"),
                                 "given": bool(lead.get("given")), "as_sets_reached": len(res["as_sets"]),
                                 "via": res.get("via"), "error": res.get("error")}.items()
               if v not in (None, False)}
        rows.append(row)
        for name in res["as_sets"]:
            if name.upper() not in skip and name.upper() not in origin:
                origin[name.upper()] = {"name": name, "lead": lead}
    picked = list(origin.values())[:MAX_LEAD_AS_SETS]
    histories = _parallel(lambda item: as_set_history(item["name"], asn), picked, workers=4)
    hits: dict[str, int] = {}
    for item, hist in zip(picked, histories):
        if not hist.get("member_windows"):
            continue
        lead = item["lead"]
        hist["found_via"] = (f"candidate {lead['value']}" if lead.get("given")
                             else f"name lead ({lead['value']}" + (f", {lead['basis']}" if lead.get("basis") else "")
                             + ")")
        hist["lead_strength"] = "given" if lead.get("given") else "weak"
        out.setdefault("as_sets", []).append(hist)
        hits[lead["value"]] = hits.get(lead["value"], 0) + 1
    for row in rows:
        row["as_sets_listing_it"] = hits.get(row["lead"], 0)
    out["leads_checked"] = rows
    if len(origin) > MAX_LEAD_AS_SETS:
        out["lead_as_sets_not_checked"] = len(origin) - MAX_LEAD_AS_SETS
    out["lead_note"] = ("as-sets reached through a name lead (maintainer, organisation or holder name of the "
                        "ASN's prefixes) are weaker than a direct listing: the lead may be a later holder")


# Which RIR holds an ASN: IANA's RDAP bootstrap (4 KB, changes a few times a year).
IANA_ASN_FEED = "iana_asn"
IANA_ASN_URL = "https://data.iana.org/rdap/asn.json"
_RIR_HOSTS = {"arin": "ARIN", "ripe": "RIPE", "apnic": "APNIC", "lacnic": "LACNIC", "afrinic": "AFRINIC"}
_asn_ranges: dict[float, list[tuple[int, int, str]]] = {}


def _parse_asn_bootstrap(text: str) -> list[tuple[int, int, str]]:
    import json
    try:
        services = json.loads(text).get("services") or []
    except (ValueError, AttributeError):
        return []
    out: list[tuple[int, int, str]] = []
    for entry in services:
        if not (isinstance(entry, list) and len(entry) == 2):
            continue
        urls = " ".join(str(u) for u in entry[1] or []).lower()
        rir = next((name for host, name in _RIR_HOSTS.items() if f"rdap.{host}." in urls or f".{host}.net" in urls),
                   None)
        if not rir:
            continue
        for span in entry[0] or []:
            lo, _, hi = str(span).partition("-")
            if lo.isdigit():
                out.append((int(lo), int(hi or lo), rir))
    return out


def _register_feed() -> None:
    from stealthops import feeds
    if IANA_ASN_FEED not in feeds.REGISTRY:
        feeds.register(IANA_ASN_FEED, IANA_ASN_URL, 7 * 86400, headers={"accept": "application/json"},
                       validate=lambda text: bool(_parse_asn_bootstrap(text)))


def registry_for(asn: int) -> tuple[str | None, str | None]:
    """(RIR name, error) for an ASN from IANA's bootstrap file; (None, None) when no RIR holds the number."""
    from stealthops import feeds
    _register_feed()
    text, fetched, error = feeds.get(IANA_ASN_FEED, wait=15)
    if not text:
        return None, error or "IANA ASN registry list unavailable"
    ranges = _asn_ranges.get(fetched)
    if ranges is None:
        ranges = _asn_ranges[fetched] = _parse_asn_bootstrap(text)
    return next((rir for lo, hi, rir in ranges if lo <= asn <= hi), None), None


def _holder_hints(asn: int, candidates: list[str], lead_fn: Any) -> dict[str, Any]:
    out: dict[str, Any] = {"asn": asn, "note": LEAD_NOTE}
    rir, rir_err = registry_for(asn)
    if rir:
        out["registry"] = rir
    elif rir_err:
        out["registry_error"] = rir_err
    attrs, obj_err = get_object("aut-num", f"AS{asn}")
    if obj_err:
        out["aut_num_error"] = obj_err
    elif attrs is None and rir and rir != "RIPE":
        out["aut_num_elsewhere"] = True
        out["note"] = ELSEWHERE_NOTE
        out["aut_num_note"] = (f"registered at {rir}: the RIPE database has no aut-num for it by design (not "
                               f"deleted); lookup AS{asn} shows the {rir} registration (RDAP). RIPE as-sets "
                               "that list it are still shown")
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
    leads = [{"value": c, "given": True, "basis": "given"} for c in candidates]
    if out.get("aut_num_deleted") and lead_fn is not None:
        try:
            leads += list(lead_fn() or [])
        except Exception as exc:  # a lead source never breaks the hints
            out["leads_error"] = f"{type(exc).__name__}: {exc}"[:160]
    leads = _clean_leads(leads)
    given = [lead for lead in leads if lead.get("given")]
    auto = [lead for lead in leads if not lead.get("given")]
    leads = given[:MAX_LEADS * 2] + auto[:max(0, MAX_LEADS - len(given))]
    if leads:
        _check_leads(asn, leads, {n.upper() for n in names[:MAX_AS_SETS]}, out)
    peer_rows, peer_err = peers(asn)
    out["peers"] = peer_rows
    if peer_err:
        out["peers_error"] = peer_err
    return out


def no_hint_text(hints: dict[str, Any]) -> str:
    """Origin-history wording when no as-set window covers a period."""
    leads = [r["lead"] for r in hints.get("leads_checked") or []]
    if hints.get("aut_num_elsewhere"):
        text = f"registered at {hints.get('registry')} (no RIPE aut-num by design); " + NO_PAST_SEARCH
    else:
        text = "no current holder; " + NO_PAST_SEARCH
    if leads:
        text += f"; leads checked: {', '.join(leads[:4])}"
    return text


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
                via = f"; via {item['found_via']}" if item.get("found_via") else ""
                out.append(f"{item['as_set']} (mnt-by {mnt}, {window_text(w)}{via})")
    return out
