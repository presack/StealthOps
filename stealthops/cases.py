"""Local case store: entities collected across MCP calls, with tiers (zero project imports; keystore lazily).

A case is a named set of entities.  While a case is open, the MCP service adds the entities of
every result to it, merged per (type, value): sources, relations, tools and targets accumulate
and the seen window widens.  Each entity carries a tier:

    pivot    a value that leads to more of the actor's infrastructure (tracker IDs, contacts,
             verification tokens, unique hashes)
    detect   worth a detection / blocklist entry (set by the analyst, never automatically)
    review   needs a human look before it's used (the default)
    context  background: shared infrastructure, known noise, ASNs

Tiers are suggested automatically; a tier set with set_tier() is kept (`tier_source: analyst`).
The database lives at STEALTHOPS_CASES_DB or <keys dir>/cases.db.
"""

from __future__ import annotations

import csv
import io
import json
import os
import re
import sqlite3
import threading
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Iterable

TIERS = ("pivot", "detect", "review", "context")
_PIVOT_TYPES = {"tracker", "contact", "email", "hash"}
_CONTEXT_TYPES = {"asn", "pulse", "registrar", "rir_handle"}
_LOCK = threading.Lock()
# URLs, host names and IPv4 addresses inside free text (relations, notes), for defanging.
_INDICATOR_RE = re.compile(r"(?i)\bhttps?://[^\s,;)\]]+|\b(?:[a-z0-9-]+\.)+[a-z]{2,63}\b|\b\d{1,3}(?:\.\d{1,3}){3}\b")
MAX_NAME = 80
EXPORT_COLUMNS = ["tier", "type", "value", "sources", "relations", "first_seen", "last_seen", "link", "noise",
                  "extracted_from", "note", "tier_source", "tools", "targets", "added_at", "updated_at"]


def db_path() -> Path:
    override = os.environ.get("STEALTHOPS_CASES_DB")
    if override:
        return Path(override)
    try:
        from stealthops import keystore
        return Path(keystore._keys_dir()) / "cases.db"
    except Exception:  # pragma: no cover - keystore unavailable
        return Path.home() / ".stealthops" / "cases.db"


def _now() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def _connect() -> sqlite3.Connection:
    path = db_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(path), timeout=10)
    conn.row_factory = sqlite3.Row
    conn.executescript("""
        CREATE TABLE IF NOT EXISTS cases (
            name TEXT PRIMARY KEY, description TEXT, created_at TEXT, updated_at TEXT);
        CREATE TABLE IF NOT EXISTS case_entities (
            case_name TEXT, type TEXT, value TEXT, tier TEXT, tier_source TEXT, note TEXT,
            sources TEXT, relations TEXT, tools TEXT, targets TEXT, first_seen TEXT, last_seen TEXT,
            link TEXT, noise TEXT, extracted_from TEXT, added_at TEXT, updated_at TEXT,
            PRIMARY KEY (case_name, type, value));
    """)
    return conn


def clean_name(name: str) -> str | None:
    value = " ".join(str(name or "").split())[:MAX_NAME]
    return value if value and re.fullmatch(r"[\w .:@#()+-]+", value) else None


def suggest_tier(entity: dict[str, Any]) -> str:
    if entity.get("noise"):
        return "context"
    if entity.get("extracted_from"):
        return "review"
    etype = str(entity.get("type") or "")
    if etype in _PIVOT_TYPES:
        return "pivot"
    if etype in _CONTEXT_TYPES:
        return "context"
    return "review"


def open_case(name: str, description: str | None = None) -> dict[str, Any]:
    with _LOCK, _connect() as conn:
        row = conn.execute("SELECT * FROM cases WHERE name = ?", (name,)).fetchone()
        if row is None:
            now = _now()
            conn.execute("INSERT INTO cases VALUES (?, ?, ?, ?)", (name, description or "", now, now))
            created = True
        else:
            created = False
            if description:
                conn.execute("UPDATE cases SET description = ? WHERE name = ?", (description, name))
    info = case_info(name) or {}
    info["created"] = created
    return info


def case_info(name: str) -> dict[str, Any] | None:
    with _connect() as conn:
        row = conn.execute("SELECT * FROM cases WHERE name = ?", (name,)).fetchone()
        if row is None:
            return None
        counts = {r["tier"]: r["n"] for r in conn.execute(
            "SELECT tier, COUNT(*) AS n FROM case_entities WHERE case_name = ? GROUP BY tier", (name,))}
    return {"name": row["name"], "description": row["description"], "created_at": row["created_at"],
            "updated_at": row["updated_at"], "entity_count": sum(counts.values()),
            "tiers": {t: counts.get(t, 0) for t in TIERS}}


def list_cases() -> list[dict[str, Any]]:
    with _connect() as conn:
        names = [r["name"] for r in conn.execute("SELECT name FROM cases ORDER BY updated_at DESC")]
    return [c for c in (case_info(n) for n in names) if c]


def _merge_list(old: str | None, new: Iterable[Any], cap: int = 50) -> str:
    items = json.loads(old) if old else []
    for value in new:
        if value not in (None, "") and value not in items:
            items.append(value)
    return json.dumps(items[:cap])


def add_entities(name: str, entities: Iterable[dict[str, Any]], tool: str | None = None,
                 target: str | None = None) -> int:
    """Merge entities into the case; returns how many were new."""
    now = _now()
    new = 0
    with _LOCK, _connect() as conn:
        for e in entities:
            etype, value = str(e.get("type") or ""), str(e.get("value") or "").strip()
            if not etype or not value:
                continue
            sources = e.get("sources") if isinstance(e.get("sources"), list) else [e.get("source")]
            relations = e.get("relations") if isinstance(e.get("relations"), list) else [e.get("relation")]
            targets = e.get("targets") if isinstance(e.get("targets"), list) else [target]
            row = conn.execute("SELECT * FROM case_entities WHERE case_name = ? AND type = ? AND value = ?",
                               (name, etype, value)).fetchone()
            if row is None:
                new += 1
                conn.execute(
                    "INSERT INTO case_entities VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)",
                    (name, etype, value, suggest_tier(e), "suggested", "", _merge_list(None, sources),
                     _merge_list(None, relations), _merge_list(None, [tool]), _merge_list(None, targets),
                     e.get("first_seen"), e.get("last_seen"), e.get("link"), e.get("noise"),
                     e.get("extracted_from"), now, now))
                continue
            first = min((v for v in (row["first_seen"], e.get("first_seen")) if v), default=None, key=str)
            last = max((v for v in (row["last_seen"], e.get("last_seen")) if v), default=None, key=str)
            noise = row["noise"] or e.get("noise")
            # A value seen outside decoded payloads is no longer only "extracted".
            extracted = row["extracted_from"] if e.get("extracted_from") else None
            tier = row["tier"]
            if row["tier_source"] == "suggested":
                tier = suggest_tier({"type": etype, "noise": noise, "extracted_from": extracted})
            conn.execute(
                "UPDATE case_entities SET sources=?, relations=?, tools=?, targets=?, first_seen=?, last_seen=?, "
                "link=COALESCE(link, ?), noise=?, extracted_from=?, tier=?, updated_at=? "
                "WHERE case_name=? AND type=? AND value=?",
                (_merge_list(row["sources"], sources), _merge_list(row["relations"], relations),
                 _merge_list(row["tools"], [tool]), _merge_list(row["targets"], targets), first, last,
                 e.get("link"), noise, extracted, tier, now, name, etype, value))
        conn.execute("UPDATE cases SET updated_at = ? WHERE name = ?", (now, name))
    return new


def set_tier(name: str, value: str, tier: str, etype: str | None = None, note: str | None = None) -> int:
    """Set the analyst's tier (and note) for a value; returns rows changed."""
    sql = "UPDATE case_entities SET tier=?, tier_source='analyst', note=COALESCE(?, note), updated_at=? " \
          "WHERE case_name=? AND value=?"
    args: list[Any] = [tier, note, _now(), name, value]
    if etype:
        sql += " AND type=?"
        args.append(etype)
    with _LOCK, _connect() as conn:
        return conn.execute(sql, args).rowcount


def _row(r: sqlite3.Row) -> dict[str, Any]:
    out = {k: r[k] for k in r.keys() if k != "case_name"}
    for k in ("sources", "relations", "tools", "targets"):
        out[k] = json.loads(out[k] or "[]")
    return {k: v for k, v in out.items() if v not in (None, "", [])}


_ORDER = "CASE tier WHEN 'pivot' THEN 0 WHEN 'detect' THEN 1 WHEN 'review' THEN 2 ELSE 3 END, type, value"


def get_entities(name: str, tiers: Iterable[str] | None = None, etype: str | None = None,
                 include_noise: bool = True) -> list[dict[str, Any]]:
    sql = "SELECT * FROM case_entities WHERE case_name = ?"
    args: list[Any] = [name]
    tiers = [t for t in (tiers or []) if t in TIERS]
    if tiers:
        sql += f" AND tier IN ({','.join('?' * len(tiers))})"
        args += tiers
    if etype:
        sql += " AND type = ?"
        args.append(etype)
    if not include_noise:
        sql += " AND (noise IS NULL OR noise = '')"
    with _connect() as conn:
        return [_row(r) for r in conn.execute(f"{sql} ORDER BY {_ORDER}", args)]


def export_dir() -> Path:
    override = os.environ.get("STEALTHOPS_EXPORT_DIR")
    if override:
        return Path(override)
    downloads = Path.home() / "Downloads"
    return downloads if downloads.is_dir() else Path.home()


def render(rows: list[dict[str, Any]], fmt: str, meta: dict[str, Any]) -> str:
    if fmt == "stix":
        from stealthops import stix
        doc, stats = stix.bundle(rows, meta)
        meta["stix"] = stats
        return json.dumps(doc, indent=2, ensure_ascii=False)
    if fmt == "json":
        return json.dumps({**meta, "entities": rows}, indent=2, ensure_ascii=False)
    buf = io.StringIO()
    writer = csv.DictWriter(buf, fieldnames=EXPORT_COLUMNS, extrasaction="ignore")
    writer.writeheader()
    for r in rows:
        writer.writerow({k: "; ".join(map(str, v)) if isinstance(v, list) else (v if v is not None else "")
                         for k, v in r.items()})
    return buf.getvalue()


def export(name: str, fmt: str = "json", tiers: Iterable[str] | None = None, include_noise: bool = False,
           defang_fn: Callable[[str], str] | None = None, directory: Path | None = None) -> dict[str, Any]:
    rows = get_entities(name, tiers, include_noise=include_noise)
    if defang_fn:
        def text(value: str) -> str:
            return _INDICATOR_RE.sub(lambda m: defang_fn(m.group(0)), value)
        for r in rows:
            r["value"] = defang_fn(r["value"])
            if r.get("link") and r["type"] in ("url", "domain", "ip"):
                r.pop("link")  # a link would re-fang the value
            for key in ("relations", "targets"):
                r[key] = [text(str(v)) for v in r.get(key) or []]
            if r.get("note"):
                r["note"] = text(r["note"])
    info = case_info(name) or {}
    meta = {"case": name, "description": info.get("description"), "exported_at": _now(),
            "defanged": bool(defang_fn), "tiers": list(tiers or TIERS), "include_noise": include_noise,
            "entity_count": len(rows)}
    rendered = render(rows, fmt, meta)
    folder = directory or export_dir()
    folder.mkdir(parents=True, exist_ok=True)
    slug = re.sub(r"[^\w.-]+", "-", name).strip("-")[:50] or "case"
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")  # UTC, like exported_at
    path = folder / f"stealthops-case-{slug}-{stamp}.{'stix.json' if fmt == 'stix' else fmt}"
    path.write_text(rendered, encoding="utf-8", newline="")  # no BOM: report scripts read it
    return {**meta, "path": str(path), "bytes": path.stat().st_size}
