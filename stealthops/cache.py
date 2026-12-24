"""SQLite-backed result cache for StealthOps (all modes)."""

from __future__ import annotations

import hashlib
import json
import os
import sqlite3
import time

_TTL_TRAINING = 86400    # 24 h — training mode
_TTL_DEFAULT  = 21600    # 6 h  — personal and server modes
_SWEEP_AGE    = 172800   # 48 h — sweep threshold
# Scopes whose readers use a longer TTL (records that never change, remembered quota blocks): the
# startup sweep keeps them up to _LONG_SWEEP_AGE.
LONG_LIVED_SCOPES = ("vt:whois_history:raw", "wayback:snapshot", "quota_block", "ripedb:")
_LONG_SWEEP_AGE = 400 * 86400


LEGACY_RELATIVE_PATH = os.path.join("cache", "stealthops.db")  # default before v1.1.43 (per working directory)
_legacy_checked: set[str] = set()


def _db_path() -> str:
    """CACHE_PATH, else one file for every entry point (CLI, console, web, MCP, library):
    cache.db in the key folder (%LOCALAPPDATA%\\StealthOps on Windows, ~/.config/stealthops elsewhere,
    STEALTHOPS_KEYS_DIR if set).  The budget ledger lives in the same file, so quota counters agree."""
    env = os.environ.get("CACHE_PATH")
    if env:
        return env
    try:
        from stealthops import keystore
        path = str(keystore._keys_dir() / "cache.db")
    except Exception:  # pragma: no cover - keystore always importable in practice
        return LEGACY_RELATIVE_PATH
    _adopt_legacy(path)
    return path


def _adopt_legacy(path: str) -> None:
    """Once per process: if the shared file doesn't exist yet and the working directory has an old
    cache/stealthops.db, carry its provider budget counters over (cached results are not copied:
    they are version-keyed and would never be served).  Silent: the old file is just left behind."""
    legacy = os.path.abspath(LEGACY_RELATIVE_PATH)
    if path in _legacy_checked:
        return
    _legacy_checked.add(path)
    if os.path.exists(path) or not os.path.exists(legacy) or os.path.abspath(path) == legacy:
        return
    try:
        os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
        src = sqlite3.connect(legacy)
        try:
            rows = src.execute("SELECT provider, window, bucket, calls FROM provider_usage").fetchall()
        except sqlite3.Error:
            rows = []
        finally:
            src.close()
        dst = sqlite3.connect(path)
        try:
            dst.execute("CREATE TABLE IF NOT EXISTS provider_usage (provider TEXT NOT NULL, window TEXT NOT NULL,"
                        " bucket TEXT NOT NULL, calls INTEGER NOT NULL DEFAULT 0,"
                        " PRIMARY KEY (provider, window, bucket))")
            for row in rows:
                dst.execute("INSERT INTO provider_usage(provider, window, bucket, calls) VALUES (?,?,?,?)"
                            " ON CONFLICT(provider, window, bucket) DO UPDATE SET calls = calls + excluded.calls", row)
            dst.commit()
        finally:
            dst.close()
    except sqlite3.Error:
        pass


def _open() -> sqlite3.Connection:
    path = _db_path()
    os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
    conn = sqlite3.connect(path)
    conn.execute("""
        CREATE TABLE IF NOT EXISTS result_cache (
            key        TEXT PRIMARY KEY,
            target     TEXT NOT NULL,
            scope      TEXT NOT NULL,
            payload    TEXT NOT NULL,
            fetched_at INTEGER NOT NULL
        )
    """)
    conn.commit()
    return conn


# Entries are keyed by code version, so a release never serves results shaped
# (or computed) by an older build: after an upgrade every lookup is fresh once.
# Bump CACHE_SCHEMA to invalidate between releases (source runs).
CACHE_SCHEMA = 1
# Scopes kept across upgrades to protect tight quotas (Validin: 10/day; VirusTotal WHOIS history
# pages: one metered call each, bulk jobs run hundreds); their payloads are raw provider data
# parsed after reading, so parser fixes apply without new calls.
_UNVERSIONED_PREFIXES = ("validin:", "vt:whois_history:raw")


def _version_tag() -> str:
    try:
        from stealthops._version import __version__
    except Exception:  # pragma: no cover
        __version__ = "0"
    return f"{__version__}+{CACHE_SCHEMA}"


def _cache_key(target: str, scope: str) -> str:
    if scope.startswith(_UNVERSIONED_PREFIXES):
        return hashlib.sha256(f"{target.lower()}|{scope}".encode()).hexdigest()
    return hashlib.sha256(f"{target.lower()}|{scope}|{_version_tag()}".encode()).hexdigest()


def get(target: str, scope: str, ttl: int = _TTL_DEFAULT) -> tuple[dict, int] | None:
    """Return (payload, fetched_at) for (target, scope), or None on miss/expiry."""
    key = _cache_key(target, scope)
    try:
        conn = _open()
        try:
            row = conn.execute(
                "SELECT payload, fetched_at FROM result_cache WHERE key = ?", (key,)
            ).fetchone()
        finally:
            conn.close()
        if row is None:
            return None
        payload_json, fetched_at = row
        if time.time() - fetched_at > ttl:
            return None
        return json.loads(payload_json), int(fetched_at)
    except Exception:
        return None


last_error: str | None = None


def core_scope(passive_only: bool) -> str:
    """Cache scope for a core result without enrichment (web UI, bulk, CLI).  Passive-only
    results lack live DNS / headers, so they never stand in for a full result."""
    return "core-passive" if passive_only else "core"


def put(target: str, scope: str, payload: dict) -> bool:
    """Store payload for (target, scope). Never raises; False (and last_error) on failure."""
    global last_error
    key = _cache_key(target, scope)
    try:
        conn = _open()
        try:
            conn.execute(
                "INSERT OR REPLACE INTO result_cache "
                "(key, target, scope, payload, fetched_at) VALUES (?, ?, ?, ?, ?)",
                (key, target.lower(), scope, json.dumps(payload, default=str), int(time.time())),
            )
            conn.commit()
        finally:
            conn.close()
        return True
    except Exception as exc:
        last_error = f"{type(exc).__name__}: {str(exc)[:200]}"
        return False


def delete(target: str, scope: str) -> bool:
    """Drop one (target, scope) entry so the next read fetches fresh.  Never raises."""
    try:
        conn = _open()
        try:
            conn.execute("DELETE FROM result_cache WHERE key = ?", (_cache_key(target, scope),))
            conn.commit()
        finally:
            conn.close()
        return True
    except Exception:
        return False


def sweep() -> None:
    """Delete entries older than 48 hours. Called once at app startup."""
    now = int(time.time())
    cutoff = now - _SWEEP_AGE
    long_lived = " AND ".join("scope NOT LIKE ?" for _ in LONG_LIVED_SCOPES)
    try:
        conn = _open()
        try:
            conn.execute(f"DELETE FROM result_cache WHERE fetched_at < ? AND {long_lived}",
                         (cutoff, *[s.replace("%", "") + "%" for s in LONG_LIVED_SCOPES]))
            conn.execute("DELETE FROM result_cache WHERE fetched_at < ?", (now - _LONG_SWEEP_AGE,))
            conn.commit()
        finally:
            conn.close()
    except Exception:
        pass
