"""Provider call ledger and hard budgets.

Every real provider lookup (cache hits excluded) is counted in a SQLite table
next to the result cache, so counts are shared by every StealthOps process on
the machine (console, web, CLI, MCP server).

Limits are enforced for every caller (console, CLI, web, bulk, MCP) since
v1.1.37: the enrichment manager checks before each provider lookup, and
per-minute limits make it wait briefly instead of failing.  An agent pivoting
in a loop, or a bulk run, can otherwise exhaust a free tier in minutes.
SERVER_MODE users with their own keys are counted but not blocked (the ledger
is per machine, their quotas are per key).  STEALTHOPS_BUDGETS=off turns
enforcement off everywhere (counting continues).

A "call" is one provider lookup as StealthOps runs it, which may be several
HTTP requests (e.g. ViewDNS domain lookups); limits are set in those units.

Override a default with STEALTHOPS_BUDGET_<PROVIDER>, e.g.
    STEALTHOPS_BUDGET_VIRUSTOTAL=day=500,minute=4
    STEALTHOPS_BUDGET_SECURITYTRAILS=month=50
    STEALTHOPS_BUDGET_SHODAN=off          (no limit)
"""

from __future__ import annotations

import os
import sqlite3
import time
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Any

from stealthops import cache

# Free-tier defaults (per provider lookup).  Providers not listed: counted only.
DEFAULT_LIMITS: dict[str, dict[str, int]] = {
    "validin": {"day": 10, "month": 50},        # Community tier
    "virustotal": {"day": 500, "minute": 4},    # public API
    "virustotal_download": {"day": 20},         # vt_download samples (on top of the API call)
    "virustotal_search": {"month": 100},        # vt_search Intelligence searches (on top of the API call);
                                                # replaced by the account's monthly allowance once read
    "shodan_search": {"month": 100},            # query credits (dev plan); /count and host history are free
    "shodan_scan": {"month": 20},               # on-demand scan credits (1 per IP); replaced by the account's
                                                # balance from /api-info once a key is seen
    "securitytrails": {"month": 50},            # free tier
    "hybridanalysis": {"minute": 100},          # restricted key: 200/minute, 2000/hour
    "triage": {"minute": 60},                   # no rate-limit headers; ~70 calls/min ran without a 429 (2026-12-24)
    "wayback_archive": {"minute": 15},          # wayback_versions / wayback_snapshot HTTP calls: archive.org
                                                # blocks clients that call too fast
}

_WINDOWS = ("minute", "day", "month")

# Limits learned at run time from the provider account (Shodan /api-info query credits), used
# when no STEALTHOPS_BUDGET_<PROVIDER> variable is set.  The variable always wins.
_RUNTIME_LIMITS: dict[str, dict[str, int]] = {}


def set_runtime_limits(provider: str, limits: dict[str, int] | None) -> None:
    if limits:
        _RUNTIME_LIMITS[provider] = dict(limits)
    else:
        _RUNTIME_LIMITS.pop(provider, None)


def limits_source(provider: str) -> str:
    if os.environ.get(f"STEALTHOPS_BUDGET_{provider.upper()}") is not None:
        return f"STEALTHOPS_BUDGET_{provider.upper()}"
    if provider in _RUNTIME_LIMITS:
        return "provider account"
    return "default" if provider in DEFAULT_LIMITS else "none"


@dataclass(frozen=True)
class BudgetCheck:
    allowed: bool
    provider: str
    window: str | None = None      # which window is exhausted
    limit: int | None = None
    used: int | None = None
    resets_at: str | None = None   # ISO-8601 UTC


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _buckets(now: datetime) -> dict[str, str]:
    return {
        "minute": now.strftime("%Y-%m-%dT%H:%M"),
        "day": now.strftime("%Y-%m-%d"),
        "month": now.strftime("%Y-%m"),
    }


def _reset_time(window: str, now: datetime) -> str:
    if window == "minute":
        nxt = now.replace(second=0, microsecond=0) + timedelta(minutes=1)
    elif window == "day":
        nxt = now.replace(hour=0, minute=0, second=0, microsecond=0) + timedelta(days=1)
    else:
        first = now.replace(day=1, hour=0, minute=0, second=0, microsecond=0)
        nxt = (first + timedelta(days=32)).replace(day=1)
    return nxt.isoformat().replace("+00:00", "Z")


def limits_for(provider: str) -> dict[str, int]:
    raw = os.environ.get(f"STEALTHOPS_BUDGET_{provider.upper()}")
    if raw is None:
        if provider in _RUNTIME_LIMITS:
            return dict(_RUNTIME_LIMITS[provider])
        return dict(DEFAULT_LIMITS.get(provider, {}))
    text = raw.strip().lower()
    if text in ("", "off", "none", "unlimited", "0"):
        return {}
    out: dict[str, int] = {}
    for part in text.split(","):
        if "=" not in part:
            continue
        window, _, value = part.partition("=")
        window = window.strip()
        if window in _WINDOWS:
            try:
                out[window] = max(0, int(value.strip()))
            except ValueError:
                continue
    return out


def _connect() -> sqlite3.Connection:
    path = cache._db_path()
    folder = os.path.dirname(path)
    if folder:
        os.makedirs(folder, exist_ok=True)
    conn = sqlite3.connect(path, timeout=10)
    conn.execute(
        "CREATE TABLE IF NOT EXISTS provider_usage ("
        " provider TEXT NOT NULL, window TEXT NOT NULL, bucket TEXT NOT NULL,"
        " calls INTEGER NOT NULL DEFAULT 0,"
        " PRIMARY KEY (provider, window, bucket))"
    )
    return conn


def usage(provider: str, now: datetime | None = None) -> dict[str, int]:
    now = now or _now()
    buckets = _buckets(now)
    try:
        conn = _connect()
        try:
            out = {}
            for window, bucket in buckets.items():
                row = conn.execute(
                    "SELECT calls FROM provider_usage WHERE provider=? AND window=? AND bucket=?",
                    (provider, window, bucket),
                ).fetchone()
                out[window] = int(row[0]) if row else 0
            return out
        finally:
            conn.close()
    except sqlite3.Error:
        return {w: 0 for w in _WINDOWS}


def check(provider: str) -> BudgetCheck:
    """May one more lookup run without exceeding a limit?"""
    limits = limits_for(provider)
    if not limits:
        return BudgetCheck(True, provider)
    now = _now()
    used = usage(provider, now)
    for window in _WINDOWS:  # report the shortest exhausted window first
        limit = limits.get(window)
        if limit is not None and used.get(window, 0) >= limit:
            return BudgetCheck(False, provider, window, limit, used.get(window, 0), _reset_time(window, now))
    return BudgetCheck(True, provider)


def record(provider: str, calls: int = 1) -> None:
    """Count a real provider lookup.  Never raises (counting must not break a query)."""
    now = _now()
    try:
        conn = _connect()
        try:
            for window, bucket in _buckets(now).items():
                conn.execute(
                    "INSERT INTO provider_usage(provider, window, bucket, calls) VALUES (?,?,?,?)"
                    " ON CONFLICT(provider, window, bucket) DO UPDATE SET calls = calls + excluded.calls",
                    (provider, window, bucket, calls),
                )
            # Keep the table small: minute rows older than a day, day rows older than ~3 months.
            conn.execute("DELETE FROM provider_usage WHERE window='minute' AND bucket < ?",
                         ((now - timedelta(days=1)).strftime("%Y-%m-%dT%H:%M"),))
            conn.execute("DELETE FROM provider_usage WHERE window='day' AND bucket < ?",
                         ((now - timedelta(days=95)).strftime("%Y-%m-%d"),))
            conn.commit()
        finally:
            conn.close()
    except sqlite3.Error:
        pass


def snapshot(provider: str) -> dict[str, Any]:
    """{"used": {...}, "limits": {...}, "remaining": {...}} for result `quota` blocks."""
    limits = limits_for(provider)
    used = usage(provider)
    out: dict[str, Any] = {"used": {w: used.get(w, 0) for w in ("day", "month")}}
    if limits:
        out["limits"] = limits
        out["remaining"] = {w: max(0, lim - used.get(w, 0)) for w, lim in limits.items()}
        out["limits_source"] = limits_source(provider)
    return out


def enforcement_enabled() -> bool:
    return os.environ.get("STEALTHOPS_BUDGETS", "").strip().lower() not in ("off", "0", "false", "no")


def wait_for_minute(provider: str, max_wait: float = 20.0) -> None:
    """Per-minute limits reset quickly: wait (up to max_wait) instead of failing a burst."""
    deadline = time.monotonic() + max_wait
    while time.monotonic() < deadline:
        verdict = check(provider)
        if verdict.allowed or verdict.window != "minute":
            return
        time.sleep(min(2.0, max(0.0, deadline - time.monotonic())))


def exhausted_payload(provider: str, verdict: BudgetCheck) -> dict[str, Any]:
    """The provider payload shown when a budget blocks a lookup."""
    return {"error": f"budget_exhausted: {verdict.window} limit {verdict.limit} reached; resets {verdict.resets_at}"
                     f" (raise it with STEALTHOPS_BUDGET_{provider.upper()})",
            "budget": {"window": verdict.window, "limit": verdict.limit, "used": verdict.used,
                       "resets_at": verdict.resets_at},
            "summary": f"{provider}: budget exhausted ({verdict.window})"}


def _reset_for_tests() -> None:  # pragma: no cover - test helper
    _RUNTIME_LIMITS.clear()
    try:
        conn = _connect()
        conn.execute("DELETE FROM provider_usage")
        conn.commit()
        conn.close()
    except sqlite3.Error:
        pass


__all__ = ["BudgetCheck", "DEFAULT_LIMITS", "check", "limits_for", "record", "snapshot", "usage"]
