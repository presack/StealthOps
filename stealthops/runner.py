"""Query execution with spinner and output rendering for StealthOps."""

from __future__ import annotations

import json
import sys
import threading
import time
from typing import Callable

from stealthops import cache as _cache_module
from stealthops.core_ops import StealthQueryEngine, internet_available
from stealthops.enrichment import EnrichmentManager, parse_enrichment_selection
from stealthops.formatter import (
    _c,
    colorize_report,
    format_cli_report,
    format_enrichment_report,
    interactive_stdio,
)


def run_with_activity(label: str, fn: Callable[[], dict]) -> dict:
    if not interactive_stdio():
        return fn()
    stop = threading.Event()

    def spinner() -> None:
        glyphs = "|/-\\"
        idx = 0
        while not stop.wait(0.12):
            sys.stderr.write(f"\r[{glyphs[idx % len(glyphs)]}] {label}...")
            sys.stderr.flush()
            idx += 1
        clear_len = len(label) + 10
        sys.stderr.write("\r" + (" " * clear_len) + "\r")
        sys.stderr.flush()

    thread = threading.Thread(target=spinner, daemon=True)
    thread.start()
    try:
        return fn()
    finally:
        stop.set()
        thread.join(timeout=0.3)


def execute_query(
    query_engine: StealthQueryEngine,
    target: str,
    emit_json: bool,
    use_color: bool = False,
    include_headers: bool = False,
    enrichment_manager: EnrichmentManager | None = None,
    enrichment_selection: str = "off",
    headers_pending: bool = False,
    use_cache: bool = False,
    fresh: bool = False,
    cache_enrichment: bool = False,
) -> tuple[int, dict | None]:
    """Run a core query (+ optional enrichment) and print the report.

    cache_enrichment=True (console) takes enrichment from the per-provider cache even
    when the core result is not cached here (the console keeps its own core cache).

    headers_pending=True means the caller fetches HTTP headers in the
    background (Tor-routed); the report shows them as pending.

    use_cache=True (CLI single-shot) serves the core result from the shared
    "core" cache scope (the web UI and bulk use it too) and enrichment from the
    per-provider cache; fresh=True re-fetches and refreshes both.  A run with
    headers always queries live: headers are a deliberate target contact.
    """
    def render_query_banner() -> str:
        title = f"[ QUERY START ]  target={target}"
        border = "=" * max(64, len(title) + 6)
        if not use_color:
            return f"{border}\n{title}\n{border}"
        return (
            f"{_c(True, border, '94')}\n"
            f"{_c(True, title, '30;106')}\n"
            f"{_c(True, border, '94')}"
        )

    try:
        if not internet_available(timeout=1.0):
            print("error: internet connectivity check failed (no network route detected)")
            return 1, None
        if not emit_json:  # --json output must stay parseable
            print("")
            print(render_query_banner())
            print("")
        start = time.monotonic()
        passive = bool(query_engine.config.passive_only)
        scope = _cache_module.core_scope(passive)
        hit = None
        if use_cache and not fresh and not include_headers:
            hit = _cache_module.get(target, scope)
        if hit:
            result, core_cached_at = dict(hit[0]), hit[1]
        else:
            core_cached_at = None
            result = run_with_activity("Gathering results", lambda: query_engine.run_all(target, include_headers=include_headers))
            if use_cache:
                _cache_module.put(target, scope, {k: v for k, v in result.items() if k not in ("enrichment", "headers")})
        if headers_pending:
            result["headers"] = {"url": target, "pending": True, "tor_routed": True}
        enrichment, provider_ages = gather_enrichment(
            enrichment_manager, target, enrichment_selection, passive,
            cached=use_cache or cache_enrichment, fresh=fresh)
        if enrichment is not None:
            result["enrichment"] = enrichment
            if not emit_json:
                result["enrichment"]["_use_color"] = bool(use_color)
        elapsed = time.monotonic() - start
        if emit_json:
            print(json.dumps(result, indent=2))
        else:
            print(colorize_report(format_cli_report(result), use_color))
        note = _cache_note(core_cached_at, provider_ages)
        if note:  # stderr: keeps --json output parseable
            print(note, file=sys.stderr)
        if interactive_stdio():
            print(f"[status] query_complete elapsed={elapsed:.1f}s")
        return 0, result
    except Exception as exc:
        print(f"error: {exc}")
        return 1, None


def gather_enrichment(
    enrichment_manager: EnrichmentManager | None,
    target: str,
    selection: str,
    passive: bool,
    cached: bool = True,
    fresh: bool = False,
) -> tuple[dict | None, dict[str, int]]:
    """Enrichment for target (None when the selection is off) plus {provider: cached_at} for
    the providers served from the per-provider cache.  Errors are never cached there."""
    provider_ages: dict[str, int] = {}
    if not (enrichment_manager and parse_enrichment_selection(selection)):
        return None, provider_ages
    if cached:
        enrichment = run_with_activity(
            "Gathering enrichment",
            lambda: enrichment_manager.run_cached(target, selection, passive_only=passive, fresh=fresh))
        for name, payload in (enrichment.get("providers") or {}).items():
            if isinstance(payload, dict) and "_cached_at" in payload:
                provider_ages[name] = int(payload.pop("_cached_at"))
    else:
        enrichment = run_with_activity(
            "Gathering enrichment", lambda: enrichment_manager.run(target, selection, passive_only=passive))
    return enrichment, provider_ages


def _age(epoch: int) -> str:
    minutes = max(0, int((time.time() - epoch) / 60))
    return f"{minutes}m" if minutes < 60 else f"{minutes // 60}h {minutes % 60}m"


def _cache_note(core_cached_at: int | None, provider_ages: dict[str, int],
                hint: str = "--no-cache to refresh") -> str | None:
    parts = []
    if core_cached_at:
        parts.append(f"core cached {_age(core_cached_at)} ago")
    if provider_ages:
        oldest = min(provider_ages.values())
        parts.append(f"{len(provider_ages)} provider(s) from cache (oldest {_age(oldest)})")
    return f"[{'; '.join(parts)} — {hint}]" if parts else None


def execute_enrichment_only(
    enrichment_manager: EnrichmentManager,
    target: str,
    selection: str,
    emit_json: bool,
    use_color: bool = False,
    passive_only: bool = False,
    use_cache: bool = False,
    fresh: bool = False,
) -> tuple[int, dict | None]:
    try:
        if not internet_available(timeout=1.0):
            print("error: internet connectivity check failed (no network route detected)")
            return 1, None
        title = f"[ ENRICHMENT START ]  target={target}  selection={selection}"
        border = "=" * max(64, len(title) + 6)
        if not emit_json:  # --json output must stay parseable
            print("")
            if use_color:
                print(_c(True, border, "94"))
                print(_c(True, title, "30;106"))
                print(_c(True, border, "94"))
            else:
                print(border)
                print(title)
                print(border)
            print("")
        start = time.monotonic()
        provider_ages: dict[str, int] = {}
        if use_cache:
            result = run_with_activity("Gathering enrichment", lambda: enrichment_manager.run_cached(
                target, selection, passive_only=passive_only, fresh=fresh))
            for name, payload in (result.get("providers") or {}).items():
                if isinstance(payload, dict) and "_cached_at" in payload:
                    provider_ages[name] = int(payload.pop("_cached_at"))
        else:
            result = run_with_activity("Gathering enrichment", lambda: enrichment_manager.run(
                target, selection, passive_only=passive_only))
        if not emit_json:
            result["_use_color"] = bool(use_color)
        elapsed = time.monotonic() - start
        if emit_json:
            print(json.dumps(result, indent=2))
        else:
            print(colorize_report(format_enrichment_report(result), use_color))
        note = _cache_note(None, provider_ages)
        if note:
            print(note, file=sys.stderr)
        if interactive_stdio():
            print(f"[status] enrichment_complete elapsed={elapsed:.1f}s")
        return 0, result
    except Exception as exc:
        print(f"error: {exc}")
        return 1, None
