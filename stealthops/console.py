"""Interactive console REPL for StealthOps."""

from __future__ import annotations

import argparse
import os
import re
import shlex
import subprocess
import sys
import threading
from typing import Any

try:
    import readline  # noqa: F401  enables arrow-key history for input() on Linux
    _READLINE = True
except ImportError:
    _READLINE = False

from stealthops._version import __version__
from stealthops.winconsole import read_line
from stealthops.core_ops import (
    DEFAULT_ROUTE_MODE,
    default_block_non_tor,
    ROUTE_MODE_SUMMARY,
    QueryConfig,
    StealthQueryEngine,
    internet_available,
    normalize_route_mode,
)
from stealthops.enrichment import EnrichmentManager, PROVIDER_ALIASES
from stealthops.formatter import (
    _c,
    color_enabled,
    interactive_stdio,
    truncate_text,
)
from stealthops import cache as _cache_module
import time as _time_module

from stealthops.runner import _cache_note, execute_enrichment_only, execute_query, gather_enrichment
from stealthops.tor_engine import TorEngine
from stealthops.utils import refang


def render_console_banner(
    query_engine: StealthQueryEngine,
    tor_engine: TorEngine,
    tor_ok: bool,
    emit_json: bool,
    use_color: bool,
    headers: bool = False,
    enrichment: Any = None,
) -> str:
    title = _c(use_color, f"[ PRIVACY-CENTRIC NETWORK INTELLIGENCE ]  v{__version__}", "92")
    rule = _c(use_color, "  _____________________________________________________________", "90")
    art_lines = [
        "  ____  _             _ _   _      ___               ",
        " / ___|| |_ ___  __ _| | |_| |__  / _ \\ _ __  ___   ",
        " \\___ \\| __/ _ \\/ _` | | __| '_ \\| | | | '_ \\/ __|  ",
        "  ___) | ||  __/ (_| | | |_| | | | |_| | |_) \\__ \\  ",
        " |____/ \\__\\___|\\__,_|_|\\__|_| |_|\\___/| .__/|___/  ",
        "                                        |_|          ",
    ]
    art = "\n".join(_c(use_color, line, "36") for line in art_lines)
    banner = (
        f"{art}\n"
        f"   {title}\n"
        "\n"
        f"{render_status_lines(query_engine, tor_engine, tor_ok, emit_json, use_color, headers=headers, enrichment=enrichment)}\n"
        f"{rule}"
    )
    from stealthops.updater import get_update_notice
    notice = get_update_notice(use_color)
    if notice:
        banner += f"\n{notice}"
    return banner


ROUTE_COLORS = {"strict": "95", "stealth": "96", "public": "93"}


def tor_fallback_status(config: QueryConfig) -> tuple[str, str]:
    """(text, ANSI color) for the banner's "If Tor Fails" line: what happens to Tor-routed
    steps when Tor is down.  `block on|off` (--block-non-tor) decides it; header fetches
    never go direct either way (v1.1.36), so only strict mode has anything to fall back."""
    mode = config.route_mode
    if mode == "public":
        return "n/a - public mode uses no Tor", "90"
    if config.block_non_tor:
        return "Blocked - Tor-routed steps fail, nothing goes direct", "92"
    if mode == "stealth":
        return "Header fetch fails (never direct)", "90"
    return "DNS/RDAP/tenant go direct with a warning ('block on' stops that)", "93"


def console_prompt(route_mode: str, passive: bool = False, case: str | None = None,
                   use_color: bool = False, readline_active: bool = False) -> str:
    """stealthops[strict]> / stealthops[stealth+passive|case-name]>; the mode is colored like the
    banner.  With GNU readline the escape codes are wrapped in \001/\002 so line editing
    measures the prompt correctly."""
    tag = route_mode + ("+passive" if passive else "")
    if use_color:
        start, end = f"\033[{ROUTE_COLORS.get(route_mode, '93')}m", "\033[0m"
        if readline_active:
            start, end = f"\001{start}\002", f"\001{end}\002"
        tag = f"{start}{tag}{end}"
    return f"stealthops[{tag}|{case}]> " if case else f"stealthops[{tag}]> "


def render_status_lines(
    query_engine: StealthQueryEngine,
    tor_engine: TorEngine,
    tor_ok: bool,
    emit_json: bool,
    use_color: bool,
    headers: bool = False,
    enrichment: Any = None,
) -> str:
    mode = query_engine.config.route_mode
    route = f"{mode.capitalize()} - {ROUTE_MODE_SUMMARY.get(mode, '')}"
    tor_ok = tor_ok or tor_engine.is_verified()
    if mode == "public":
        tor_status = "Not used (Public Mode)"
    elif tor_ok:
        tor_status = f"Socks Proxy {tor_engine.socks_host}:{tor_engine.socks_port}"
        if tor_engine.last_exit_ip:
            # The exit seen by check.torproject.org at the last circuit check; Tor rotates circuits
            # (about every 10 minutes), so this is the recent exit, not a promise for the next request.
            tor_status += f" · exit {tor_engine.last_exit_ip}"
    elif tor_engine.is_warming():
        tor_status = tor_engine.status_text()
    elif not tor_engine.has_tor_binary():
        tor_status = "Not installed ('tor install' downloads it)"
    elif mode == "stealth" and not tor_engine.last_error:
        tor_status = "Standby (starts when headers are on)"
    else:
        err = truncate_text(tor_engine.last_error or "Unavailable")
        tor_status = f"Unavailable ({err})"

    fallback_text, fallback_color = tor_fallback_status(query_engine.config)
    contact_text, contact_color = target_contact_status(query_engine, headers)
    output_mode = "JSON" if emit_json else "Pretty"
    route_disp = _c(use_color, route, ROUTE_COLORS.get(mode, "93"))
    tor_disp = _c(use_color, tor_status, "92" if tor_ok and mode != "public" else "93")
    fallback_disp = _c(use_color, fallback_text, fallback_color)
    contact_disp = _c(use_color, contact_text, contact_color)
    output_disp = _c(use_color, output_mode, "95" if output_mode == "JSON" else "97")

    lines = (
        f"  > Route Mode ...................... [{route_disp}]\n"
        f"  > TOR Routing ..................... [{tor_disp}]\n"
        f"  > If Tor Fails .................... [{fallback_disp}]\n"
        f"  > Target Contact .................. [{contact_disp}]\n"
        f"  > Output Mode ..................... [{output_disp}]"
    )
    if enrichment is not None:
        try:
            ready, total = enrichment.readiness()
        except Exception:
            ready = total = 0
        if total:
            text = f"{ready}/{total} providers ready - 'providers' for details"
            if ready < total:
                text += ", 'set-key' to add keys"
            lines += "\n  > Enrichment ...................... [" + _c(use_color, text, "92" if ready == total else "97") + "]"
    return lines


def target_contact_status(query_engine: StealthQueryEngine, headers: bool) -> tuple[str, str]:
    """(text, ANSI color) for the banner's "Target Contact" line: one ladder for the two switches
    that decide what the target can see.  `passive on` overrides `headers on` (header_inspect
    refuses in passive mode), so they are shown together instead of as two lines that could
    contradict each other."""
    if query_engine.config.passive_only:
        note = " (headers on, suppressed)" if headers else ""
        return f"None - passive only: no live DNS, no header fetch{note}", "92"
    if headers:
        via = "via Tor" if query_engine.uses_tor("target") else "DIRECT"
        return f"Live DNS + header fetch {via} ('headers off' / 'passive on')", "93"
    return "Live DNS only - headers off ('headers on' / 'passive on')", "97"


def run_web_background(
    args: argparse.Namespace,
    host_override: str | None = None,
    port_override: int | None = None,
) -> subprocess.Popen:
    host = host_override or args.host
    port = str(port_override or args.port)
    tor_update = args.tor_update

    _main_py = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "main.py")
    if getattr(sys, "frozen", False):
        cmd = [sys.executable, "--web", "--host", host, "--port", port, "--tor-update", tor_update]
    else:
        cmd = [sys.executable, _main_py, "--web", "--host", host, "--port", port, "--tor-update", tor_update]

    if args.tor_update_manifest:
        cmd.extend(["--tor-update-manifest", args.tor_update_manifest])
    if args.prefer_system_tor:
        cmd.append("--prefer-system-tor")
    if getattr(args, "mode", None):
        cmd.extend(["--mode", args.mode])

    return subprocess.Popen(
        cmd,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )


def run_console(args: argparse.Namespace, tor_engine: TorEngine) -> int:
    route_mode = normalize_route_mode(args.mode, DEFAULT_ROUTE_MODE) or DEFAULT_ROUTE_MODE
    emit_json = bool(args.json)
    block_non_tor = default_block_non_tor(route_mode, getattr(args, "block_non_tor", None))
    block_before_strict = bool(getattr(args, "block_non_tor", None))  # restored when leaving strict
    include_headers = bool(args.headers)
    enrich_selection = str(args.enrich or "off")
    use_color = color_enabled(args.no_color)

    # The console never waits for Tor (v1.1.36): the daily update check, a first-time
    # download (managed runtime, SHA-256 verified) and starting Tor all run on a
    # background thread.  The banner shows what Tor is doing ("Downloading Tor (40%)",
    # "Starting", "Socks Proxy ..."), and a notice at the prompt says when it's ready.
    # Steps that need Tor (headers; DNS/RDAP in strict) wait for the warm-up.
    tor_ok = False
    if route_mode != "public" or args.install_tor:
        tor_engine.warm_up_async(install_missing=True, force_update=bool(args.install_tor))

    query_engine = StealthQueryEngine(
        tor_engine,
        QueryConfig(block_non_tor=block_non_tor, route_mode=route_mode),
    )
    enrichment_manager = EnrichmentManager()

    os.system("cls" if os.name == "nt" else "clear")
    print(render_console_banner(query_engine, tor_engine, tor_ok, emit_json, use_color, headers=include_headers, enrichment=enrichment_manager))
    print("")
    print("Type 'help' for commands.")
    print("")
    web_process: subprocess.Popen | None = None
    last_target: str = ""
    session_history: dict[str, dict] = {}  # target -> result data, most recent last
    last_pivot: dict = {}  # last service-backed command: {"method", "kwargs", "result"} for `more`
    _svc_holder: list = []  # one StealthService per session: it holds the open case

    def _service():  # noqa: ANN202
        if not _svc_holder:
            from stealthops.service import StealthService
            _svc_holder.append(StealthService(tor_engine=tor_engine, route_mode=query_engine.config.route_mode,
                                              manager=enrichment_manager, load_keystore=False,
                                              allow_scans=True))  # the console asks before each scan
        _svc_holder[0].route_mode = query_engine.config.route_mode
        _svc_holder[0].passive_only = bool(query_engine.config.passive_only)
        return _svc_holder[0]

    def _capture(target_value: str, data: dict) -> None:
        """Add a lookup result to the open case (no-op without one)."""
        if not _svc_holder or not _svc_holder[0].active_case:
            return
        try:
            added = _svc_holder[0].case_capture(target_value, data)
        except Exception as exc:  # the case store never breaks a query
            print(f"[case] not recorded: {type(exc).__name__}: {exc}")
            return
        if added:
            print(f"[case {_svc_holder[0].active_case}] +{added} entities")

    def _run_shodan_scan(scan_cmd) -> None:  # noqa: ANN001
        """shodan scan <target> [wait] / shodan scan status <id>: dry run, [y/N], submit, optional
        background wait (the prompt never blocks on a scan)."""
        import json as _json
        from stealthops.formatter import format_shodan_scan
        if isinstance(scan_cmd, str):
            print(scan_cmd)
            return
        svc = _service()

        def _show(res: dict) -> None:
            print(_json.dumps(res, indent=2, default=str) if emit_json else format_shodan_scan(res, use_color))

        try:
            if scan_cmd["action"] == "status":
                _show(svc.shodan_scan_status(scan_cmd["scan_id"]))
                return
            plan = svc.shodan_scan(scan_cmd["target"], dry_run=True, include_cdn=scan_cmd["include_cdn"])
            if plan.get("error"):
                _show(plan)
                return
            print(shodan_scan_prompt_text(plan))
            answer = input("  Submit the scan? [y/N] ").strip().lower()
            if answer not in {"y", "yes"}:
                print("cancelled: nothing was sent")
                return
            result = svc.shodan_scan(scan_cmd["target"], _planned_ips=plan["plan"]["ips"])
        except KeyboardInterrupt:
            _print_interrupted()
            return
        _show(result)
        scan_id = result.get("scan_id")
        if not scan_cmd["wait"] or result.get("error") or not scan_id:
            return
        print(f"[shodan] waiting for scan {scan_id} in the background; a notice appears when it is done")

        def _wait_scan() -> None:
            try:
                done = svc.shodan_scan_status(scan_id, wait=True, timeout=900)
            except Exception as exc:  # never kill the console from a worker
                _post_notice(f"[shodan] scan {scan_id}: {type(exc).__name__}")
                return
            status = done.get("scan_status") or done.get("error") or "unknown"
            hosts = ((done.get("results") or {}).get("shodan") or {}).get("data", {}).get("hosts") or {}
            count = sum(len(h.get("services") or []) for h in hosts.values() if isinstance(h, dict))
            tail = f": {count} services on {len(hosts)} IP(s)" if status == "DONE" else ""
            _post_notice(f"[shodan] scan {scan_id} {status}{tail} - 'shodan scan status {scan_id}' shows it")

        threading.Thread(target=_wait_scan, name=f"shodan-scan-{scan_id}", daemon=True).start()

    # Background HTTP headers: when headers go through Tor, the report prints
    # immediately and headers are fetched on a worker thread.  When they land
    # they are merged into session history + cache and a notice is printed
    # (right away if idle at the prompt, otherwise before the next prompt).
    bg_lock = threading.Lock()
    bg_pending: set[str] = set()
    bg_notices: list[str] = []
    at_prompt = False

    def _prompt() -> str:
        return console_prompt(query_engine.config.route_mode, query_engine.config.passive_only,
                              _svc_holder[0].active_case if _svc_holder else None, use_color,
                              _READLINE and os.name != "nt")

    def _post_notice(notice: str) -> None:
        """Print now if idle at the prompt, else before the next prompt."""
        with bg_lock:
            if at_prompt:
                sys.stdout.write(f"\n{notice}\n{_prompt()}")
                sys.stdout.flush()
            else:
                bg_notices.append(notice)

    def _on_tor_ready(ok: bool, message: str) -> None:
        if query_engine.config.route_mode == "public":
            return
        _post_notice(f"[privacy] Tor {'ready' if ok else 'unavailable'}: {message}")

    tor_engine.on_ready = _on_tor_ready

    def _core_scope() -> str:
        # Passive-only results have no live DNS/headers: never let them stand in
        # for (or be replaced by) a full result in the cache.
        return "full-passive" if query_engine.config.passive_only else "full"

    def _headers_in_background() -> bool:
        return include_headers and query_engine.uses_tor("target") and not query_engine.config.passive_only

    def _start_bg_headers(target_value: str, result_data: dict) -> None:
        result_data["headers"] = {"url": target_value, "pending": True, "tor_routed": True}
        with bg_lock:
            if target_value in bg_pending:
                return
            bg_pending.add(target_value)

        def work() -> None:
            try:
                fetched = query_engine.header_inspect(target_value)
            except Exception as exc:  # pragma: no cover - network dependent
                fetched = {"url": target_value, "header_error": str(exc), "tor_routed": True}
            with bg_lock:
                bg_pending.discard(target_value)
                stored = session_history.get(target_value)
                if stored is not None:
                    stored["headers"] = fetched
                hit = _cache_module.get(target_value, _core_scope())
                if hit is not None:
                    cached_payload = dict(hit[0])
                    cached_payload["headers"] = fetched
                    _cache_module.put(target_value, _core_scope(), cached_payload)
                state = "error" if fetched.get("header_error") else f"HTTP {fetched.get('status_code', '-')}"
                notice = f"[headers] {target_value}: ready via Tor ({state}) - type 'headers' to view"
            _post_notice(notice)

        threading.Thread(target=work, daemon=True).start()

    def _run_query(target_value: str, fresh: bool = False) -> tuple[int, dict | None]:
        """execute_query, deferring Tor-routed headers to the background.  Enrichment comes
        from the per-provider cache (fresh=True refreshes it); the core result is stored
        under the console's own scope by _store_result."""
        background = _headers_in_background()
        rc, result_data = execute_query(
            query_engine, target_value, emit_json,
            use_color=use_color, include_headers=include_headers and not background,
            enrichment_manager=enrichment_manager, enrichment_selection=enrich_selection,
            headers_pending=background, cache_enrichment=True, fresh=fresh,
        )
        if rc == 0 and result_data and background:
            _start_bg_headers(target_value, result_data)
        return rc, result_data

    def _store_result(target_value: str, result_data: dict) -> None:
        """Console core cache: the result without enrichment (that lives in the per-provider
        cache, which never keeps errors, and follows the current 'enrich' setting)."""
        _cache_module.put(target_value, _core_scope(), {k: v for k, v in result_data.items() if k != "enrichment"})

    def _show_cached(target_value: str, hit: tuple) -> dict:
        """Print a cached core result with enrichment for the current selection; returns it."""
        cached_data, cached_ts = dict(hit[0]), hit[1]
        cached_data.pop("enrichment", None)
        cached_data = _refresh_cached_headers(target_value, cached_data)
        enrichment, provider_ages = gather_enrichment(enrichment_manager, target_value, enrich_selection,
                                                      bool(query_engine.config.passive_only))
        if enrichment is not None:
            cached_data["enrichment"] = enrichment
            if not emit_json:
                enrichment["_use_color"] = bool(use_color)
        if emit_json:
            import json as _json
            print(_json.dumps(cached_data, indent=2))
        else:
            from stealthops.formatter import format_cli_report, colorize_report
            print(colorize_report(format_cli_report(cached_data), use_color))
        print(_cache_note(cached_ts, provider_ages, hint="type 'reload' to refresh"))
        return cached_data

    def _refresh_cached_headers(target_value: str, cached_data: dict) -> dict:
        """Cached result without headers while headers are on: fetch them."""
        if not (include_headers and cached_data.get("headers", {}).get("skipped")):
            return cached_data
        cached_data = dict(cached_data)
        if _headers_in_background():
            _start_bg_headers(target_value, cached_data)
        else:
            cached_data["headers"] = query_engine.header_inspect(target_value)
            _cache_module.put(target_value, _core_scope(), cached_data)
        return cached_data

    def _ensure_tor_for_mode() -> bool:
        """Never blocks: True if Tor is verified now, else make sure a warm-up
        (download/start) is running in the background and return False."""
        if query_engine.config.route_mode == "public":
            return False
        if tor_engine.is_verified():
            return True
        tor_engine.warm_up_async(install_missing=True)
        return False

    def _tor_note() -> str:
        if tor_engine.is_verified():
            return "Tor available"
        if tor_engine.is_warming():
            return f"Tor {tor_engine.status_text().rstrip('.').lower()} - fetches wait for it"
        return f"Tor unavailable ({tor_engine.last_error or tor_engine.status_text()}) - 'tor status' / 'tor install'"

    def _print_interrupted() -> None:
        sys.stderr.write("\r" + " " * 40 + "\r")
        sys.stderr.flush()
        print("\ninterrupted")
        print("")

    def shutdown_web() -> None:
        nonlocal web_process
        if not web_process:
            return
        try:
            if web_process.poll() is None:
                web_process.terminate()
                web_process.wait(timeout=2.0)
        except Exception:
            try:
                if web_process.poll() is None:
                    web_process.kill()
            except Exception:
                pass
        web_process = None

    while True:
        with bg_lock:
            pending_notices = list(bg_notices)
            bg_notices.clear()
        for pending_notice in pending_notices:
            print(pending_notice)
        if pending_notices:
            print("")
        try:
            with bg_lock:
                at_prompt = True
            raw_in = read_line(_prompt())
        except EOFError:
            shutdown_web()
            print("")
            return 0
        except KeyboardInterrupt:
            print("")
            continue
        finally:
            with bg_lock:
                at_prompt = False

        if "\x0c" in raw_in and raw_in.replace("\x0c", "").strip() == "":
            os.system("cls" if os.name == "nt" else "clear")
            print("")
            continue

        raw = raw_in.strip()
        if not raw:
            raw = "status"  # Enter on an empty line shows the routing / Tor / provider status

        # Re-sync keystore file → os.environ and rebuild the enrichment manager
        # so keys saved externally (web UI, another terminal) take effect
        # immediately without restarting the console.
        if not os.environ.get("SERVER_MODE") and not os.environ.get("TRAINING_MODE"):
            try:
                from stealthops.keystore import sync_into_environ as _ks_sync
                _ks_sync()
                enrichment_manager.reload_keys()
            except ImportError:
                pass

        try:
            parts = shlex.split(raw)
        except ValueError as exc:
            print(f"error: {exc}")
            continue

        cmd = parts[0].lower()

        if cmd in {"exit", "quit"}:
            shutdown_web()
            return 0

        if cmd == "help":
            def _h(text: str) -> str:
                return _c(use_color, text, "1;96")
            print("")
            print(f"  {_h('Query')}")
            print("    <target>                       run lookup (IP, domain, ASN, or URL)")
            print("                                   defanged indicators accepted (e.g. 8.8[.]8.8, example[.]com)")
            print("    last [clear]                   show or clear last successful target")
            print("    reload                         re-run last query bypassing 6h cache")
            print("    full                           re-display last result with all truncation removed")
            print("")
            print(f"  {_h('Enrichment')}")
            print("    enrich <all|off|provider,...>  set persistent enrichment mode")
            print("    all [target]                   run all providers now (uses last target if omitted)")
            print("                                   on-demand providers (vl = Validin) are skipped; name them directly")
            print("    <provider> [target]            run single provider (uses last target if omitted)")
            print("    providers                      provider status, keys, aliases, and session usage")
            print("    m365 [domain]                  Microsoft 365 tenant + Google Workspace check (free, no key)")
            print("    vtrel [target] [rel ...]       VirusTotal relationships (files <-> domains/IPs; hash pivots)")
            print("    vtdl <hash>                    Download a sample from VirusTotal to the evidence store (asks first)")
            print("")
            print(f"  {_h('Pivots')}  (passive, third-party only; budgets apply)")
            print("    reverse <ns|mx|whois> <v> [v2] domains sharing a nameserver / MX / registrant value;")
            print("                                     two values = intersection; since= first= YYYY-MM-DD")
            print("    record <txt|ns|mx> <value>     domains whose record has this exact value (quote TXT)")
            print("    ct [domain] [expired]          certificate transparency (crt.sh): names + issuers")
            print("    shodan history [ip]            per-port history (free)")
            print("    shodan search|count <query>    Shodan search (count is free; a page may cost a credit)")
            print("    shodan scan <ip|domain> [wait] ask Shodan to scan now (asks first; 1 scan credit per IP;")
            print("                                     Shodan contacts the target; results become public)")
            print("    shodan scan status <id>        scan progress, and the services found once DONE (free)")
            print("    censys history [ip] [days=90]  Censys timeline: port spans, names that resolved here")
            print("                                     (1 credit per 100 events; pages=N caps it, default 6)")
            print("    censys search <query>          Censys hosts / web properties / certs (1 credit a page)")
            print("    censys count <query> [by=f]    total, or value counts by a field (1 credit)")
            print("    fp <kind> <value> [count]      Shodan hosts sharing a fingerprint (favicon, html, title,")
            print("                                     headers, dom, jarm, cert, serial); file=<sha256> hashes a")
            print("                                     saved evidence file; count is free, a page may cost a credit")
            print("    urlscan search <query>         search existing urlscan.io scans (never submits)")
            print("    urlscan result <uuid>          stored scan: page, scripts, trackers, decoded payloads")
            print("    more                           next page of the last pivot or case result")
            print("    baseline <pattern> [asn=N]     how often a name shows up on random IPs (DNSDB; n=20 default)")
            print("")
            print(f"  {_h('Case')}  (local case store: entities from every result while a case is open)")
            print("    case open <name> [description] open or resume a case (prompt shows it)")
            print("    case close | case list         stop recording / list cases")
            print("    case [show] [tier=..] [type=..] entities with tiers (pivot, detect, review, context)")
            print("    case tag <value> <tier> [note] set an entity's tier (your tier is kept)")
            print("    case add <value ...> [tier=..] add indicators by hand")
            print("    export [csv] [tier=..] [raw]   write the case to a file (defanged unless raw)")
            print("")
            print(f"  {_h('Keys')}")
            print("    set-key [provider key]         add or update API key (no args = wizard)")
            print("    delete-key <provider>          remove a key")
            print("")
            print(f"  {_h('Output')}")
            print("    json <on|off>                  toggle JSON output")
            print("    headers <on|off>               toggle HTTP header inspection (contacts the target)")
            print("    headers [target]               show headers for last/given target (background via Tor)")
            print("    report [target] [path]         save PDF report (default: ~/Downloads)")
            print("    bulk [target,target,...]       triage indicators to CSV — inline list, file path, or paste mode")
            print("")
            print(f"  {_h('Routing')}")
            print("    mode <public|stealth|strict>   switch routing mode:")
            print("                                     public  - everything direct (DNS via DoH)")
            print("                                     stealth - target contact (headers) via Tor; rest direct [default]")
            print("                                     strict  - target, DNS, RDAP and lookups via Tor; slower")
            print("    block <on|off>                 when Tor is down: on = Tor-routed steps fail; off = strict-mode")
            print("                                     DNS/RDAP/tenant go direct with a warning. 'mode strict' turns it")
            print("                                     on (leaving strict restores it); header fetches never go direct")
            print("    passive <on|off>               third-party sources only: skip live DNS, PTR, headers and")
            print("                                     providers that query the target's nameservers (MXToolbox)")
            print("    tor install|status             Tor runtime management")
            print("    tor new                        new Tor circuits (normally a new exit) for this console only")
            print("    tor new all                    NEWNYM: new circuits for every program using this Tor")
            print("")
            print(f"  {_h('Session')}")
            print("    web [host] [port]              start web server in background")
            print("    mcp [setup|test|remove]        MCP server for Claude: registration + flags, setup asks about")
            print("                                     active tools/downloads/mode, test = start-up self-test")
            print("    status  (or Enter)             routing, Tor (proxy + exit IP), provider readiness")
            print("    clear  (or Ctrl-L)             clear the screen")
            print("    version / update               utility commands")
            print("    exit                           quit")
            print("")
            continue

        if cmd == "version":
            print(f"StealthOps {__version__}")
            print("")
            continue

        if cmd == "update":
            from stealthops.updater import do_update
            try:
                new_tag = do_update(use_color)
                if new_tag:
                    try:
                        ans = input(f"  Restart now to use {new_tag}? [y/N] ").strip().lower()
                    except (EOFError, KeyboardInterrupt):
                        ans = ""
                    if ans == "y":
                        from stealthops.updater import restart
                        shutdown_web()
                        sys.stdout.flush()
                        return restart()
            except KeyboardInterrupt:
                _print_interrupted()
            continue

        if cmd == "keys":
            import os as _os
            if _os.environ.get("SERVER_MODE"):
                print("In SERVER_MODE — manage keys via the web UI at /settings")
                print("")
                continue
            from stealthops.keystore import get_all as _ks_all
            _key_data = _ks_all()
            for line in enrichment_manager.format_provider_status_lines(use_color=use_color, key_data=_key_data):
                print(line)
            continue

        if cmd == "set-key":
            import os as _os
            if _os.environ.get("SERVER_MODE"):
                print("In SERVER_MODE — manage keys via the web UI at /settings")
                print("")
                continue
            if len(parts) == 1:
                from stealthops.keystore import run_setup_wizard
                run_setup_wizard()
            elif len(parts) == 3:
                from stealthops.keystore import set_key as _ks_set, set_config as _ks_set_cfg, WIZARD_ORDER as _WO, _CONFIG_BY_NAME as _CFG
                provider_arg = parts[1].lower()
                if provider_arg in _CFG:
                    if _ks_set_cfg(provider_arg, parts[2]):
                        print(f"config saved for {parts[1]}")
                    else:
                        print(f"error: invalid value for '{parts[1]}'")
                elif provider_arg not in _WO:
                    print(f"error: unknown provider or config '{parts[1]}'")
                    known = list(_WO) + list(_CFG.keys())
                    print(f"  known: {', '.join(known)}")
                elif _ks_set(provider_arg, parts[2]):
                    print(f"key saved for {parts[1]}")
                else:
                    print(f"error: could not save key for '{parts[1]}'")
            else:
                print("usage: set-key [provider key]")
            print("")
            continue

        if cmd == "delete-key":
            import os as _os
            if _os.environ.get("SERVER_MODE"):
                print("In SERVER_MODE — manage keys via the web UI at /settings")
                print("")
                continue
            if len(parts) != 2:
                print("usage: delete-key <provider>")
                print("")
                continue
            from stealthops.keystore import delete_key as _ks_del, delete_config as _ks_del_cfg, WIZARD_ORDER as _WO, _CONFIG_BY_NAME as _CFG
            provider_arg = parts[1].lower()
            if provider_arg in _CFG:
                _ks_del_cfg(provider_arg)
                print(f"config cleared for {parts[1]}")
                print("")
                continue
            if provider_arg not in _WO:
                print(f"error: unknown provider or config '{parts[1]}'")
                known = list(_WO) + list(_CFG.keys())
                print(f"  known: {', '.join(known)}")
            elif _ks_del(provider_arg):
                print(f"key removed for {parts[1]}")
            else:
                print(f"error: could not remove key for '{parts[1]}'")
            print("")
            continue

        if cmd == "last":
            if len(parts) == 1:
                print(f"last target: {last_target or '-'}")
                print("")
                continue
            if len(parts) == 2 and parts[1].lower() == "clear":
                last_target = ""
                print("last target cleared")
                print("")
                continue
            print("usage: last [clear]")
            print("")
            continue

        if cmd == "full":
            if not last_target or last_target not in session_history:
                print("no query results in this session — run a query first")
                print("")
                continue
            from stealthops.formatter import colorize_report, format_cli_report
            data = session_history[last_target]
            print(colorize_report(format_cli_report(data, full=True), use_color))
            print("")
            continue

        if cmd in ("providers", "quota"):
            import os as _os
            _key_data = None
            if not _os.environ.get("SERVER_MODE"):
                from stealthops.keystore import get_all as _ks_all
                _key_data = _ks_all()
            _shodan_line = None
            if enrichment_manager._keys.get("shodan"):
                try:  # free /api-info (cached 1 h): also sets the search / scan budgets from the account
                    _accounts = _service()._shodan_budget_sync()
                    _service()._shodan_scan_budget_sync(_accounts)
                    _shodan_line = shodan_account_line(_accounts)
                except Exception:
                    _shodan_line = None
            for line in enrichment_manager.format_provider_status_lines(use_color=use_color, key_data=_key_data):
                print(line)
            if _shodan_line:
                print(_shodan_line)
                print("")
            continue

        if cmd == "enrich":
            if len(parts) != 2:
                print("usage: enrich <all|off|provider,...>")
                print("")
                continue
            enrich_selection = parts[1].strip().lower()
            resolved = enrichment_manager.resolve_requested(enrich_selection)
            print(f"enrichment selection: {enrich_selection}")
            print(f"resolved providers: {', '.join(resolved) if resolved else '-'}")
            print("")
            continue

        if cmd == "all":
            if len(parts) == 2:
                target = refang(parts[1])
            elif len(parts) == 1 and last_target:
                target = last_target
                print(f"[notice] using last target: {target}")
            elif len(parts) == 1:
                print("usage: all <target>  (or run a target first, then type 'all')")
                print("")
                continue
            else:
                print("usage: all [target]")
                print("")
                continue
            try:
                rc, _enrich = execute_enrichment_only(enrichment_manager, target, "all-enabled", emit_json, use_color=use_color, passive_only=query_engine.config.passive_only, use_cache=True, fresh=True)
            except KeyboardInterrupt:
                _print_interrupted()
                continue
            if rc == 0:
                last_target = target
                if _enrich and target in session_history:
                    stored_enrich = session_history[target].setdefault("enrichment", {
                        "enabled": True, "selection": [], "resolved": [], "skipped": [], "providers": {},
                    })
                    stored_enrich["enabled"] = True
                    stored_enrich.setdefault("providers", {}).update(_enrich.get("providers", {}))
                    for key in ("selection", "resolved"):
                        bucket = stored_enrich.setdefault(key, [])
                        for item in _enrich.get(key, []):
                            if item not in bucket:
                                bucket.append(item)
            print("")
            continue

        if cmd == "clear":
            os.system("cls" if os.name == "nt" else "clear")
            print("")
            continue

        if cmd == "mcp":
            from stealthops import mcp_setup
            mcp_setup.console_command(parts)
            print("")
            continue

        if cmd == "web":
            host = args.host
            port = args.port
            if len(parts) >= 2:
                host = parts[1]
            if len(parts) >= 3:
                try:
                    port = int(parts[2])
                except ValueError:
                    print("usage: web [host] [port]")
                    print("")
                    continue
            if len(parts) > 3:
                print("usage: web [host] [port]")
                print("")
                continue
            if web_process and web_process.poll() is None:
                print("web server already running in background")
                print("")
                continue
            if not internet_available(timeout=1.0):
                print("[notice] internet connectivity check failed; web UI will start but queries may fail until connectivity returns")
            print(f"Starting web server in background on {host}:{port}")
            print("")
            web_process = run_web_background(args, host_override=host, port_override=port)
            print(f"[web] pid={web_process.pid} url=http://{host}:{port}")
            print("")
            continue

        if cmd == "banner":
            print(render_console_banner(query_engine, tor_engine, tor_ok, emit_json, use_color, headers=include_headers, enrichment=enrichment_manager))
            print("")
            continue

        if cmd == "status":
            print(render_status_lines(query_engine, tor_engine, tor_ok, emit_json, use_color, headers=include_headers, enrichment=enrichment_manager))
            print("")
            continue

        if cmd in {"vtrel", "vtdl"}:
            from stealthops.formatter import format_vt_relations
            svc = _service()
            try:
                if cmd == "vtrel":
                    vt_target = refang(parts[1]) if len(parts) > 1 else (last_target or "")
                    if not vt_target:
                        print("usage: vtrel <domain|ip|hash> [relationship ...]")
                        print("")
                        continue
                    vt_result = svc.vt_relations(vt_target, parts[2:] or None, limit=10)
                else:
                    if len(parts) < 2:
                        print("usage: vtdl <md5|sha1|sha256>")
                        print("")
                        continue
                    from stealthops import evidence as _evidence
                    answer = input(f"Download LIVE MALWARE sample {parts[1]} from VirusTotal into "
                                   f"{_evidence.root()}? (stored read-only, never run) [y/N] ").strip().lower()
                    if answer not in {"y", "yes"}:
                        print("cancelled")
                        print("")
                        continue
                    vt_result = svc.vt_download(parts[1])
            except KeyboardInterrupt:
                _print_interrupted()
                continue
            if emit_json:
                import json as _json
                print(_json.dumps(vt_result, indent=2, default=str))
            else:
                print(format_vt_relations(vt_result, use_color))
            print("")
            continue

        if cmd == "m365":
            raw_target = refang(parts[1]) if len(parts) > 1 else (last_target or "")
            if not raw_target:
                print("usage: m365 <domain|email|url>")
                print("")
                continue
            tenant_domain = raw_target.strip()
            if "@" in tenant_domain and "://" not in tenant_domain:
                tenant_domain = tenant_domain.rsplit("@", 1)[1]
            tenant_domain = StealthQueryEngine._normalize_lookup_target(tenant_domain).strip(".").lower()
            if not tenant_domain or StealthQueryEngine._is_ip(tenant_domain) or StealthQueryEngine._as_asn_num(tenant_domain):
                print("m365: needs a domain (or an email/URL containing one)")
                print("")
                continue
            try:
                tenant_result = query_engine.tenant_lookup(tenant_domain)
            except KeyboardInterrupt:
                _print_interrupted()
                continue
            except Exception as exc:
                print(f"error: {exc}")
                print("")
                continue
            if emit_json:
                import json as _json
                print(_json.dumps(tenant_result, indent=2))
            else:
                from stealthops.cloud_tenant import format_lines as _tenant_lines
                from stealthops.formatter import colorize_report
                print(colorize_report(
                    "\n".join([f"=== CLOUD TENANT ===  [{tenant_domain}]"] + _tenant_lines(tenant_result)),
                    use_color,
                ))
            print("")
            continue

        if cmd == "query":
            if len(parts) < 2:
                print("usage: query <target>")
                print("")
                continue
            target = refang(parts[1])
            _cache_hit = _cache_module.get(target, _core_scope())
            if _cache_hit is not None:
                _cached_data = _show_cached(target, _cache_hit)
                last_target = target
                session_history.pop(target, None)
                session_history[target] = _cached_data
                _capture(target, _cached_data)
                if len(session_history) > 50:
                    del session_history[next(iter(session_history))]
                print("")
                continue
            try:
                rc, _result = _run_query(target)
            except KeyboardInterrupt:
                _print_interrupted()
                continue
            if rc == 0 and _result:
                last_target = target
                _store_result(target, _result)
                session_history.pop(target, None)
                session_history[target] = _result
                _capture(target, _result)
                if len(session_history) > 50:
                    del session_history[next(iter(session_history))]
            elif rc == 0:
                last_target = target
            print("")
            continue

        scan_cmd = parse_shodan_scan(parts, last_target)
        if scan_cmd is not None:
            _run_shodan_scan(scan_cmd)
            print("")
            continue

        pivot = parse_pivot_command(parts, last_target)
        if pivot is None and cmd == "more":
            if not last_pivot:
                print("more: nothing to page (run reverse/record/ct/shodan/urlscan first)")
                print("")
                continue
            pivot = next_page(last_pivot)
            if pivot is None:
                print("more: no further results")
                print("")
                continue
        if pivot is not None:
            if isinstance(pivot, str):
                print(pivot)
                print("")
                continue
            from stealthops.formatter import format_envelope
            svc = _service()
            method, kwargs = pivot
            try:
                pivot_result = getattr(svc, method)(**kwargs)
            except KeyboardInterrupt:
                _print_interrupted()
                continue
            last_pivot.clear()
            last_pivot.update(method=method, kwargs=kwargs, result=pivot_result)
            if emit_json:
                import json as _json
                print(_json.dumps(pivot_result, indent=2, default=str))
            else:
                print(format_envelope(pivot_result, use_color))
            print("")
            continue

        provider_cmd = PROVIDER_ALIASES.get(cmd)
        if provider_cmd:
            if len(parts) == 2:
                target = refang(parts[1])
            elif len(parts) == 1 and last_target:
                target = last_target
                print(f"[notice] using last target: {target}")
            elif len(parts) == 1:
                print(f"usage: {cmd} <target>  (or run a target first, then use {cmd})")
                print("")
                continue
            else:
                print(f"usage: {cmd} [target]")
                print("")
                continue
            try:
                rc, _enrich = execute_enrichment_only(enrichment_manager, target, provider_cmd, emit_json, use_color=use_color, passive_only=query_engine.config.passive_only, use_cache=True, fresh=True)
            except KeyboardInterrupt:
                _print_interrupted()
                continue
            if rc == 0:
                last_target = target
                if _enrich and target in session_history:
                    stored_enrich = session_history[target].setdefault("enrichment", {
                        "enabled": True, "selection": [], "resolved": [], "skipped": [], "providers": {},
                    })
                    stored_enrich["enabled"] = True
                    stored_enrich.setdefault("providers", {}).update(_enrich.get("providers", {}))
                    for key in ("selection", "resolved"):
                        bucket = stored_enrich.setdefault(key, [])
                        for item in _enrich.get(key, []):
                            if item not in bucket:
                                bucket.append(item)
            print("")
            continue

        if cmd == "mode":
            new_mode = normalize_route_mode(parts[1]) if len(parts) == 2 else None
            if new_mode is None:
                print("usage: mode <public|stealth|strict>")
                for name, summary in ROUTE_MODE_SUMMARY.items():
                    print(f"  {name:<8} {summary}")
                print("")
                continue
            if new_mode == "strict" and route_mode != "strict":
                # strict = nothing direct: block the fallback (`block off` re-allows it)
                block_before_strict = query_engine.config.block_non_tor
                query_engine.config.block_non_tor = True
            elif new_mode != "strict" and route_mode == "strict":
                query_engine.config.block_non_tor = block_before_strict
            route_mode = new_mode
            query_engine.config.route_mode = route_mode
            block_non_tor = query_engine.config.block_non_tor
            tor_ok = _ensure_tor_for_mode()
            print(render_status_lines(query_engine, tor_engine, tor_ok, emit_json, use_color, headers=include_headers, enrichment=enrichment_manager))
            print("")
            continue

        if cmd == "tor":
            action = " ".join(p.lower() for p in parts[1:])
            if action not in {"install", "status", "new", "new all"}:
                print("usage: tor <install|status|new|new all>")
                print("")
                continue
            if action in ("new", "new all"):
                if action == "new all":
                    print("[privacy] NEWNYM: new circuits for every program using this Tor (can take ~10 s)")
                try:
                    change = tor_engine.newnym() if action == "new all" else tor_engine.new_circuit()
                except KeyboardInterrupt:
                    _print_interrupted()
                    continue
                if change.get("ok"):
                    tor_ok = True
                print(tor_change_text(change))
                print("")
                continue
            if action == "install":
                if tor_engine.is_warming():
                    print(f"[privacy] Tor is already busy: {tor_engine.status_text()}")
                else:
                    tor_engine.warm_up_async(install_missing=True, force_update=True)
                    print("[privacy] managed Tor install/update running in the background; a notice follows")
                print(render_status_lines(query_engine, tor_engine, tor_ok, emit_json, use_color, headers=include_headers, enrichment=enrichment_manager))
            else:
                if query_engine.config.route_mode != "public" and not tor_engine.is_warming() and (
                        tor_engine.has_tor_binary() or tor_engine.is_proxy_running()):
                    tor_ok = tor_engine.ensure_tor()
                print(render_status_lines(query_engine, tor_engine, tor_ok, emit_json, use_color, headers=include_headers, enrichment=enrichment_manager))
                if tor_engine.last_update_message:
                    print(f"[privacy] tor_runtime={tor_engine.last_update_message}")
                if tor_engine.last_error:
                    print(f"[privacy] notice={tor_engine.last_error}")
            print("")
            continue

        if cmd == "passive":
            if len(parts) != 2 or parts[1].lower() not in {"on", "off"}:
                print("usage: passive <on|off>   (on = third-party sources only: no live DNS, PTR or headers)")
                print("")
                continue
            query_engine.config.passive_only = parts[1].lower() == "on"
            print(render_status_lines(query_engine, tor_engine, tor_ok, emit_json, use_color, headers=include_headers, enrichment=enrichment_manager))
            print("")
            continue

        if cmd == "block":
            if len(parts) != 2 or parts[1].lower() not in {"on", "off"}:
                print("usage: block <on|off>")
                print("")
                continue
            block_non_tor = parts[1].lower() == "on"
            query_engine.config.block_non_tor = block_non_tor
            print(render_status_lines(query_engine, tor_engine, tor_ok, emit_json, use_color, headers=include_headers, enrichment=enrichment_manager))
            print("")
            continue

        if cmd == "json":
            if len(parts) != 2 or parts[1].lower() not in {"on", "off"}:
                print("usage: json <on|off>")
                print("")
                continue
            emit_json = parts[1].lower() == "on"
            print(render_status_lines(query_engine, tor_engine, tor_ok, emit_json, use_color, headers=include_headers, enrichment=enrichment_manager))
            print("")
            continue

        if cmd == "headers":
            arg = parts[1].lower() if len(parts) == 2 else ""
            if arg in {"on", "off"}:
                include_headers = arg == "on"
                if not include_headers:
                    print("http headers: off")
                elif query_engine.config.passive_only:
                    print("http headers: on, but passive mode skips them ('passive off' to fetch)")
                elif query_engine.config.route_mode == "public":
                    print("http headers: on - fetched DIRECTLY in public mode (the target sees your IP)")
                else:
                    tor_ok = _ensure_tor_for_mode()
                    print(f"http headers: on, via Tor in the background ({_tor_note()})")
                    if not tor_engine.is_verified() and not tor_engine.is_warming():
                        print("[privacy] headers are never sent direct in stealth/strict: they stay pending "
                              "until Tor works")
                if include_headers and last_target:
                    print(f"        'headers' fetches them for {last_target} now")
                print("")
                continue
            if len(parts) > 2:
                print("usage: headers <on|off>  |  headers [target]")
                print("")
                continue
            show_target = refang(parts[1]) if len(parts) == 2 else last_target
            if not show_target:
                print("usage: headers <on|off>  |  headers [target]  (run a query first)")
                print("")
                continue
            with bg_lock:
                is_pending = show_target in bg_pending
                stored_headers = dict((session_history.get(show_target) or {}).get("headers") or {})
            if is_pending:
                print(f"[headers] {show_target}: still fetching via Tor ({_tor_note()}) - try again shortly")
            elif (not stored_headers or stored_headers.get("skipped")) and not include_headers:
                print(f"[headers] {show_target}: not fetched - 'headers on' enables them, then 'headers' fetches")
            elif not stored_headers or stored_headers.get("skipped"):
                # Headers are on but this target was queried before: fetch it now.
                entry = session_history.setdefault(show_target, {})
                if query_engine.config.passive_only:
                    print(f"[headers] {show_target}: passive mode is on - no target contact ('passive off')")
                elif _headers_in_background():
                    _ensure_tor_for_mode()
                    _start_bg_headers(show_target, entry)
                    print(f"[headers] {show_target}: fetching via Tor in the background ({_tor_note()})")
                else:
                    entry["headers"] = query_engine.header_inspect(show_target)
                    from stealthops.formatter import format_headers_section, colorize_report
                    print(colorize_report("\n".join(format_headers_section(entry["headers"])), use_color))
            else:
                from stealthops.formatter import format_headers_section, colorize_report
                if emit_json:
                    import json as _json
                    print(_json.dumps(stored_headers, indent=2))
                else:
                    print(colorize_report("\n".join(format_headers_section(stored_headers)), use_color))
            print("")
            continue

        if cmd == "reload":
            if not last_target:
                print("no previous query — run a query first")
                print("")
                continue
            target = last_target
            try:
                rc, _result = _run_query(target, fresh=True)
            except KeyboardInterrupt:
                _print_interrupted()
                continue
            if rc == 0 and _result:
                last_target = target
                _store_result(target, _result)
                session_history.pop(target, None)
                session_history[target] = _result
                _capture(target, _result)
                if len(session_history) > 10:
                    del session_history[next(iter(session_history))]
            print("")
            continue

        if cmd == "report":
            out_path_arg: str | None = None
            target_arg: str | None = None
            if len(parts) == 2:
                arg = parts[1]
                if "/" in arg or "\\" in arg or arg.lower().endswith(".pdf"):
                    out_path_arg = arg
                else:
                    target_arg = arg
            elif len(parts) == 3:
                target_arg = parts[1]
                out_path_arg = parts[2]
            elif len(parts) > 3:
                print("usage: report [target] [path]")
                print("")
                continue

            if target_arg is not None:
                if target_arg not in session_history:
                    print(f"error: no cached result for '{target_arg}' — run a query first")
                    print("")
                    continue
                report_target = target_arg
                report_data = session_history[target_arg]
            elif not session_history:
                print("no query results in this session — run a query first")
                print("")
                continue
            elif len(session_history) == 1:
                report_target = next(iter(session_history))
                report_data = session_history[report_target]
            else:
                targets_rev = list(reversed(list(session_history.keys())))
                print("Select indicator for report:")
                for i, t in enumerate(targets_rev, 1):
                    suffix = _c(use_color, "  (most recent)", "90") if i == 1 else ""
                    print(f"  {_c(use_color, str(i), '1;93')}. {t}{suffix}")
                print("")
                try:
                    pick = input("Enter number [Enter for most recent]: ").strip()
                except EOFError:
                    print("")
                    continue
                if not pick:
                    report_target = targets_rev[0]
                else:
                    try:
                        idx = int(pick) - 1
                        if 0 <= idx < len(targets_rev):
                            report_target = targets_rev[idx]
                        else:
                            print("invalid selection")
                            print("")
                            continue
                    except ValueError:
                        print("invalid selection")
                        print("")
                        continue
                report_data = session_history[report_target]

            try:
                from stealthops.report import generate_report
                print(f"generating report for {report_target}...")
                saved = generate_report(
                    target=report_target,
                    result=report_data,
                    out_path=out_path_arg,
                    route_mode=query_engine.config.route_mode,
                )
                print(f"report saved: {_c(use_color, str(saved), '92')}")
            except KeyboardInterrupt:
                _print_interrupted()
                continue
            except RuntimeError as exc:
                print(f"error: {exc}")
            except Exception as exc:
                print(f"error generating report: {exc}")
            print("")
            continue

        if cmd == "bulk":
            if len(parts) >= 2:
                # Single arg that is an existing file → read line by line
                if len(parts) == 2 and os.path.isfile(parts[1]):
                    try:
                        with open(parts[1], encoding="utf-8", errors="replace") as _f:
                            raw_targets = [ln.strip() for ln in _f if ln.strip()]
                    except OSError as exc:
                        print(f"error: cannot read file: {exc}")
                        print("")
                        continue
                else:
                    # Inline indicators — split on commas and/or whitespace
                    raw_targets = [t for t in re.split(r"[,\s]+", " ".join(parts[1:])) if t]
            else:
                print("Enter indicators (one per line). Blank line when done:")
                raw_targets = []
                while True:
                    try:
                        _line = input("  ").strip()
                    except (EOFError, KeyboardInterrupt):
                        print("")
                        break
                    if not _line:
                        break
                    raw_targets.append(_line)

            if not raw_targets:
                print("no targets provided")
                print("")
                continue

            seen: set[str] = set()
            bulk_targets: list[str] = []
            for _t in raw_targets:
                _t = refang(_t)
                if _t not in seen:
                    seen.add(_t)
                    bulk_targets.append(_t)

            print(f"running bulk triage for {len(bulk_targets)} indicator(s)...")

            def _bulk_progress(done: int, total: int) -> None:
                sys.stderr.write(f"\r  [{done}/{total}] processing...")
                sys.stderr.flush()

            from stealthops.bulk import bulk_query as _bulk_query, write_csv as _write_csv
            from pathlib import Path as _Path

            try:
                _bulk_rows = _bulk_query(
                    bulk_targets,
                    query_engine,
                    enrichment_manager,
                    enrich_selection=enrich_selection,
                    force_refresh=False,
                    on_progress=_bulk_progress,
                )
            except KeyboardInterrupt:
                _print_interrupted()
                continue

            sys.stderr.write("\r" + " " * 40 + "\r")
            sys.stderr.flush()

            _downloads = _Path.home() / "Downloads"
            _downloads.mkdir(exist_ok=True)
            _ts = _time_module.strftime("%Y%m%d-%H%M%S")
            _csv_path = _downloads / f"stealthops-bulk-{_ts}.csv"
            _write_csv(_bulk_rows, _csv_path)
            print(f"saved: {_c(use_color, str(_csv_path), '92')}")
            print("")
            continue

        shorthand_target = refang(raw)
        if shorthand_target != raw:
            print(f"→ Refanged: {shorthand_target}")
        if shorthand_target:
            _cache_hit = _cache_module.get(shorthand_target, _core_scope())
            if _cache_hit is not None:
                _cached_data = _show_cached(shorthand_target, _cache_hit)
                last_target = shorthand_target
                session_history.pop(shorthand_target, None)
                session_history[shorthand_target] = _cached_data
                _capture(shorthand_target, _cached_data)
                if len(session_history) > 50:
                    del session_history[next(iter(session_history))]
                print("")
                continue
            try:
                rc, _result = _run_query(shorthand_target)
            except KeyboardInterrupt:
                _print_interrupted()
                continue
            if rc == 0 and _result:
                last_target = shorthand_target
                _store_result(shorthand_target, _result)
                session_history.pop(shorthand_target, None)
                session_history[shorthand_target] = _result
                _capture(shorthand_target, _result)
                if len(session_history) > 50:
                    del session_history[next(iter(session_history))]
            elif rc == 0:
                last_target = shorthand_target
            print("")
            continue

        print("unknown command. type 'help'")
        print("")


PIVOT_USAGE = {
    "reverse": "usage: reverse <ns|mx|whois> <value> [value2 ...] [since=YYYY-MM-DD] [first=YYYY-MM-DD]",
    "record": "usage: record <txt|ns|mx> <value> [since=YYYY-MM-DD]   (quote TXT values with spaces)",
    "ct": "usage: ct <domain> [expired]",
    "shodan": ("usage: shodan history <ip> | shodan search <query> [page=N] | shodan count <query>\n"
               "       shodan scan <ip|domain> [wait] [cdn] | shodan scan status <id>"),
    "censys": ("usage: censys history <ip> [days=N] [pages=N] | censys search <query> [size=N] | "
               "censys count <query> [by=<field>] [n=N]"),
    "fp": ("usage: fp <favicon|html|title|headers|dom|jarm|cert|serial> <value> [count] [page=N]\n"
           "       fp <favicon|html|title> file=<sha256>   (hash computed from an evidence-store file)"),
    "urlscan": "usage: urlscan search <query> [distinct=domain|apex|ip] | urlscan result <uuid>",
    "case": ("usage: case open <name> [description] | case close | case list | case [show] [name] [tier=..] "
             "[type=..] [nonoise]\n       case tag <value> <pivot|detect|review|context> [note] | "
             "case add <value ...> [tier=..] [note=..]"),
    "export": "usage: export [json|csv] [tier=pivot,detect] [noise] [raw] [case=<name>]",
    "baseline": "usage: baseline <name-pattern> [asn=N] [n=20] [observed=0.4] [since=YYYY-MM-DD] [max=N]",
}


def _split_options(tokens: list[str], allowed: set[str]) -> tuple[list[str], dict[str, str]]:
    words: list[str] = []
    opts: dict[str, str] = {}
    for token in tokens:
        key, sep, value = token.partition("=")
        if sep and key.lower() in allowed and value:
            opts[key.lower()] = value
        else:
            words.append(token)
    return words, opts


def tor_change_text(change: dict) -> str:
    """One or two lines for `tor new` / `tor new all`: old exit -> new exit, or why it failed."""
    scope = change.get("scope") or "this process"
    if not change.get("ok"):
        return f"[privacy] no new circuit ({scope}): {change.get('error') or 'Tor unavailable'}; nothing sent outside Tor"
    old = change.get("old_exit") or "unknown"
    new = change.get("new_exit") or "unknown"
    line = f"[privacy] Tor exit {old} -> {new}  ({scope})"
    if not change.get("changed") and change.get("old_exit"):
        line += "\n[privacy] same exit by chance (busy exits are picked often): run it again"
    return line


SHODAN_SCAN_USAGE = ("usage: shodan scan <ip|domain> [wait] [cdn]   (asks first; 1 scan credit per IP)\n"
                     "       shodan scan status <scan id>")


def parse_shodan_scan(parts: list[str], last_target: str = "") -> dict | str | None:
    """`shodan|sh scan ...` -> {"action": "submit", target, wait, include_cdn} | {"action": "status",
    scan_id} | usage string; None when the line isn't a scan command."""
    if len(parts) < 2 or parts[0].lower() not in ("shodan", "sh") or parts[1].lower() != "scan":
        return None
    rest = parts[2:]
    if rest and rest[0].lower() == "status":
        return {"action": "status", "scan_id": rest[1]} if len(rest) == 2 else SHODAN_SCAN_USAGE
    flags = {w.lower() for w in rest if w.lower() in ("wait", "cdn")}
    words = [w for w in rest if w.lower() not in ("wait", "cdn")]
    if len(words) > 1:
        return SHODAN_SCAN_USAGE
    target = refang(words[0]) if words else last_target
    if not target:
        return SHODAN_SCAN_USAGE
    return {"action": "submit", "target": target, "wait": "wait" in flags, "include_cdn": "cdn" in flags}


def shodan_scan_prompt_text(plan: dict) -> str:
    """The consent text shown before a scan is submitted (from a dry-run result)."""
    info = plan.get("plan") or {}
    ips = info.get("ips") or []
    left = info.get("scan_credits_left")
    budget_left = info.get("budget_remaining")
    lines = [f"Shodan on-demand scan of {len(ips)} IP(s): {', '.join(ips)}"]
    for item in info.get("skipped") or []:
        lines.append(f"  skipped {item.get('ip')}: {item.get('reason')}")
    lines.append(f"  cost: {info.get('credits_needed')} scan credit(s); account has "
                 f"{left if left is not None else 'unknown'} left"
                 + (f"; StealthOps budget {budget_left} left this month" if budget_left is not None else ""))
    lines.append("  Shodan's scanners (not this machine) contact the target, and the results go into")
    lines.append("  Shodan's public index. An out-of-schedule probe can tell a careful operator someone is looking.")
    return "\n".join(lines)


def shodan_account_line(accounts: list[dict]) -> str | None:
    """One line per Shodan key for the providers command: plan, query and scan credits left."""
    parts = []
    for a in accounts:
        if a.get("error"):
            parts.append(f"key {a.get('index')}: {a['error']}")
        else:
            parts.append(f"key {a.get('index')}: plan {a.get('plan') or '?'}, query credits {a.get('query_credits')}, "
                         f"scan credits {a.get('scan_credits')}")
    return ("  Shodan account: " + "; ".join(parts)) if parts else None


def parse_pivot_command(parts: list[str], last_target: str = "") -> tuple[str, dict] | str | None:
    """Map a console line to (service method, kwargs) for the pivot commands; a str is a usage
    or error message; None means "not a pivot command" (e.g. `shodan <ip>` = provider lookup)."""
    if not parts:
        return None
    cmd = parts[0].lower()
    sub = parts[1].lower() if len(parts) > 1 else ""
    if cmd in ("shodan", "sh") and sub in ("history", "search", "count"):
        cmd = "shodan"
    elif cmd in ("censys", "cs") and sub in ("history", "search", "count"):
        cmd = "censys"
    elif cmd in ("urlscan", "us") and sub in ("search", "result"):
        cmd = "urlscan"
    elif cmd in ("case", "cases", "export", "baseline"):
        return _parse_case_command(cmd, parts)
    elif cmd in ("fp", "fingerprint"):
        return _parse_fingerprint(parts)
    elif cmd not in ("reverse", "record", "ct"):
        return None
    if cmd == "reverse":
        words, opts = _split_options(parts[2:], {"since", "first", "max"})
        if sub not in ("ns", "mx", "whois") or not words:
            return PIVOT_USAGE["reverse"]
        values = [refang(w) for w in words]
        kwargs: dict = {"kind": sub, "query": values if len(values) > 1 else values[0]}
        if opts.get("since"):
            kwargs["seen_after"] = opts["since"]
        if opts.get("first"):
            kwargs["first_seen_after"] = opts["first"]
        if opts.get("max", "").isdigit():
            kwargs["max_results"] = int(opts["max"])
        return "reverse_lookup", kwargs
    if cmd == "record":
        words, opts = _split_options(parts[2:], {"since"})
        if sub not in ("txt", "ns", "mx") or not words:
            return PIVOT_USAGE["record"]
        value = " ".join(words) if sub == "txt" else refang(words[0])
        kwargs = {"rtype": sub, "value": value}
        if opts.get("since"):
            kwargs["seen_after"] = opts["since"]
        return "record_search", kwargs
    if cmd == "ct":
        words = [w for w in parts[1:] if w.lower() != "expired"]
        domain = refang(words[0]) if words else last_target
        if not domain:
            return PIVOT_USAGE["ct"]
        return "ct_search", {"domain": domain, "include_expired": any(w.lower() == "expired" for w in parts[1:])}
    if cmd == "censys":
        words, opts = _split_options(parts[2:], {"days", "pages", "size", "by", "n"})
        if sub == "history":
            ip = refang(words[0]) if words else last_target
            if not ip:
                return PIVOT_USAGE["censys"]
            kwargs = {"ip": ip}
            if opts.get("days", "").isdigit():
                kwargs["days"] = int(opts["days"])
            if opts.get("pages", "").isdigit():
                kwargs["max_pages"] = int(opts["pages"])
            return "censys_history", kwargs
        if not words:
            return PIVOT_USAGE["censys"]
        kwargs = {"query": " ".join(words)}
        if sub == "count":
            if opts.get("by"):
                kwargs["by"] = opts["by"]
                if opts.get("n", "").isdigit():
                    kwargs["buckets"] = int(opts["n"])
            else:
                kwargs["count_only"] = True
        elif opts.get("size", "").isdigit():
            kwargs["page_size"] = int(opts["size"])
        return "censys_search", kwargs
    if cmd == "shodan":
        words, opts = _split_options(parts[2:], {"page"})
        if sub == "history":
            ip = refang(words[0]) if words else last_target
            return ("shodan_history", {"ip": ip}) if ip else PIVOT_USAGE["shodan"]
        if not words:
            return PIVOT_USAGE["shodan"]
        kwargs = {"query": " ".join(words), "count_only": sub == "count"}
        if opts.get("page", "").isdigit():
            kwargs["page"] = int(opts["page"])
        return "shodan_search", kwargs
    words, opts = _split_options(parts[2:], {"distinct"})
    if not words:
        return PIVOT_USAGE["urlscan"]
    if sub == "result":
        return "urlscan_result", {"uuid": words[0]}
    kwargs = {"query": " ".join(words)}
    if opts.get("distinct"):
        kwargs["distinct"] = opts["distinct"]
    return "urlscan_search", kwargs


FP_KINDS = {"favicon": "favicon", "html": "html_hash", "html_hash": "html_hash", "title": "title_hash",
            "title_hash": "title_hash", "headers": "headers_hash", "headers_hash": "headers_hash",
            "dom": "dom_hash", "dom_hash": "dom_hash", "jarm": "jarm", "cert": "cert_sha256",
            "cert_sha256": "cert_sha256", "serial": "cert_serial", "cert_serial": "cert_serial"}


def _parse_fingerprint(parts: list[str]) -> tuple[str, dict] | str:
    """fp <kind> <value> [count] [page=N]  |  fp <kind> file=<sha256>  -> fingerprint_search."""
    kind = FP_KINDS.get(parts[1].lower()) if len(parts) > 1 else None
    words, opts = _split_options(parts[2:], {"page", "file"})
    count_only = any(w.lower() == "count" for w in words)
    words = [w for w in words if w.lower() != "count"]
    if not kind or not (words or opts.get("file")) or (words and opts.get("file")):
        return PIVOT_USAGE["fp"]
    kwargs: dict = {"kind": kind, "count_only": count_only}
    if opts.get("file"):
        kwargs["evidence_sha256"] = opts["file"].lower()
    else:
        kwargs["value"] = " ".join(words)
    if opts.get("page", "").isdigit():
        kwargs["page"] = int(opts["page"])
    return "fingerprint_search", kwargs


_OFFSET_METHODS = {"reverse_lookup", "record_search", "ct_search", "urlscan_result", "case_show"}


CASE_TIERS = ("pivot", "detect", "review", "context")


def _parse_case_command(cmd: str, parts: list[str]) -> tuple[str, dict] | str:
    sub = parts[1].lower() if len(parts) > 1 else ""
    if cmd == "cases" or (cmd == "case" and sub == "list"):
        return "case_list", {}
    if cmd == "export":
        words, opts = _split_options(parts[1:], {"tier", "case"})
        kwargs: dict = {"format": "csv" if any(w.lower() == "csv" for w in words) else "json",
                        "include_noise": any(w.lower() == "noise" for w in words),
                        "defang": not any(w.lower() == "raw" for w in words)}
        if opts.get("tier"):
            kwargs["tiers"] = [t.strip().lower() for t in opts["tier"].split(",") if t.strip()]
        if opts.get("case"):
            kwargs["name"] = opts["case"]
        unknown = [w for w in words if w.lower() not in ("csv", "json", "noise", "raw")]
        return PIVOT_USAGE["export"] if unknown else ("export", kwargs)
    if cmd == "baseline":
        words, opts = _split_options(parts[1:], {"asn", "n", "observed", "since", "max", "basis"})
        if len(words) != 1:
            return PIVOT_USAGE["baseline"]
        kwargs = {"name_pattern": words[0]}
        if opts.get("asn"):
            kwargs["asn"] = opts["asn"].upper().removeprefix("AS")
        for key, arg in (("n", "n"), ("max", "max_queries")):
            if opts.get(key, "").isdigit():
                kwargs[arg] = int(opts[key])
        if opts.get("observed"):
            kwargs["observed"] = opts["observed"]
        if opts.get("since"):
            kwargs["seen_after"] = opts["since"]
        if opts.get("basis"):
            kwargs["observed_basis"] = opts["basis"]
        return "baseline_check", kwargs
    # case ...
    if sub in ("", "show"):
        words, opts = _split_options(parts[2:], {"tier", "type"})
        kwargs = {"include_noise": not any(w.lower() == "nonoise" for w in words)}
        names = [w for w in words if w.lower() != "nonoise"]
        if names:
            kwargs["name"] = " ".join(names)
        if opts.get("tier"):
            kwargs["tiers"] = [t.strip().lower() for t in opts["tier"].split(",") if t.strip()]
        if opts.get("type"):
            kwargs["type"] = opts["type"].lower()
        return "case_show", kwargs
    if sub == "open":
        if len(parts) < 3:
            return PIVOT_USAGE["case"]
        return "case_open", {"name": parts[2], "description": " ".join(parts[3:]) or None}
    if sub == "close":
        return "case_close", {}
    if sub == "tag":
        if len(parts) < 4 or parts[3].lower() not in CASE_TIERS:
            return PIVOT_USAGE["case"]
        return "case_tag", {"value": refang(parts[2]), "tier": parts[3].lower(), "note": " ".join(parts[4:]) or None}
    if sub == "add":
        words, opts = _split_options(parts[2:], {"tier", "note"})
        if not words:
            return PIVOT_USAGE["case"]
        kwargs = {"values": [refang(w) for w in " ".join(words).replace(",", " ").split()]}
        if opts.get("tier"):
            kwargs["tier"] = opts["tier"].lower()
        if opts.get("note"):
            kwargs["note"] = opts["note"]
        return "case_add", kwargs
    return PIVOT_USAGE["case"]


def next_page(last: dict) -> tuple[str, dict] | None:
    """(method, kwargs) for the next page of the last pivot result, or None."""
    result = last.get("result") or {}
    kwargs = dict(last.get("kwargs") or {})
    method = last.get("method")
    if result.get("next_offset") is not None and method in _OFFSET_METHODS:
        kwargs["offset"] = result["next_offset"]
        return method, kwargs
    if result.get("next_cursor") and method in ("urlscan_search", "censys_search"):
        kwargs["cursor"] = result["next_cursor"]
        return method, kwargs
    if result.get("next_page") and method in ("shodan_search", "fingerprint_search"):
        kwargs["page"] = result["next_page"]
        return method, kwargs
    return None


def _maybe_prompt_install_tor(tor_engine: TorEngine) -> bool:
    if not interactive_stdio():
        return False
    try:
        answer = input("Tor is unavailable. Install managed Tor now? [Y/n]: ").strip().lower()
    except EOFError:
        return False
    if answer in ("", "y", "yes"):
        print("[privacy] starting managed Tor install/update")
        message = tor_engine.manage_tor_runtime(force_update=True)
        print(f"[privacy] tor_runtime={message}")
        return tor_engine.ensure_tor()
    return False
