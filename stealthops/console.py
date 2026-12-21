"""Interactive console REPL for StealthOps."""

from __future__ import annotations

import argparse
import collections
import os
import shlex
import subprocess
import sys
import threading
import time
from typing import Any

from stealthops.winconsole import read_line
from stealthops.core_ops import (
    DEFAULT_ROUTE_MODE,
    default_block_non_tor,
    QueryConfig,
    StealthQueryEngine,
    internet_available,
    normalize_route_mode,
)
from stealthops.enrichment import EnrichmentManager
from stealthops.formatter import color_enabled, interactive_stdio
from stealthops import cache as _cache_module
from stealthops.runner import _cache_note, execute_query, gather_enrichment
from stealthops.tor_engine import TorEngine
from stealthops.console_cmds import (
    SessionCommandsMixin,
    KeyCommandsMixin,
    RoutingCommandsMixin,
    LookupCommandsMixin,
    PivotCommandsMixin,
    OutputCommandsMixin,
)
from stealthops.console_ui import (  # noqa: F401  (re-exported: tests and callers import from console)
    _READLINE,
    render_console_banner,
    ROUTE_COLORS,
    tor_fallback_status,
    console_prompt,
    render_status_lines,
    target_contact_status,
)
from stealthops.console_parse import (  # noqa: F401  (re-exported: tests and callers import from console)
    _Exit,
    _HANDLED,
    _OFFSET_METHODS,
    _parse_case_command,
    _parse_fingerprint,
    _split_options,
    CASE_TIERS,
    FP_KINDS,
    next_page,
    parse_pivot_command,
    parse_shodan_scan,
    PIVOT_USAGE,
    shodan_account_line,
    shodan_scan_prompt_text,
    SHODAN_SCAN_USAGE,
    tor_change_text,
)


def run_web_background(
    args: argparse.Namespace,
    host_override: str | None = None,
    port_override: int | None = None,
) -> subprocess.Popen:
    host = host_override or args.host
    port = str(port_override or args.port)
    tor_update = args.tor_update

    _main_py = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "main.py")
    web_args = ["--web", "--host", host, "--port", port, "--tor-update", tor_update]
    if getattr(args, "allow_remote_personal", False):
        web_args.append("--allow-remote-personal")
    if getattr(sys, "frozen", False):
        cmd = [sys.executable, *web_args]
    elif os.path.isfile(_main_py):
        cmd = [sys.executable, _main_py, *web_args]           # source checkout
    else:
        cmd = [sys.executable, "-m", "stealthops", *web_args]  # pip / pipx install: no main.py

    if args.tor_update_manifest:
        cmd.extend(["--tor-update-manifest", args.tor_update_manifest])
    if args.prefer_system_tor:
        cmd.append("--prefer-system-tor")
    if getattr(args, "mode", None):
        cmd.extend(["--mode", args.mode])

    proc = subprocess.Popen(
        cmd,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.PIPE,
    )
    # Keep only the last few stderr lines in memory (never on disk: request lines can name
    # targets), so a server that dies at startup can say why.
    proc.stderr_tail = collections.deque(maxlen=8)  # type: ignore[attr-defined]

    def _drain() -> None:
        for raw in iter(proc.stderr.readline, b""):
            proc.stderr_tail.append(raw.decode("utf-8", "replace").rstrip())  # type: ignore[attr-defined]

    threading.Thread(target=_drain, daemon=True, name="web-stderr").start()
    return proc


def web_start_failure(proc: subprocess.Popen, wait: float = 2.0) -> str | None:
    """None while the background web server is still up after `wait` seconds, else a short reason."""
    deadline = time.monotonic() + wait
    while time.monotonic() < deadline:
        if proc.poll() is not None:
            time.sleep(0.1)  # let the drain thread pick up the last lines
            tail = [line for line in getattr(proc, "stderr_tail", []) if line.strip()]
            return f"exit code {proc.returncode}" + (f": {tail[-1]}" if tail else "")
        time.sleep(0.1)
    return None


class ConsoleSession(
    SessionCommandsMixin,
    KeyCommandsMixin,
    RoutingCommandsMixin,
    LookupCommandsMixin,
    PivotCommandsMixin,
    OutputCommandsMixin,
):
    """One interactive console session.  State that the old run_console closure shared between its
    helpers and command branches lives on self; each command is a _cmd_* handler that returns None
    (not mine: try the next), _HANDLED, or _Exit(code).  Handlers run in the order of the old
    if-chain, so precedence is unchanged."""

    # Exact command words -> handler (checked first); the pattern handlers below then run in order
    # (shodan scan, pivots, provider aliases, and finally the line as a query target).
    _EXACT_COMMANDS: dict[str, str] = {
        'exit': '_cmd_exit',
        'quit': '_cmd_exit',
        'help': '_cmd_help',
        'version': '_cmd_version',
        'update': '_cmd_update',
        'keys': '_cmd_keys',
        'set-key': '_cmd_set_key',
        'delete-key': '_cmd_delete_key',
        'last': '_cmd_last',
        'full': '_cmd_full',
        'providers': '_cmd_providers',
        'quota': '_cmd_providers',
        'enrich': '_cmd_enrich',
        'all': '_cmd_all',
        'clear': '_cmd_clear',
        'mcp': '_cmd_mcp',
        'web': '_cmd_web',
        'banner': '_cmd_banner',
        'status': '_cmd_status',
        'vtrel': '_cmd_vtrel',
        'vtdl': '_cmd_vtrel',
        'vtfile': '_cmd_vtrel',
        'm365': '_cmd_m365',
        'query': '_cmd_query',
        'mode': '_cmd_mode',
        'tor': '_cmd_tor',
        'passive': '_cmd_passive',
        'block': '_cmd_block',
        'json': '_cmd_json',
        'headers': '_cmd_headers',
        'reload': '_cmd_reload',
        'report': '_cmd_report',
        'bulk': '_cmd_bulk',
    }
    _PATTERN_HANDLERS: tuple[str, ...] = (
        '_cmd_shodan_scan',
        '_cmd_pivot',
        '_cmd_provider_shortcut',
        '_cmd_target_query',
    )

    def __init__(self, args: argparse.Namespace, tor_engine: TorEngine) -> None:
        self.args = args
        self.tor_engine = tor_engine

    def run(self) -> int:
        self.route_mode = normalize_route_mode(self.args.mode, DEFAULT_ROUTE_MODE) or DEFAULT_ROUTE_MODE
        self.emit_json = bool(self.args.json)
        self.block_non_tor = default_block_non_tor(self.route_mode, getattr(self.args, "block_non_tor", None))
        self.block_before_strict = bool(getattr(self.args, "block_non_tor", None))  # restored when leaving strict
        self.include_headers = bool(self.args.headers)
        self.enrich_selection = str(self.args.enrich or "off")
        self.use_color = color_enabled(self.args.no_color)

        # The console never waits for Tor (v1.1.36): the daily update check, a first-time
        # download (managed runtime, SHA-256 verified) and starting Tor all run on a
        # background thread.  The banner shows what Tor is doing ("Downloading Tor (40%)",
        # "Starting", "Socks Proxy ..."), and a notice at the prompt says when it's ready.
        # Steps that need Tor (headers; DNS/RDAP in strict) wait for the warm-up.
        self.tor_ok = False
        _warm_feeds()
        if self.route_mode != "public" or self.args.install_tor:
            self.tor_engine.warm_up_async(install_missing=True, force_update=bool(self.args.install_tor))

        self.query_engine = StealthQueryEngine(
            self.tor_engine,
            QueryConfig(block_non_tor=self.block_non_tor, route_mode=self.route_mode),
        )
        self.enrichment_manager = EnrichmentManager()

        os.system("cls" if os.name == "nt" else "clear")
        print(render_console_banner(self.query_engine, self.tor_engine, self.tor_ok, self.emit_json, self.use_color, headers=self.include_headers, enrichment=self.enrichment_manager))
        print("")
        print("Type 'help' for commands.")
        print("")
        self.web_process: subprocess.Popen | None = None
        self.last_target: str = ""
        self.session_history: dict[str, dict] = {}  # target -> result data, most recent last
        self.last_pivot: dict = {}  # last service-backed command: {"method", "kwargs", "result"} for `more`
        self._svc_holder: list = []  # one StealthService per session: it holds the open case

        # Background HTTP headers: when headers go through Tor, the report prints
        # immediately and headers are fetched on a worker thread.  When they land
        # they are merged into session history + cache and a notice is printed
        # (right away if idle at the prompt, otherwise before the next prompt).
        self.bg_lock = threading.Lock()
        self.bg_pending: set[str] = set()
        self.bg_notices: list[str] = []
        self.at_prompt = False

        self.tor_engine.on_ready = self._on_tor_ready

        while True:
            with self.bg_lock:
                pending_notices = list(self.bg_notices)
                self.bg_notices.clear()
            for pending_notice in pending_notices:
                print(pending_notice)
            if pending_notices:
                print("")
            try:
                with self.bg_lock:
                    self.at_prompt = True
                raw_in = read_line(self._prompt())
            except EOFError:
                self.shutdown_web()
                print("")
                return 0
            except KeyboardInterrupt:
                print("")
                continue
            finally:
                with self.bg_lock:
                    self.at_prompt = False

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
                    self.enrichment_manager.reload_keys()
                except ImportError:
                    pass

            try:
                parts = shlex.split(raw)
            except ValueError as exc:
                print(f"error: {exc}")
                continue

            cmd = parts[0].lower()

            handler = self._EXACT_COMMANDS.get(cmd)
            for name in ((handler,) if handler else ()) + self._PATTERN_HANDLERS:
                outcome = getattr(self, name)(raw, parts, cmd)
                if outcome is None:
                    continue  # not this command: try the next pattern handler
                if isinstance(outcome, _Exit):
                    return outcome.code
                break


    def _service(self):  # noqa: ANN202
        if not self._svc_holder:
            from stealthops.service import StealthService
            self._svc_holder.append(StealthService(tor_engine=self.tor_engine, route_mode=self.query_engine.config.route_mode,
                                              manager=self.enrichment_manager, load_keystore=False,
                                              allow_scans=True,  # the console asks before each scan
                                              max_result_bytes=None))  # no LLM-sized shrinking
        self._svc_holder[0].route_mode = self.query_engine.config.route_mode
        self._svc_holder[0].passive_only = bool(self.query_engine.config.passive_only)
        return self._svc_holder[0]


    def _capture(self, target_value: str, data: dict) -> None:
        """Add a lookup result to the open case (no-op without one)."""
        if not self._svc_holder or not self._svc_holder[0].active_case:
            return
        try:
            added = self._svc_holder[0].case_capture(target_value, data)
        except Exception as exc:  # the case store never breaks a query
            print(f"[case] not recorded: {type(exc).__name__}: {exc}")
            return
        if added:
            print(f"[case {self._svc_holder[0].active_case}] +{added} entities")


    def _prompt(self) -> str:
        return console_prompt(self.query_engine.config.route_mode, self.query_engine.config.passive_only,
                              self._svc_holder[0].active_case if self._svc_holder else None, self.use_color,
                              _READLINE and os.name != "nt")


    def _post_notice(self, notice: str) -> None:
        """Print now if idle at the prompt, else before the next prompt."""
        with self.bg_lock:
            if self.at_prompt:
                sys.stdout.write(f"\n{notice}\n{self._prompt()}")
                sys.stdout.flush()
            else:
                self.bg_notices.append(notice)


    def _on_tor_ready(self, ok: bool, message: str) -> None:
        if self.query_engine.config.route_mode == "public":
            return
        self._post_notice(f"[privacy] Tor {'ready' if ok else 'unavailable'}: {message}")


    def _core_scope(self) -> str:
        # Passive-only results have no live DNS/headers: never let them stand in
        # for (or be replaced by) a full result in the cache.
        return "full-passive" if self.query_engine.config.passive_only else "full"


    def _headers_in_background(self) -> bool:
        return self.include_headers and self.query_engine.uses_tor("target") and not self.query_engine.config.passive_only


    def _start_bg_headers(self, target_value: str, result_data: dict) -> None:
        result_data["headers"] = {"url": target_value, "pending": True, "tor_routed": True}
        with self.bg_lock:
            if target_value in self.bg_pending:
                return
            self.bg_pending.add(target_value)

        def work() -> None:
            try:
                fetched = self.query_engine.header_inspect(target_value)
            except Exception as exc:  # pragma: no cover - network dependent
                fetched = {"url": target_value, "header_error": str(exc), "tor_routed": True}
            with self.bg_lock:
                self.bg_pending.discard(target_value)
                stored = self.session_history.get(target_value)
                if stored is not None:
                    stored["headers"] = fetched
                hit = _cache_module.get(target_value, self._core_scope())
                if hit is not None:
                    cached_payload = dict(hit[0])
                    cached_payload["headers"] = fetched
                    _cache_module.put(target_value, self._core_scope(), cached_payload)
                state = "error" if fetched.get("header_error") else f"HTTP {fetched.get('status_code', '-')}"
                notice = f"[headers] {target_value}: ready via Tor ({state}) - type 'headers' to view"
            self._post_notice(notice)

        threading.Thread(target=work, daemon=True).start()


    def _run_query(self, target_value: str, fresh: bool = False) -> tuple[int, dict | None]:
        """execute_query, deferring Tor-routed headers to the background.  Enrichment comes
        from the per-provider cache (fresh=True refreshes it); the core result is stored
        under the console's own scope by _store_result."""
        self.last_pivot.pop("shown_last", None)   # `full` now means this query
        background = self._headers_in_background()
        rc, result_data = execute_query(
            self.query_engine, target_value, self.emit_json,
            use_color=self.use_color, include_headers=self.include_headers and not background,
            enrichment_manager=self.enrichment_manager, enrichment_selection=self.enrich_selection,
            headers_pending=background, cache_enrichment=True, fresh=fresh,
        )
        if rc == 0 and result_data and background:
            self._start_bg_headers(target_value, result_data)
        return rc, result_data


    def _store_result(self, target_value: str, result_data: dict) -> None:
        """Console core cache: the result without enrichment (that lives in the per-provider
        cache, which never keeps errors, and follows the current 'enrich' setting)."""
        _cache_module.put(target_value, self._core_scope(), {k: v for k, v in result_data.items() if k != "enrichment"})


    def _show_cached(self, target_value: str, hit: tuple) -> dict:
        """Print a cached core result with enrichment for the current selection; returns it."""
        cached_data, cached_ts = dict(hit[0]), hit[1]
        cached_data.pop("enrichment", None)
        cached_data = self._refresh_cached_headers(target_value, cached_data)
        enrichment, provider_ages = gather_enrichment(self.enrichment_manager, target_value, self.enrich_selection,
                                                      bool(self.query_engine.config.passive_only))
        if enrichment is not None:
            cached_data["enrichment"] = enrichment
            if not self.emit_json:
                enrichment["_use_color"] = bool(self.use_color)
        if self.emit_json:
            import json as _json
            print(_json.dumps(cached_data, indent=2))
        else:
            from stealthops.formatter import format_cli_report, colorize_report
            print(colorize_report(format_cli_report(cached_data), self.use_color))
        print(_cache_note(cached_ts, provider_ages, hint="type 'reload' to refresh"))
        return cached_data


    def _refresh_cached_headers(self, target_value: str, cached_data: dict) -> dict:
        """Cached result without headers while headers are on: fetch them."""
        if not (self.include_headers and cached_data.get("headers", {}).get("skipped")):
            return cached_data
        cached_data = dict(cached_data)
        if self._headers_in_background():
            self._start_bg_headers(target_value, cached_data)
        else:
            cached_data["headers"] = self.query_engine.header_inspect(target_value)
            _cache_module.put(target_value, self._core_scope(), cached_data)
        return cached_data


    def _ensure_tor_for_mode(self) -> bool:
        """Never blocks: True if Tor is verified now, else make sure a warm-up
        (download/start) is running in the background and return False."""
        if self.query_engine.config.route_mode == "public":
            return False
        if self.tor_engine.is_verified():
            return True
        self.tor_engine.warm_up_async(install_missing=True)
        return False


    def _tor_note(self) -> str:
        if self.tor_engine.is_verified():
            return "Tor available"
        if self.tor_engine.is_warming():
            return f"Tor {self.tor_engine.status_text().rstrip('.').lower()} - fetches wait for it"
        return f"Tor unavailable ({self.tor_engine.last_error or self.tor_engine.status_text()}) - 'tor status' / 'tor install'"


    def _print_interrupted(self) -> None:
        sys.stderr.write("\r" + " " * 40 + "\r")
        sys.stderr.flush()
        print("\ninterrupted")
        print("")


    def shutdown_web(self) -> None:
        if not self.web_process:
            return
        try:
            if self.web_process.poll() is None:
                self.web_process.terminate()
                self.web_process.wait(timeout=2.0)
        except Exception:
            try:
                if self.web_process.poll() is None:
                    self.web_process.kill()
            except Exception:
                pass
        self.web_process = None


    def _cmd_web(self, raw: str, parts: list[str], cmd: str) -> Any:
        host = self.args.host
        port = self.args.port
        if len(parts) >= 2:
            host = parts[1]
        if len(parts) >= 3:
            try:
                port = int(parts[2])
            except ValueError:
                print("usage: web [host] [port]")
                print("")
                return _HANDLED
        if len(parts) > 3:
            print("usage: web [host] [port]")
            print("")
            return _HANDLED
        if self.web_process and self.web_process.poll() is None:
            print("web server already running in background")
            print("")
            return _HANDLED
        from stealthops.web_security import remote_personal_refusal
        refusal = remote_personal_refusal(host, bool(getattr(self.args, "allow_remote_personal", False)))
        if refusal:
            print(f"[web] {refusal}")
            print("")
            return _HANDLED
        if not internet_available(timeout=1.0):
            print("[notice] internet connectivity check failed; web UI will start but queries may fail until connectivity returns")
        print(f"Starting web server in background on {host}:{port}")
        print("")
        self.web_process = run_web_background(self.args, host_override=host, port_override=port)
        failure = web_start_failure(self.web_process)
        if failure:
            print(f"[web] the web server stopped at startup ({failure})")
            print(f"      run it in the foreground to see the full error:  stealthops --web --port {port}")
            print("")
            self.web_process = None
            return _HANDLED
        print(f"[web] pid={self.web_process.pid} url=http://{host}:{port}")
        print("")
        return _HANDLED


def _warm_feeds() -> None:
    """Reference lists (cloud ranges, Tor relays, SSLBL, Feodo, DROP) load/refresh in the background."""
    try:
        from stealthops import feeds
        feeds.warm_up()
    except Exception:
        pass


def run_console(args: argparse.Namespace, tor_engine: TorEngine) -> int:
    return ConsoleSession(args, tor_engine).run()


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
