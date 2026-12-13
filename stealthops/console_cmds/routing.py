"""Console commands: route mode, Tor, passive-only, block, header fetches.

Mixed into console.ConsoleSession; handlers take (raw, parts, cmd) and return None
(not this command), _HANDLED or _Exit(code)."""

from __future__ import annotations

from typing import Any

from stealthops.console_parse import _HANDLED, tor_change_text
from stealthops.console_ui import render_status_lines
from stealthops.core_ops import normalize_route_mode, ROUTE_MODE_SUMMARY
from stealthops.utils import refang


class RoutingCommandsMixin:
    def _cmd_mode(self, raw: str, parts: list[str], cmd: str) -> Any:
        new_mode = normalize_route_mode(parts[1]) if len(parts) == 2 else None
        if new_mode is None:
            print("usage: mode <public|stealth|strict>")
            for name, summary in ROUTE_MODE_SUMMARY.items():
                print(f"  {name:<8} {summary}")
            print("")
            return _HANDLED
        if new_mode == "strict" and self.route_mode != "strict":
            # strict = nothing direct: block the fallback (`block off` re-allows it)
            self.block_before_strict = self.query_engine.config.block_non_tor
            self.query_engine.config.block_non_tor = True
        elif new_mode != "strict" and self.route_mode == "strict":
            self.query_engine.config.block_non_tor = self.block_before_strict
        self.route_mode = new_mode
        self.query_engine.config.route_mode = self.route_mode
        self.block_non_tor = self.query_engine.config.block_non_tor
        self.tor_ok = self._ensure_tor_for_mode()
        print(render_status_lines(self.query_engine, self.tor_engine, self.tor_ok, self.emit_json, self.use_color, headers=self.include_headers, enrichment=self.enrichment_manager))
        print("")
        return _HANDLED

    def _cmd_tor(self, raw: str, parts: list[str], cmd: str) -> Any:
        action = " ".join(p.lower() for p in parts[1:])
        if action not in {"install", "status", "new", "new all"}:
            print("usage: tor <install|status|new|new all>")
            print("")
            return _HANDLED
        if action in ("new", "new all"):
            if action == "new all":
                print("[privacy] NEWNYM: new circuits for every program using this Tor (can take ~10 s)")
            try:
                change = self.tor_engine.newnym() if action == "new all" else self.tor_engine.new_circuit()
            except KeyboardInterrupt:
                self._print_interrupted()
                return _HANDLED
            if change.get("ok"):
                self.tor_ok = True
            print(tor_change_text(change))
            print("")
            return _HANDLED
        if action == "install":
            if self.tor_engine.is_warming():
                print(f"[privacy] Tor is already busy: {self.tor_engine.status_text()}")
            else:
                self.tor_engine.warm_up_async(install_missing=True, force_update=True)
                print("[privacy] managed Tor install/update running in the background; a notice follows")
            print(render_status_lines(self.query_engine, self.tor_engine, self.tor_ok, self.emit_json, self.use_color, headers=self.include_headers, enrichment=self.enrichment_manager))
        else:
            if self.query_engine.config.route_mode != "public" and not self.tor_engine.is_warming() and (
                    self.tor_engine.has_tor_binary() or self.tor_engine.is_proxy_running()):
                self.tor_ok = self.tor_engine.ensure_tor()
            print(render_status_lines(self.query_engine, self.tor_engine, self.tor_ok, self.emit_json, self.use_color, headers=self.include_headers, enrichment=self.enrichment_manager))
            if self.tor_engine.last_update_message:
                print(f"[privacy] tor_runtime={self.tor_engine.last_update_message}")
            if self.tor_engine.last_error:
                print(f"[privacy] notice={self.tor_engine.last_error}")
        print("")
        return _HANDLED

    def _cmd_passive(self, raw: str, parts: list[str], cmd: str) -> Any:
        if len(parts) != 2 or parts[1].lower() not in {"on", "off"}:
            print("usage: passive <on|off>   (on = third-party sources only: no live DNS, PTR or headers)")
            print("")
            return _HANDLED
        self.query_engine.config.passive_only = parts[1].lower() == "on"
        print(render_status_lines(self.query_engine, self.tor_engine, self.tor_ok, self.emit_json, self.use_color, headers=self.include_headers, enrichment=self.enrichment_manager))
        print("")
        return _HANDLED

    def _cmd_block(self, raw: str, parts: list[str], cmd: str) -> Any:
        if len(parts) != 2 or parts[1].lower() not in {"on", "off"}:
            print("usage: block <on|off>")
            print("")
            return _HANDLED
        self.block_non_tor = parts[1].lower() == "on"
        self.query_engine.config.block_non_tor = self.block_non_tor
        print(render_status_lines(self.query_engine, self.tor_engine, self.tor_ok, self.emit_json, self.use_color, headers=self.include_headers, enrichment=self.enrichment_manager))
        print("")
        return _HANDLED

    def _cmd_headers(self, raw: str, parts: list[str], cmd: str) -> Any:
        arg = parts[1].lower() if len(parts) == 2 else ""
        if arg in {"on", "off"}:
            self.include_headers = arg == "on"
            if not self.include_headers:
                print("http headers: off")
            elif self.query_engine.config.passive_only:
                print("http headers: on, but passive mode skips them ('passive off' to fetch)")
            elif self.query_engine.config.route_mode == "public":
                print("http headers: on - fetched DIRECTLY in public mode (the target sees your IP)")
            else:
                self.tor_ok = self._ensure_tor_for_mode()
                print(f"http headers: on, via Tor in the background ({self._tor_note()})")
                if not self.tor_engine.is_verified() and not self.tor_engine.is_warming():
                    print("[privacy] headers are never sent direct in stealth/strict: they stay pending "
                          "until Tor works")
            if self.include_headers and self.last_target:
                print(f"        'headers' fetches them for {self.last_target} now")
            print("")
            return _HANDLED
        if len(parts) > 2:
            print("usage: headers <on|off>  |  headers [target]")
            print("")
            return _HANDLED
        show_target = refang(parts[1]) if len(parts) == 2 else self.last_target
        if not show_target:
            print("usage: headers <on|off>  |  headers [target]  (run a query first)")
            print("")
            return _HANDLED
        with self.bg_lock:
            is_pending = show_target in self.bg_pending
            stored_headers = dict((self.session_history.get(show_target) or {}).get("headers") or {})
        if is_pending:
            print(f"[headers] {show_target}: still fetching via Tor ({self._tor_note()}) - try again shortly")
        elif (not stored_headers or stored_headers.get("skipped")) and not self.include_headers:
            print(f"[headers] {show_target}: not fetched - 'headers on' enables them, then 'headers' fetches")
        elif not stored_headers or stored_headers.get("skipped"):
            # Headers are on but this target was queried before: fetch it now.
            entry = self.session_history.setdefault(show_target, {})
            if self.query_engine.config.passive_only:
                print(f"[headers] {show_target}: passive mode is on - no target contact ('passive off')")
            elif self._headers_in_background():
                self._ensure_tor_for_mode()
                self._start_bg_headers(show_target, entry)
                print(f"[headers] {show_target}: fetching via Tor in the background ({self._tor_note()})")
            else:
                entry["headers"] = self.query_engine.header_inspect(show_target)
                from stealthops.formatter import format_headers_section, colorize_report
                print(colorize_report("\n".join(format_headers_section(entry["headers"])), self.use_color))
        else:
            from stealthops.formatter import format_headers_section, colorize_report
            if self.emit_json:
                import json as _json
                print(_json.dumps(stored_headers, indent=2))
            else:
                print(colorize_report("\n".join(format_headers_section(stored_headers)), self.use_color))
        print("")
        return _HANDLED
