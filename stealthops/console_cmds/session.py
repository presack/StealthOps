"""Console commands: exit, help, version, update, clear, mcp setup, banner, status, json output.

Mixed into console.ConsoleSession; handlers take (raw, parts, cmd) and return None
(not this command), _HANDLED or _Exit(code)."""

from __future__ import annotations

import os
import sys
from typing import Any

from stealthops._version import __version__
from stealthops.console_parse import _Exit, _HANDLED
from stealthops.console_ui import render_console_banner, render_status_lines
from stealthops.formatter import _c


class SessionCommandsMixin:
    def _cmd_exit(self, raw: str, parts: list[str], cmd: str) -> Any:
        self.shutdown_web()
        return _Exit(0)

    def _cmd_help(self, raw: str, parts: list[str], cmd: str) -> Any:
        from stealthops import console_help
        for line in console_help.render(" ".join(parts[1:]), lambda text: _c(self.use_color, text, "1;96")):
            print(line)
        return _HANDLED

    def _cmd_version(self, raw: str, parts: list[str], cmd: str) -> Any:
        print(f"StealthOps {__version__}")
        print("")
        return _HANDLED

    def _cmd_update(self, raw: str, parts: list[str], cmd: str) -> Any:
        from stealthops.updater import do_update
        try:
            new_tag = do_update(self.use_color)
            if new_tag:
                try:
                    ans = input(f"  Restart now to use {new_tag}? [y/N] ").strip().lower()
                except (EOFError, KeyboardInterrupt):
                    ans = ""
                if ans == "y":
                    from stealthops.updater import restart
                    self.shutdown_web()
                    sys.stdout.flush()
                    return _Exit(restart())
        except KeyboardInterrupt:
            self._print_interrupted()
        return _HANDLED

    def _cmd_clear(self, raw: str, parts: list[str], cmd: str) -> Any:
        os.system("cls" if os.name == "nt" else "clear")
        print("")
        return _HANDLED

    def _cmd_mcp(self, raw: str, parts: list[str], cmd: str) -> Any:
        from stealthops import mcp_setup
        mcp_setup.console_command(parts)
        print("")
        return _HANDLED

    def _cmd_banner(self, raw: str, parts: list[str], cmd: str) -> Any:
        print(render_console_banner(self.query_engine, self.tor_engine, self.tor_ok, self.emit_json, self.use_color, headers=self.include_headers, enrichment=self.enrichment_manager))
        print("")
        return _HANDLED

    def _cmd_status(self, raw: str, parts: list[str], cmd: str) -> Any:
        print(render_status_lines(self.query_engine, self.tor_engine, self.tor_ok, self.emit_json, self.use_color, headers=self.include_headers, enrichment=self.enrichment_manager))
        print("")
        return _HANDLED

    def _cmd_json(self, raw: str, parts: list[str], cmd: str) -> Any:
        if len(parts) != 2 or parts[1].lower() not in {"on", "off"}:
            print("usage: json <on|off>")
            print("")
            return _HANDLED
        self.emit_json = parts[1].lower() == "on"
        print(render_status_lines(self.query_engine, self.tor_engine, self.tor_ok, self.emit_json, self.use_color, headers=self.include_headers, enrichment=self.enrichment_manager))
        print("")
        return _HANDLED
