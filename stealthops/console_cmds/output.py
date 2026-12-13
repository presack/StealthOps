"""Console commands: PDF report and bulk triage.

Mixed into console.ConsoleSession; handlers take (raw, parts, cmd) and return None
(not this command), _HANDLED or _Exit(code)."""

from __future__ import annotations

import os
import re
import sys
import time as _time_module
from typing import Any

from stealthops.console_parse import _HANDLED
from stealthops.formatter import _c
from stealthops.utils import refang


class OutputCommandsMixin:
    def _cmd_report(self, raw: str, parts: list[str], cmd: str) -> Any:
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
            return _HANDLED

        if target_arg is not None:
            if target_arg not in self.session_history:
                print(f"error: no cached result for '{target_arg}' — run a query first")
                print("")
                return _HANDLED
            report_target = target_arg
            report_data = self.session_history[target_arg]
        elif not self.session_history:
            print("no query results in this session — run a query first")
            print("")
            return _HANDLED
        elif len(self.session_history) == 1:
            report_target = next(iter(self.session_history))
            report_data = self.session_history[report_target]
        else:
            targets_rev = list(reversed(list(self.session_history.keys())))
            print("Select indicator for report:")
            for i, t in enumerate(targets_rev, 1):
                suffix = _c(self.use_color, "  (most recent)", "90") if i == 1 else ""
                print(f"  {_c(self.use_color, str(i), '1;93')}. {t}{suffix}")
            print("")
            try:
                pick = input("Enter number [Enter for most recent]: ").strip()
            except EOFError:
                print("")
                return _HANDLED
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
                        return _HANDLED
                except ValueError:
                    print("invalid selection")
                    print("")
                    return _HANDLED
            report_data = self.session_history[report_target]

        try:
            from stealthops.report import generate_report
            print(f"generating report for {report_target}...")
            saved = generate_report(
                target=report_target,
                result=report_data,
                out_path=out_path_arg,
                route_mode=self.query_engine.config.route_mode,
            )
            print(f"report saved: {_c(self.use_color, str(saved), '92')}")
        except KeyboardInterrupt:
            self._print_interrupted()
            return _HANDLED
        except RuntimeError as exc:
            print(f"error: {exc}")
        except Exception as exc:
            print(f"error generating report: {exc}")
        print("")
        return _HANDLED

    def _cmd_bulk(self, raw: str, parts: list[str], cmd: str) -> Any:
        if len(parts) >= 2:
            # Single arg that is an existing file → read line by line
            if len(parts) == 2 and os.path.isfile(parts[1]):
                try:
                    with open(parts[1], encoding="utf-8", errors="replace") as _f:
                        raw_targets = [ln.strip() for ln in _f if ln.strip()]
                except OSError as exc:
                    print(f"error: cannot read file: {exc}")
                    print("")
                    return _HANDLED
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
            return _HANDLED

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
                self.query_engine,
                self.enrichment_manager,
                enrich_selection=self.enrich_selection,
                force_refresh=False,
                on_progress=_bulk_progress,
            )
        except KeyboardInterrupt:
            self._print_interrupted()
            return _HANDLED

        sys.stderr.write("\r" + " " * 40 + "\r")
        sys.stderr.flush()

        _downloads = _Path.home() / "Downloads"
        _downloads.mkdir(exist_ok=True)
        _ts = _time_module.strftime("%Y%m%d-%H%M%S")
        _csv_path = _downloads / f"stealthops-bulk-{_ts}.csv"
        _write_csv(_bulk_rows, _csv_path)
        print(f"saved: {_c(self.use_color, str(_csv_path), '92')}")
        print("")
        return _HANDLED
