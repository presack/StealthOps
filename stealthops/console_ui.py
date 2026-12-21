"""Console banner, status block and prompt (pure rendering: no I/O, no session state)."""

from __future__ import annotations

import importlib

try:
    importlib.import_module("readline")  # imported for its side effect: arrow-key history for input() on Linux
    _READLINE = True
except ImportError:
    _READLINE = False

from typing import Any

from stealthops._version import __version__
from stealthops.core_ops import QueryConfig, ROUTE_MODE_SUMMARY, StealthQueryEngine
from stealthops.formatter import _c, truncate_text
from stealthops.tor_engine import TorEngine


def render_console_banner(
    query_engine: StealthQueryEngine,
    tor_engine: TorEngine,
    tor_ok: bool,
    emit_json: bool,
    use_color: bool,
    headers: bool = False,
    enrichment: Any = None,
) -> str:
    title = _c(use_color, f"[ PRIVACY-FIRST INFRASTRUCTURE INVESTIGATION ]  v{__version__}", "92")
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
