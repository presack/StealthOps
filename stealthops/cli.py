"""StealthOps entrypoint with CLI and web modes."""

from __future__ import annotations

import argparse
import sys
import os

from stealthops._version import __version__
from stealthops.console import _maybe_prompt_install_tor, run_console
from stealthops.core_ops import (DEFAULT_ROUTE_MODE, QueryConfig, StealthQueryEngine, default_block_non_tor,
                                  internet_available, normalize_route_mode)
from stealthops.enrichment import EnrichmentManager, parse_enrichment_selection
from stealthops.formatter import _c, color_enabled, interactive_stdio
from stealthops.runner import execute_enrichment_only, execute_query
from stealthops.tor_engine import TorEngine
from stealthops.updater import check_for_update_background, cleanup_old_binary, do_update, get_update_notice
from stealthops.utils import refang

_SERVER_MODE  = bool(os.environ.get("SERVER_MODE"))
_TRAINING_MODE = bool(os.environ.get("TRAINING_MODE"))


def parse_args() -> tuple[argparse.ArgumentParser, argparse.Namespace]:
    parser = argparse.ArgumentParser(
        description=("StealthOps - privacy-first infrastructure-investigation workbench for threat intel and "
                     "incident response"),
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog=("MCP server (for AI assistants such as Claude Code):\n"
                "  stealthops mcp [--allow-active] [--allow-downloads] [--allow-scans] [--mode public|stealth|strict]\n"
                "  run 'stealthops mcp --help' for details\n\n"
                "Investigation folder for Claude Code (writes a CLAUDE.md with setup, keys and methodology):\n"
                "  stealthops new-case <folder> [--name NAME] [--force]"))
    parser.add_argument("--version", action="version", version=f"StealthOps {__version__}")
    parser.add_argument("target", nargs="?", help="Domain, URL, IP, ASN (AS64500) or file hash to query")
    parser.add_argument("--query", metavar="TARGET",
                        help="Named alternative to the positional target (useful in scripts)")

    exec_grp = parser.add_argument_group("execution mode")
    exec_grp.add_argument("--console", action="store_true", help="Start the interactive console (REPL)")
    exec_grp.add_argument("--web", action="store_true", help="Start the web dashboard")
    exec_grp.add_argument("--update", action="store_true",
                          help="Check for and apply the latest release from GitHub")

    query_grp = parser.add_argument_group("query options")
    query_grp.add_argument("--json", action="store_true", help="Output raw JSON instead of a formatted report")
    query_grp.add_argument("--headers", action="store_true", help="Fetch the target's HTTP headers. This contacts the target: through Tor in stealth/strict, "
                                "directly in public mode")
    query_grp.add_argument("--enrich", default="off", metavar="PROVIDERS",
                           help="Enrichment providers: off, all, or comma-separated list (e.g. virustotal,spur)")
    query_grp.add_argument("--enrich-only", action="store_true",
                           help="Run enrichment providers only, skip core query (requires --enrich)")
    query_grp.add_argument("--passive-only", action="store_true",
                           help="Third-party sources only: skip live DNS, PTR, HTTP headers and providers "
                                "that query the target's nameservers (MXToolbox; ViewDNS live lookups)")
    query_grp.add_argument("--pdf", nargs="?", const=True, default=None, metavar="PATH",
                           help="Save a PDF report after the query (default path: ~/Downloads)")
    query_grp.add_argument("--no-color", action="store_true", help="Disable ANSI color output")
    query_grp.add_argument("--no-cache", action="store_true",
                           help="Query live and refresh the cache (results are otherwise reused for 6h, "
                                "shared with the web UI and bulk)")
    query_grp.add_argument("--bulk", metavar="FILE",
                           help="Triage a list of indicators (one per line, '#' comments, '-' = stdin) "
                                "to CSV; enrichment from --enrich (on-demand providers never run in bulk)")
    query_grp.add_argument("--out", metavar="PATH",
                           help="CSV path for --bulk (default: ~/Downloads/stealthops-bulk-<time>.csv)")

    tor_grp = parser.add_argument_group("routing / Tor")
    tor_grp.add_argument("--mode", type=_route_mode_arg, default=None, metavar="{public,stealth,strict}",
                         help="Routing mode: public (all direct), stealth (default: only target "
                              "contact e.g. --headers via Tor), strict (target, DNS, RDAP and "
                              "lookups via Tor; slower). DNS is always DNS-over-HTTPS.")
    tor_grp.add_argument("--block-non-tor", action=argparse.BooleanOptionalAction, default=None,
                         help="Fail Tor-routed steps instead of falling back to direct when Tor is unavailable "
                              "(default: on in strict mode, off otherwise; --no-block-non-tor allows the fallback)")
    tor_grp.add_argument("--install-tor", action="store_true",
                         help="Install or update the managed Tor runtime, then continue")
    tor_grp.add_argument("--tor-update", choices=["auto", "off", "force"], default="auto",
                         help="Managed-runtime update policy: auto (default), off, or force")
    tor_grp.add_argument("--tor-update-manifest", metavar="URL_OR_PATH",
                         help="Custom Tor manifest (JSON: {version, download_url, sha256})")
    tor_grp.add_argument("--prefer-system-tor", action="store_true",
                         help="Prefer system-installed Tor over the managed runtime")

    keys_grp = parser.add_argument_group("key management")
    keys_grp.add_argument("--providers", action="store_true",
                          help="Show enrichment provider status and API key info, then exit")
    keys_grp.add_argument("--configure-keys", action="store_true",
                          help="Interactive API key setup wizard (personal mode)")
    keys_grp.add_argument("--set-key", nargs=2, metavar=("PROVIDER", "KEY"),
                          help="Set a provider API key (personal: saves to keystore;"
                               " SERVER_MODE: use with --username or --all-users)")

    web_grp = parser.add_argument_group("web server")
    web_grp.add_argument("--host", default="127.0.0.1", help="Bind host (default: 127.0.0.1)")
    web_grp.add_argument("--port", type=int, default=5000, help="Bind port (default: 5000)")
    web_grp.add_argument("--allow-remote-personal", action="store_true",
                         help="Serve the personal dashboard (no login, this machine's API keys) on a non-loopback "
                              "address. Without it, --host other than 127.0.0.1/localhost is refused unless "
                              "SERVER_MODE or TRAINING_MODE is set")

    admin_grp = parser.add_argument_group("server admin (SERVER_MODE only)")
    admin_grp.add_argument("--create-user", metavar="USERNAME",
                           help="Create a user account (prompts for password)")
    admin_grp.add_argument("--delete-user", metavar="USERNAME", help="Delete a user account")
    admin_grp.add_argument("--list-users", action="store_true", help="List all user accounts")
    admin_grp.add_argument("--reset-password", metavar="USERNAME",
                           help="Reset a user's password (prompts for new password)")
    admin_grp.add_argument("--delete-key", nargs=2, metavar=("USERNAME", "PROVIDER"),
                           help="Remove a user's provider key")
    admin_grp.add_argument("--copy-keys", nargs=2, metavar=("FROM_USER", "TO_USER"),
                           help="Copy all provider keys from one user to another")
    admin_grp.add_argument("--username", metavar="USERNAME", help="Target username for --set-key")
    admin_grp.add_argument("--all-users", action="store_true",
                           help="Apply --set-key to every existing user")
    admin_grp.add_argument("--generate-fernet-key", action="store_true",
                           help="Generate and print a new FERNET_KEY value")

    return parser, parser.parse_args()


def create_tor_engine(args: argparse.Namespace, status_callback=None) -> TorEngine:
    return TorEngine(
        tor_update_mode=args.tor_update,
        tor_update_manifest=args.tor_update_manifest,
        prefer_system_tor=args.prefer_system_tor,
        status_callback=status_callback,
    )


def _route_mode_arg(value: str) -> str:
    mode = normalize_route_mode(value)
    if mode is None:
        raise argparse.ArgumentTypeError("choose from public, stealth, strict")
    return mode


def _read_bulk_targets(source: str) -> list[str]:
    if source == "-":
        lines = sys.stdin.read().splitlines()
    else:
        with open(source, encoding="utf-8-sig") as handle:
            lines = handle.read().splitlines()
    targets: list[str] = []
    for line in lines:
        for item in line.split("#", 1)[0].replace(",", " ").split():
            value = refang(item.strip())
            if value and value not in targets:
                targets.append(value)
    return targets


def run_bulk(args: argparse.Namespace) -> int:
    """CLI bulk triage: the console/web `bulk` flow (shared caches, budgets) to a CSV."""
    import json as _json
    import time as _time
    from pathlib import Path

    from stealthops.bulk import bulk_query, write_csv

    try:
        targets = _read_bulk_targets(args.bulk)
    except OSError as exc:
        print(f"error: cannot read {args.bulk}: {exc}")
        return 1
    if not targets:
        print("error: no indicators found")
        return 1
    route_mode = args.mode or DEFAULT_ROUTE_MODE
    args.block_non_tor = default_block_non_tor(route_mode, args.block_non_tor)
    tor_engine = create_tor_engine(args, status_callback=lambda msg: print(f"[privacy] tor_runtime={msg}",
                                                                           file=sys.stderr))
    if route_mode == "strict" and not tor_engine.ensure_tor() and args.block_non_tor:
        print("error: strict mode with --block-non-tor and Tor is unavailable")
        return 1
    query_engine = StealthQueryEngine(
        tor_engine,
        QueryConfig(block_non_tor=args.block_non_tor, route_mode=route_mode, passive_only=args.passive_only),
    )
    print(f"running bulk triage for {len(targets)} indicator(s)...", file=sys.stderr)

    def progress(done: int, total: int) -> None:
        sys.stderr.write(f"\r  [{done}/{total}] processing...")
        sys.stderr.flush()

    rows = bulk_query(targets, query_engine, EnrichmentManager(), enrich_selection=args.enrich,
                      force_refresh=bool(args.no_cache), on_progress=progress)
    sys.stderr.write("\r" + " " * 40 + "\r")
    if args.json:
        print(_json.dumps(rows, indent=2))
    if args.out or not args.json:
        if args.out:
            path = Path(args.out).expanduser()
        else:
            folder = Path.home() / "Downloads"
            folder.mkdir(exist_ok=True)
            path = folder / f"stealthops-bulk-{_time.strftime('%Y%m%d-%H%M%S')}.csv"
        write_csv(rows, path)
        print(f"saved: {path}", file=sys.stderr if args.json else sys.stdout)
    return 0


def _is_file_hash(text: str) -> bool:
    return len(text) in (32, 40, 64) and all(c in "0123456789abcdefABCDEF" for c in text)


def _run_file_lookup(args: argparse.Namespace, file_hash: str) -> int:
    """A file hash as the target: every malware source with a key (as the console and web do),
    never DNS / WHOIS for it.  Third-party APIs only, so no Tor needed."""
    import json as _json
    from stealthops.formatter import format_envelope
    from stealthops.service import StealthService
    svc = StealthService(route_mode=args.mode or DEFAULT_ROUTE_MODE, max_result_bytes=None)
    env = svc.file_lookup(file_hash, fresh=bool(args.no_cache))
    if args.json:
        print(_json.dumps(env, indent=2, default=str))
    else:
        print(format_envelope(env, use_color=color_enabled(args.no_color)))
    return 0 if env.get("ok", True) else 1


def run_cli(args: argparse.Namespace) -> int:
    target = args.query or args.target
    if not target:
        return 1
    target = refang(target)
    if _is_file_hash(target.strip()):
        return _run_file_lookup(args, target.strip())

    route_mode = args.mode or DEFAULT_ROUTE_MODE
    args.block_non_tor = default_block_non_tor(route_mode, args.block_non_tor)
    tor_engine = create_tor_engine(args, status_callback=lambda msg: print(f"[privacy] tor_runtime={msg}"))
    if args.install_tor:
        print("[privacy] starting managed Tor install/update")
        message = tor_engine.manage_tor_runtime(force_update=True)
        print(f"[privacy] tor_runtime={message}")
    # Only bring Tor up if this run will route something through it: strict always;
    # stealth only when headers (the sole target-contact step) are requested.
    if args.passive_only and args.headers:
        print("[privacy] --passive-only: ignoring --headers (header fetch contacts the target)")
        args.headers = False
    needs_tor = route_mode == "strict" or (route_mode == "stealth" and bool(args.headers) and not args.enrich_only)
    tor_ok = tor_engine.ensure_tor() if needs_tor else False
    if needs_tor and not tor_ok and not args.install_tor:
        tor_ok = _maybe_prompt_install_tor(tor_engine)

    query_engine = StealthQueryEngine(
        tor_engine,
        QueryConfig(block_non_tor=args.block_non_tor, route_mode=route_mode, passive_only=args.passive_only),
    )
    enrichment_manager = EnrichmentManager()
    use_color = color_enabled(args.no_color) and not args.json

    if args.enrich_only:
        if not parse_enrichment_selection(args.enrich):
            print("error: --enrich-only requires --enrich with one or more providers")
            return 1
        rc, _ = execute_enrichment_only(
            enrichment_manager, target, args.enrich, args.json, use_color=use_color, passive_only=args.passive_only,
            use_cache=True, fresh=bool(args.no_cache),
        )
        return rc

    if needs_tor:
        print(f"[privacy] route_mode={route_mode} tor_verified={tor_ok}")
        if tor_engine.last_update_message:
            print(f"[privacy] tor_runtime={tor_engine.last_update_message}")
        if tor_engine.last_error:
            print(f"[privacy] notice={tor_engine.last_error}")

    rc, result_data = execute_query(
        query_engine, target, args.json,
        use_color=use_color, include_headers=bool(args.headers),
        enrichment_manager=enrichment_manager, enrichment_selection=args.enrich,
        use_cache=True, fresh=bool(args.no_cache),
    )
    if rc == 0 and result_data is not None and args.pdf is not None:
        try:
            from stealthops.report import generate_report
            pdf_path = None if args.pdf is True else args.pdf
            saved = generate_report(target, result_data, out_path=pdf_path, route_mode=route_mode)
            print(f"report saved: {saved}")
        except RuntimeError as exc:
            print(f"error: {exc}")
        except Exception as exc:
            print(f"error generating PDF report: {exc}")
    if interactive_stdio():
        notice = get_update_notice(use_color)
        if notice:
            print(notice)
    return rc


def run_web(args: argparse.Namespace, host_override: str | None = None, port_override: int | None = None) -> None:
    try:
        import uvicorn
    except ModuleNotFoundError as exc:
        raise RuntimeError(
            "Web mode requires uvicorn. Rebuild with dependencies installed (python -m pip install -r requirements.txt)."
        ) from exc
    from stealthops.web_security import remote_personal_refusal
    host = host_override or args.host
    allow_remote = bool(getattr(args, "allow_remote_personal", False))
    refusal = remote_personal_refusal(host, allow_remote)
    if refusal:
        raise RuntimeError(refusal)
    if allow_remote and remote_personal_refusal(host, False) is not None:
        print(f"[warning] personal dashboard on {host}: no login, and it uses this machine's API keys. "
              "Anyone who can reach this address can run lookups with them and change them on /settings.")
    from stealthops.web_ui import build_app  # FastAPI costs ~0.25 s to import: only when serving

    app = build_app(
        tor_update_mode=args.tor_update,
        tor_update_manifest=args.tor_update_manifest,
        prefer_system_tor=args.prefer_system_tor,
        route_mode=getattr(args, "mode", None),
        host=host,
        allow_remote_personal=allow_remote,
    )
    if not internet_available(timeout=1.0):
        print("[notice] internet connectivity check failed; queries will fail until connectivity returns")
    from stealthops import feeds
    feeds.warm_up()  # reference lists load/refresh in the background
    uvicorn.run(
        app,
        host=host,
        port=port_override or args.port,
        use_colors=False,
        # X-Forwarded-For is trusted only from these addresses (the reverse proxy), so per-IP
        # rate limiting sees real clients. Default localhost (nginx on the same host); the
        # container image sets "*": only the host's nginx (deploy/nginx.conf overwrites the
        # header) or the platform's front end can reach it.
        proxy_headers=True,
        forwarded_allow_ips=os.environ.get("FORWARDED_ALLOW_IPS", "").strip() or "127.0.0.1",
    )


def _utf8_when_redirected() -> None:
    """Piped/redirected output on Windows defaults to the ANSI code page (cp1252), which
    can't encode the box characters in the tables (`stealthops --providers | more` used to
    crash).  Write UTF-8 there; an interactive console already handles Unicode."""
    for stream in (sys.stdout, sys.stderr):
        try:
            if not stream.isatty() and (stream.encoding or "").lower().replace("-", "") != "utf8":
                stream.reconfigure(encoding="utf-8")
        except (AttributeError, ValueError, OSError):
            pass


def main() -> int:
    # `stealthops mcp ...` is a separate entry point (stdio MCP server): dispatch
    # before the normal parser and before any startup output or update check,
    # since stdout belongs to the MCP protocol.
    if len(sys.argv) > 1 and sys.argv[1] == "mcp":
        from stealthops.mcp_server import main as mcp_main
        return mcp_main(sys.argv[2:])
    if len(sys.argv) > 1 and sys.argv[1] in ("new-case", "newcase"):
        _utf8_when_redirected()
        from stealthops.new_case import main as new_case_main
        return new_case_main(sys.argv[2:])
    _utf8_when_redirected()

    parser, args = parse_args()

    # Startup housekeeping for personal mode (skip on server/training deployments)
    if not _SERVER_MODE and not _TRAINING_MODE:
        from stealthops.keystore import load_into_environ
        load_into_environ()
        cleanup_old_binary()
        check_for_update_background()

    if args.update:
        do_update(use_color=color_enabled(args.no_color))
        return 0

    if args.configure_keys:
        if _SERVER_MODE:
            print("In SERVER_MODE, manage keys via the web UI at /settings")
            return 0
        from stealthops.keystore import run_setup_wizard
        run_setup_wizard()
        return 0

    if args.providers:
        import os as _os
        manager = EnrichmentManager()
        _key_data = None
        if not _os.environ.get("SERVER_MODE"):
            from stealthops.keystore import get_all as _ks_all
            _key_data = _ks_all()
        for line in manager.format_provider_status_lines(use_color=color_enabled(args.no_color), key_data=_key_data):
            print(line)
        return 0

    if args.generate_fernet_key:
        from cryptography.fernet import Fernet
        print(Fernet.generate_key().decode())
        return 0

    _admin_cmds = any([
        args.create_user, args.delete_user, args.list_users, args.reset_password,
        args.set_key, args.delete_key, args.copy_keys,
    ])
    if _admin_cmds:
        # Personal mode --set-key: write to keystore, no auth module needed
        if args.set_key and not _SERVER_MODE:
            from stealthops.keystore import (set_key as _ks_set, set_config as _ks_set_cfg,
                                              _CONFIG_BY_NAME as _CFG, KeyStoreError)
            provider, key = args.set_key
            try:
                if provider.lower() in _CFG:
                    if _ks_set_cfg(provider.lower(), key):
                        print(f"config saved for {provider}")
                        return 0
                    print(f"error: invalid value for '{provider}'")
                    return 1
                if _ks_set(provider.lower(), key):
                    print(f"key saved for {provider}")
                else:
                    print(f"error: unknown provider '{provider}'")
                    return 1
            except KeyStoreError as exc:
                print(f"error: {exc} (nothing was changed)", file=sys.stderr)
                return 1
            return 0

        from stealthops import auth as _auth
        import getpass

        if args.list_users:
            users = _auth.list_users()
            if users:
                for u in users:
                    print(u)
            else:
                print("(no users)")
            return 0

        if args.create_user:
            password = getpass.getpass(f"Password for '{args.create_user}': ")
            confirm = getpass.getpass("Confirm password: ")
            if password != confirm:
                print("error: passwords do not match")
                return 1
            if _auth.create_user(args.create_user, password):
                print(f"user '{args.create_user}' created")
            else:
                print(f"error: user '{args.create_user}' already exists")
                return 1
            return 0

        if args.delete_user:
            if _auth.delete_user(args.delete_user):
                print(f"user '{args.delete_user}' deleted")
            else:
                print(f"error: user '{args.delete_user}' not found")
                return 1
            return 0

        if args.reset_password:
            new_pass = getpass.getpass(f"New password for '{args.reset_password}': ")
            confirm = getpass.getpass("Confirm password: ")
            if new_pass != confirm:
                print("error: passwords do not match")
                return 1
            if _auth.admin_reset_password(args.reset_password, new_pass):
                print(f"password reset for '{args.reset_password}'")
            else:
                print(f"error: user '{args.reset_password}' not found")
                return 1
            return 0

        if args.set_key:
            provider, key = args.set_key
            if args.all_users:
                count = _auth.set_key_all_users(provider, key)
                print(f"set {provider} key for {count} user(s)")
            elif args.username:
                if _auth.set_key(args.username, provider, key):
                    print(f"set {provider} key for '{args.username}'")
                else:
                    print(f"error: user '{args.username}' not found")
                    return 1
            else:
                print("error: --set-key requires --username <user> or --all-users")
                return 1
            return 0

        if args.delete_key:
            username, provider = args.delete_key
            _auth.delete_key(username, provider)
            print(f"removed {provider} key for '{username}'")
            return 0

        if args.copy_keys:
            from_user, to_user = args.copy_keys
            count = _auth.copy_keys(from_user, to_user)
            print(f"copied {count} key(s) from '{from_user}' to '{to_user}'")
            return 0

    if args.install_tor and not args.query and not args.target and not args.console and not args.web and not args.bulk:
        tor_engine = create_tor_engine(args, status_callback=lambda msg: print(f"[privacy] tor_runtime={msg}"))
        print("[privacy] starting managed Tor install/update")
        message = tor_engine.manage_tor_runtime(force_update=True)
        print(f"[privacy] tor_runtime={message}")
        return 0

    no_explicit_action = not any([args.query, args.target, args.console, args.web, args.install_tor, args.bulk])
    if no_explicit_action:
        parser.print_help()
        if interactive_stdio():
            use_color = color_enabled(args.no_color)
            print("")
            print(_c(use_color, "Quick Start", "1;96"))
            print(f"  {_c(use_color, '1', '1;93')}. {_c(use_color, 'Start Web + Console', '92')}")
            print(f"  {_c(use_color, '2', '1;93')}. {_c(use_color, 'Start Console', '92')}")
            print(f"  {_c(use_color, '3', '1;93')}. {_c(use_color, 'Exit', '92')}")
            prompt = f"{_c(use_color, '>', '96')} Select option [Enter to exit]: " if use_color else "Select option [Enter to exit]: "
            try:
                choice = input(prompt).strip()
            except EOFError:
                return 0
            if choice == "1":
                from stealthops.console import run_web_background
                tor_engine = create_tor_engine(args, status_callback=lambda msg: print(f"[privacy] tor_runtime={msg}"))
                host = args.host
                port = args.port
                web_process = run_web_background(args, host_override=host, port_override=port)
                print(f"[web] pid={web_process.pid} url=http://{host}:{port}")
                print("")
                return run_console(args, tor_engine)
            if choice == "2":
                tor_engine = create_tor_engine(args, status_callback=lambda msg: print(f"[privacy] tor_runtime={msg}"))
                return run_console(args, tor_engine)
            return 0
        return 0

    if args.console:
        tor_engine = create_tor_engine(args, status_callback=lambda msg: print(f"[privacy] tor_runtime={msg}"))
        return run_console(args, tor_engine)

    if args.bulk:
        return run_bulk(args)

    if args.query or args.target:
        return run_cli(args)

    if args.web:
        try:
            run_web(args)
        except RuntimeError as exc:
            print(f"[error] {exc}", file=sys.stderr)
            return 2
        return 0

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
