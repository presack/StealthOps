"""Console `mcp` command: register, inspect and self-test the stdio MCP server.

The server itself is never started from here: MCP clients (Claude Code, Claude Desktop) launch
`stealthops mcp` as their own subprocess over stdio, so what a user actually manages is the
registration -- which command and which flags the client will use.  This module:

- works out the launch command for this install (frozen binary or source checkout),
- reads the registrations Claude Code (~/.claude.json user/local scope, ./.mcp.json) and
  Claude Desktop (claude_desktop_config.json) hold for "stealthops",
- self-tests a command with a raw JSON-RPC handshake over stdio (initialize + tools/list; the
  frozen build bundles only the server half of the MCP SDK, so no SDK client here),
- registers through the `claude` CLI or by editing Claude Desktop's JSON (backup first).

No project imports beyond the version string; everything takes injectable I/O for tests.
"""

from __future__ import annotations

import json
import os
import queue
import shutil
import subprocess
import sys
import threading
import time
from pathlib import Path
from typing import Any, Callable

SERVER_NAME = "stealthops"
MODES = ("public", "stealth", "strict")
SELF_TEST_TIMEOUT = 60.0  # the frozen binary unpacks itself first: a few seconds on a cold start


# ---------------------------------------------------------------------------
# Launch command
# ---------------------------------------------------------------------------
def base_command() -> list[str]:
    """argv that starts `stealthops mcp` for THIS install, absolute paths only: MCP clients launch
    from their own working directory with their own PATH."""
    if getattr(sys, "frozen", False):
        return [sys.executable, "mcp"]
    main_py = Path(__file__).resolve().parent.parent / "main.py"
    if main_py.is_file():
        return [sys.executable, str(main_py), "mcp"]
    return [sys.executable, "-m", "stealthops", "mcp"]


def server_argv(allow_active: bool = False, allow_downloads: bool = False, mode: str = "stealth",
                allow_scans: bool = False) -> list[str]:
    argv = base_command()
    if allow_active:
        argv.append("--allow-active")
    if allow_downloads:
        argv.append("--allow-downloads")
    if allow_scans:
        argv.append("--allow-scans")
    if mode and mode != "stealth":
        argv += ["--mode", mode]
    return argv


def parse_flags(args: list[str]) -> dict[str, Any]:
    """Flags a registered argv carries (anything after the `mcp` sub-command)."""
    args = [str(a) for a in args or []]
    mode = "stealth"
    for i, a in enumerate(args):
        if a == "--mode" and i + 1 < len(args):
            mode = args[i + 1]
        elif a.startswith("--mode="):
            mode = a.split("=", 1)[1]
    return {"allow_active": "--allow-active" in args, "allow_downloads": "--allow-downloads" in args,
            "allow_scans": "--allow-scans" in args, "mode": mode}


def desktop_json(argv: list[str]) -> dict[str, Any]:
    return {"mcpServers": {SERVER_NAME: {"command": argv[0], "args": argv[1:]}}}


def claude_code_cli(argv: list[str], scope: str = "user") -> list[str]:
    return ["claude", "mcp", "add", "-s", scope, SERVER_NAME, "--", *argv]


# ---------------------------------------------------------------------------
# Config locations
# ---------------------------------------------------------------------------
def claude_code_user_config() -> Path:
    return Path(os.environ.get("CLAUDE_CONFIG_PATH") or (Path.home() / ".claude.json"))


def desktop_config_paths() -> list[Path]:
    """Candidate claude_desktop_config.json files; existing ones first.  On Windows the Store
    (MSIX) build keeps its config under %LOCALAPPDATA%\\Packages\\Claude_*\\LocalCache\\Roaming."""
    override = os.environ.get("CLAUDE_DESKTOP_CONFIG")
    if override:
        return [Path(override)]
    out: list[Path] = []
    if os.name == "nt":
        appdata, local = os.environ.get("APPDATA"), os.environ.get("LOCALAPPDATA")
        if appdata:
            out.append(Path(appdata) / "Claude" / "claude_desktop_config.json")
        if local:
            packages = Path(local) / "Packages"
            if packages.is_dir():
                out += sorted(p / "LocalCache" / "Roaming" / "Claude" / "claude_desktop_config.json"
                              for p in packages.glob("Claude_*"))
    elif sys.platform == "darwin":
        out.append(Path.home() / "Library" / "Application Support" / "Claude" / "claude_desktop_config.json")
    else:
        out.append(Path(os.environ.get("XDG_CONFIG_HOME") or Path.home() / ".config") / "Claude"
                   / "claude_desktop_config.json")
    return sorted(out, key=lambda p: not p.exists())


def _read_json(path: Path) -> tuple[dict[str, Any] | None, str | None]:
    try:
        data = json.loads(path.read_text(encoding="utf-8") or "{}")
    except FileNotFoundError:
        return None, None
    except (OSError, ValueError) as exc:
        return None, f"{path}: unreadable ({type(exc).__name__})"
    return (data, None) if isinstance(data, dict) else (None, f"{path}: not a JSON object")


def _entry(client: str, scope: str, path: Path, server: Any) -> dict[str, Any] | None:
    if not isinstance(server, dict):
        return None
    if server.get("type") not in (None, "stdio") or not server.get("command"):
        return {"client": client, "scope": scope, "path": str(path), "command": None, "args": [],
                "note": f"not a stdio entry (type={server.get('type')})"}
    args = [str(a) for a in server.get("args") or []]
    return {"client": client, "scope": scope, "path": str(path), "command": str(server["command"]), "args": args,
            **parse_flags(args)}


def find_registrations(cwd: str | None = None) -> tuple[list[dict[str, Any]], list[str]]:
    """Every "stealthops" MCP entry this machine's Claude clients hold, plus read problems."""
    found: list[dict[str, Any]] = []
    problems: list[str] = []
    cwd = os.path.abspath(cwd or os.getcwd())

    user_cfg = claude_code_user_config()
    data, err = _read_json(user_cfg)
    if err:
        problems.append(err)
    if data:
        e = _entry("Claude Code", "user", user_cfg, (data.get("mcpServers") or {}).get(SERVER_NAME))
        if e:
            found.append(e)
        projects = data.get("projects") if isinstance(data.get("projects"), dict) else {}
        for proj, cfg in projects.items():
            if not isinstance(cfg, dict):
                continue
            same = os.path.normcase(os.path.abspath(proj)) == os.path.normcase(cwd)
            e = _entry("Claude Code", f"local ({proj})" if not same else "local (this folder)", user_cfg,
                       (cfg.get("mcpServers") or {}).get(SERVER_NAME))
            if e:
                found.append(e)

    proj_cfg = Path(cwd) / ".mcp.json"
    data, err = _read_json(proj_cfg)
    if err:
        problems.append(err)
    if data:
        e = _entry("Claude Code", "project (.mcp.json)", proj_cfg, (data.get("mcpServers") or {}).get(SERVER_NAME))
        if e:
            found.append(e)

    for path in desktop_config_paths():
        data, err = _read_json(path)
        if err:
            problems.append(err)
        if data:
            e = _entry("Claude Desktop", "app", path, (data.get("mcpServers") or {}).get(SERVER_NAME))
            if e:
                found.append(e)
    return found, problems


def matches_install(entry: dict[str, Any]) -> bool:
    """Does a registration launch this install?  A different path keeps working, but runs another copy."""
    cmd = entry.get("command")
    if not cmd:
        return False
    want = base_command()
    got = [cmd, *entry.get("args", [])][:len(want)]
    if os.name == "nt":
        return [a.lower() for a in got] == [a.lower() for a in want]
    return got == want


# ---------------------------------------------------------------------------
# Self-test
# ---------------------------------------------------------------------------
def self_test(argv: list[str], timeout: float = SELF_TEST_TIMEOUT,
              popen: Callable[..., Any] = subprocess.Popen) -> dict[str, Any]:
    """Start the server like a client would and do the MCP handshake: initialize, initialized,
    tools/list.  Proves the command starts, nothing but JSON-RPC reaches stdout, and which tools
    the flags expose.  Never calls a tool, so it contacts nothing."""
    started = time.monotonic()
    try:
        proc = popen(argv, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                     text=True, encoding="utf-8", errors="replace", bufsize=1,
                     creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0) if os.name == "nt" else 0)
    except OSError as exc:
        return {"ok": False, "error": f"could not start: {exc}"}

    lines: queue.Queue = queue.Queue()
    err_tail: list[str] = []

    def pump(stream: Any, sink: Callable[[str], None]) -> None:
        try:
            for line in stream:
                sink(line)
        except (OSError, ValueError):
            pass

    threading.Thread(target=pump, args=(proc.stdout, lines.put), daemon=True).start()
    threading.Thread(target=pump, args=(proc.stderr, lambda s: err_tail.append(s) if len(err_tail) < 200 else None),
                     daemon=True).start()

    def send(msg: dict[str, Any]) -> None:
        proc.stdin.write(json.dumps(msg) + "\n")
        proc.stdin.flush()

    def wait_for(msg_id: int) -> dict[str, Any] | str:
        while True:
            left = timeout - (time.monotonic() - started)
            if left <= 0:
                return "timed out waiting for the server"
            try:
                line = lines.get(timeout=min(left, 0.5))
            except queue.Empty:
                if proc.poll() is not None and lines.empty():
                    return f"server exited (code {proc.returncode})"
                continue
            line = line.strip()
            if not line:
                continue
            try:
                msg = json.loads(line)
            except ValueError:
                return f"non-JSON on stdout: {line[:120]!r}"
            if isinstance(msg, dict) and msg.get("id") == msg_id:
                return msg

    result: dict[str, Any] = {"ok": False}
    try:
        send({"jsonrpc": "2.0", "id": 1, "method": "initialize",
              "params": {"protocolVersion": "2025-06-18", "capabilities": {},
                         "clientInfo": {"name": "stealthops-selftest", "version": "1"}}})
        init = wait_for(1)
        if isinstance(init, str) or "error" in init:
            result["error"] = init if isinstance(init, str) else f"initialize failed: {init['error']}"
        else:
            info = (init.get("result") or {}).get("serverInfo") or {}
            result["server"] = f"{info.get('name', '?')} {info.get('version', '')}".strip()
            send({"jsonrpc": "2.0", "method": "notifications/initialized"})
            send({"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}})
            listed = wait_for(2)
            if isinstance(listed, str) or "error" in listed:
                result["error"] = listed if isinstance(listed, str) else f"tools/list failed: {listed['error']}"
            else:
                tools = sorted(t.get("name") for t in (listed.get("result") or {}).get("tools") or []
                               if isinstance(t, dict))
                result.update(ok=True, tools=tools)
    except (OSError, ValueError) as exc:
        result["error"] = f"pipe error: {type(exc).__name__}"
    finally:
        try:
            proc.stdin.close()
        except Exception:  # noqa: BLE001
            pass
        try:
            proc.wait(timeout=5)
        except Exception:  # noqa: BLE001
            proc.kill()
    result["seconds"] = round(time.monotonic() - started, 1)
    if not result["ok"]:
        result["stderr_tail"] = "".join(err_tail)[-1500:]
    return result


# ---------------------------------------------------------------------------
# Registration
# ---------------------------------------------------------------------------
def claude_cli() -> str | None:
    return shutil.which("claude")


def register_claude_code(argv: list[str], scope: str = "user",
                         run: Callable[..., Any] = subprocess.run) -> tuple[bool, str]:
    exe = claude_cli()
    if not exe:
        return False, "the `claude` CLI is not on PATH"
    run([exe, "mcp", "remove", "-s", scope, SERVER_NAME], capture_output=True, text=True, timeout=60)
    out = run([exe, "mcp", "add", "-s", scope, SERVER_NAME, "--", *argv], capture_output=True, text=True, timeout=60)
    if out.returncode != 0:
        return False, (out.stderr or out.stdout or f"exit {out.returncode}").strip()[-400:]
    return True, f"registered with Claude Code ({scope} scope)"


def unregister_claude_code(scope: str, run: Callable[..., Any] = subprocess.run) -> tuple[bool, str]:
    exe = claude_cli()
    if not exe:
        return False, "the `claude` CLI is not on PATH"
    out = run([exe, "mcp", "remove", "-s", scope, SERVER_NAME], capture_output=True, text=True, timeout=60)
    if out.returncode != 0:
        return False, (out.stderr or out.stdout or f"exit {out.returncode}").strip()[-400:]
    return True, f"removed from Claude Code ({scope} scope)"


def _write_desktop(path: Path, mutate: Callable[[dict[str, Any]], None]) -> tuple[bool, str]:
    data, err = _read_json(path)
    if err:
        return False, f"{err}: not touching it"
    data = data or {}
    backup = None
    if path.exists():
        backup = path.with_name(f"{path.name}.bak-{time.strftime('%Y%m%d-%H%M%S')}")
        shutil.copy2(path, backup)
    if not isinstance(data.get("mcpServers"), dict):
        data["mcpServers"] = {}
    mutate(data["mcpServers"])
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(path.name + ".tmp")
    tmp.write_text(json.dumps(data, indent=2) + "\n", encoding="utf-8")
    os.replace(tmp, path)
    return True, f"wrote {path}" + (f" (backup: {backup.name})" if backup else "")


def register_claude_desktop(argv: list[str], path: Path | None = None) -> tuple[bool, str]:
    path = path or desktop_config_paths()[0]
    return _write_desktop(path, lambda servers: servers.__setitem__(SERVER_NAME, desktop_json(argv)["mcpServers"][SERVER_NAME]))


def unregister_claude_desktop(path: Path) -> tuple[bool, str]:
    return _write_desktop(path, lambda servers: servers.pop(SERVER_NAME, None))


# ---------------------------------------------------------------------------
# Console command
# ---------------------------------------------------------------------------
USAGE = "usage: mcp [status] | mcp setup | mcp test | mcp remove"


def _flags_text(e: dict[str, Any]) -> str:
    return (f"active tools: {'ON' if e.get('allow_active') else 'off'}   "
            f"downloads: {'ON' if e.get('allow_downloads') else 'off'}   "
            f"scans: {'ON' if e.get('allow_scans') else 'off'}   mode: {e.get('mode', 'stealth')}")


def _cmdline(argv: list[str]) -> str:
    return subprocess.list2cmdline(argv) if os.name == "nt" else " ".join(
        a if a and all(c.isalnum() or c in "/._-=:" for c in a) else json.dumps(a) for a in argv)


def status_lines(cwd: str | None = None) -> list[str]:
    found, problems = find_registrations(cwd)
    out = ["MCP server (stdio: the client starts it; nothing runs until a client connects)",
           f"  this install: {_cmdline(base_command())}"]
    if not found:
        out.append("  not registered with Claude Code or Claude Desktop ('mcp setup' does it)")
    for e in found:
        out.append(f"  {e['client']} - {e['scope']}")
        if not e.get("command"):
            out.append(f"    {e.get('note')}")
            continue
        out.append(f"    {_flags_text(e)}")
        if not matches_install(e):
            out.append(f"    runs a different copy: {_cmdline([e['command'], *e['args']])}")
    out += [f"  ! {p}" for p in problems]
    out.append("  'mcp test' checks the server starts; 'mcp setup' changes flags; 'mcp remove' unregisters")
    return out


def test_lines(argv: list[str] | None = None, self_test_fn: Callable[..., dict[str, Any]] = self_test) -> list[str]:
    return _result_lines(self_test_fn(argv or server_argv()))


def _result_lines(res: dict[str, Any]) -> list[str]:
    if res.get("ok"):
        return [f"self-test OK: {res.get('server')} started and listed {len(res['tools'])} tools in {res['seconds']}s"]
    out = [f"self-test FAILED after {res.get('seconds', '?')}s: {res.get('error')}"]
    tail = (res.get("stderr_tail") or "").strip()
    if tail:
        out += ["  server stderr (last lines):"] + [f"    {line}" for line in tail.splitlines()[-8:]]
    return out


def _ask_yes(ask: Callable[[str], str], prompt: str) -> bool:
    return ask(prompt).strip().lower() in ("y", "yes")


def setup(ask: Callable[[str], str] = input, say: Callable[[str], None] = print,
          self_test_fn: Callable[..., dict[str, Any]] = self_test) -> int:
    """Interactive: choose flags, self-test them, register.  Returns 0 when registered/printed."""
    say("MCP server setup. The client (Claude) starts the server itself with the flags chosen here.")
    say("")
    say("  Active tools (active_fetch, asset_hash) fetch pages from the TARGET itself, over Tor only")
    say("  (never direct). Off = passive third-party sources only; the target sees nothing.")
    allow_active = _ask_yes(ask, "  Allow active tools? [y/N] ")
    say("  Downloads (vt_download) save LIVE MALWARE samples from VirusTotal to the evidence store")
    say("  (needs a VT key with download rights; 20/day budget).")
    allow_downloads = _ask_yes(ask, "  Allow sample downloads? [y/N] ")
    say("  Shodan scans (shodan_scan) ask Shodan to scan an IP now: Shodan's scanners contact the")
    say("  target, each IP spends a paid scan credit, and the results become public in Shodan.")
    allow_scans = _ask_yes(ask, "  Allow Shodan on-demand scans? [y/N] ")
    mode = ""
    while mode not in MODES:
        mode = (ask("  Route mode for the server: public / stealth / strict [stealth] ").strip().lower() or "stealth")
        if mode not in MODES:
            say("    pick public, stealth or strict")
    argv = server_argv(allow_active, allow_downloads, mode, allow_scans)

    have_cli = bool(claude_cli())
    say("")
    say("  Register with:")
    say(f"    1) Claude Code, all projects (user scope){'' if have_cli else '  - claude CLI not found on PATH'}")
    say("    2) Claude Code, this folder only (local scope)")
    say(f"    3) Claude Desktop ({desktop_config_paths()[0]})")
    say("    4) Just print the config")
    default = "1" if have_cli else "4"
    choice = ask(f"  Choice [{default}] ").strip() or default
    if choice not in {"1", "2", "3", "4"}:
        say("  cancelled")
        return 1

    say("")
    say(f"  command: {_cmdline(argv)}")
    res = self_test_fn(argv)
    for line in _result_lines(res):
        say(f"  {line}")
    if choice == "4":
        say("")
        say("  Claude Code:")
        say(f"    {_cmdline(claude_code_cli(argv))}")
        say("  Claude Desktop / project .mcp.json:")
        for line in json.dumps(desktop_json(argv), indent=2).splitlines():
            say(f"    {line}")
        return 0
    if not res.get("ok") and not _ask_yes(ask, "  The server did not start cleanly. Register anyway? [y/N] "):
        say("  not registered")
        return 1
    if choice in {"1", "2"}:
        ok, msg = register_claude_code(argv, "user" if choice == "1" else "local")
    else:
        ok, msg = register_claude_desktop(argv)
    say(f"  {'done: ' if ok else 'FAILED: '}{msg}")
    if ok:
        say("  Restart Claude (or start a new session) to load the new flags; a running server keeps its old ones.")
    return 0 if ok else 1


def remove(ask: Callable[[str], str] = input, say: Callable[[str], None] = print, cwd: str | None = None) -> int:
    found, _ = find_registrations(cwd)
    removable = [e for e in found if e["client"] == "Claude Desktop"
                 or e["scope"] in ("user", "local (this folder)")]
    if not removable:
        say("  nothing to remove here (project .mcp.json entries and other folders' local entries are left alone)")
        return 1
    for i, e in enumerate(removable, 1):
        say(f"    {i}) {e['client']} - {e['scope']}")
    pick = ask("  Remove which? [number, Enter = cancel] ").strip()
    if not pick.isdigit() or not 1 <= int(pick) <= len(removable):
        say("  cancelled")
        return 1
    e = removable[int(pick) - 1]
    if e["client"] == "Claude Desktop":
        ok, msg = unregister_claude_desktop(Path(e["path"]))
    else:
        ok, msg = unregister_claude_code("user" if e["scope"] == "user" else "local")
    say(f"  {'done: ' if ok else 'FAILED: '}{msg}")
    return 0 if ok else 1


def console_command(parts: list[str], ask: Callable[[str], str] = input, say: Callable[[str], None] = print) -> None:
    sub = parts[1].lower() if len(parts) > 1 else "status"
    if len(parts) > 2 or sub not in {"status", "setup", "test", "remove"}:
        say(USAGE)
    elif sub == "status":
        for line in status_lines():
            say(line)
    elif sub == "test":
        say("starting the MCP server like a client would (handshake only, no tool calls)...")
        for line in test_lines():
            say(line)
    elif sub == "setup":
        setup(ask, say)
    else:
        remove(ask, say)
