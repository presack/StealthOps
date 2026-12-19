"""Is the running code the version that is installed?  (MCP servers keep running the build they
were started with: after an update their new tools appear only once the server is restarted.)

No network: the installed version comes from disk (a source checkout's _version.py, or the binary's
own --version when the file is newer than this process), and "an update is available" from the
updater's cached release check.
"""

from __future__ import annotations

import re
import subprocess
import sys
import threading
import time
from pathlib import Path
from typing import Any

from stealthops._version import __version__

_START = time.time()
_VERSION_RE = re.compile(r"""__version__\s*=\s*["']([^"']+)["']""")
_OUTPUT_RE = re.compile(r"StealthOps\s+v?(\d+(?:\.\d+)+)")
_lock = threading.Lock()
_cache: dict[str, Any] = {}
RELEASES_URL = "https://github.com/presack/StealthOps/releases"


def _vt(text: str) -> tuple[int, ...]:
    return tuple(int(p) for p in re.findall(r"\d+", str(text or ""))[:4])


def installed_version() -> tuple[str | None, str]:
    """(version, how it was read).  None when it can't be read."""
    if getattr(sys, "frozen", False):
        exe = Path(sys.executable)
        try:
            mtime = exe.stat().st_mtime
        except OSError:
            return None, "binary not readable"
        if mtime <= _START:
            return __version__, "this binary (unchanged since start)"
        with _lock:
            hit = _cache.get("frozen")
        if hit and hit[0] == mtime:
            return hit[1], "installed binary --version"
        try:
            out = subprocess.run([str(exe), "--version"], capture_output=True, text=True, timeout=20,
                                 stdin=subprocess.DEVNULL).stdout
        except (OSError, subprocess.SubprocessError):
            return None, "installed binary did not answer --version"
        match = _OUTPUT_RE.search(out or "")
        version = match.group(1) if match else None
        with _lock:
            _cache["frozen"] = (mtime, version)
        return version, "installed binary --version"
    path = Path(__file__).with_name("_version.py")
    try:
        match = _VERSION_RE.search(path.read_text(encoding="utf-8"))
    except OSError:
        return None, "_version.py not readable"
    return (match.group(1) if match else None), "source checkout (_version.py)"


def latest_known() -> str | None:
    """Newest release the updater's background check has seen (cached, no network)."""
    try:
        from stealthops import updater
        return updater._read_state().get("latest_version") or None
    except Exception:
        return None


def status() -> tuple[dict[str, Any], list[str]]:
    """({server_version, installed_version, installed_source, restart_needed, latest_release,
    update_available}, warnings)."""
    installed, source = installed_version()
    latest = latest_known()
    newest_local = installed or __version__
    data: dict[str, Any] = {
        "server_version": __version__,
        "installed_version": installed,
        "installed_source": source,
        "restart_needed": bool(installed and _vt(installed) != _vt(__version__)),
        "latest_release": latest,
        "update_available": bool(latest and _vt(latest) > _vt(newest_local)),
    }
    warnings: list[str] = []
    if data["restart_needed"]:
        warnings.append(f"this server runs StealthOps {__version__} but {installed} is installed: reconnect the "
                        "MCP server (Claude Code: /mcp, then reconnect stealthops; or restart Claude) to load it. "
                        f"New tools and changes are in the release notes: {RELEASES_URL}")
    if data["update_available"]:
        warnings.append(f"StealthOps {latest} is available (installed {newest_local}): the user can run "
                        "`stealthops --update`, then the MCP server needs a reconnect")
    return data, warnings
