"""Self-update: background version check and binary replacement."""

from __future__ import annotations

import hashlib
import json
import os
import sys
import tempfile
import threading
import time
import urllib.request
from pathlib import Path

from stealthops._version import __version__

_REPO = "presack/StealthOps"
_API_URL = f"https://api.github.com/repos/{_REPO}/releases/latest"
_CHECK_INTERVAL_CURRENT = 4 * 3600   # 4h when already up-to-date (catches new releases promptly)
_CHECK_INTERVAL_UPDATE  = 86400      # 24h when an update is already cached (user's been notified)


def _state_dir() -> Path:
    if sys.platform == "win32":
        base = os.environ.get("LOCALAPPDATA", str(Path.home() / "AppData" / "Local"))
        return Path(base) / "StealthOps"
    return Path.home() / ".local" / "share" / "stealthops"


def _state_file() -> Path:
    return _state_dir() / "update_check.json"


def _read_state() -> dict:
    try:
        return json.loads(_state_file().read_text())
    except Exception:
        return {}


def _write_state(data: dict) -> None:
    try:
        _state_dir().mkdir(parents=True, exist_ok=True)
        _state_file().write_text(json.dumps(data))
    except Exception:
        pass


def _version_tuple(v: str) -> tuple[int, ...]:
    try:
        return tuple(int(x) for x in v.lstrip("v").split("."))
    except Exception:
        return (0,)


def _fetch_latest() -> dict | None:
    try:
        req = urllib.request.Request(
            _API_URL,
            headers={"User-Agent": f"StealthOps/{__version__}"},
        )
        with urllib.request.urlopen(req, timeout=5) as resp:
            return json.loads(resp.read())
    except Exception:
        return None


def check_for_update_background() -> None:
    """Fire a daemon thread to refresh cached update state if stale (>24h).

    Writes checked_at immediately so the 24h throttle holds even if the
    thread is killed mid-flight (e.g. short-lived CLI runs on Linux).
    Registers an atexit join so short-lived processes wait up to 4s for the
    thread to complete and persist the version info.
    """
    import atexit

    state = _read_state()
    latest_cached = state.get("latest_version", "")
    has_pending = latest_cached and _version_tuple(latest_cached) > _version_tuple(__version__)
    interval = _CHECK_INTERVAL_UPDATE if has_pending else _CHECK_INTERVAL_CURRENT
    if time.time() - state.get("checked_at", 0) < interval:
        return

    # Stamp checked_at now so we don't re-fire on every CLI invocation if the
    # thread gets killed before it can write the state itself.
    _write_state({**state, "checked_at": time.time()})

    def _worker() -> None:
        data = _fetch_latest()
        if not data:
            return
        tag = data.get("tag_name", "")
        _write_state({
            "checked_at": time.time(),
            "latest_version": tag.lstrip("v"),
            "latest_tag": tag,
            "current_version": __version__,
        })

    t = threading.Thread(target=_worker, daemon=True)
    t.start()
    # For short-lived CLI runs the process exits before the thread finishes.
    # Wait up to 4s so the state file gets written and the notice shows next run.
    atexit.register(lambda: t.join(timeout=4))


PIPX_UPGRADE = "pipx upgrade stealthops"


def install_kind() -> str:
    """'binary' (release build), 'source' (a checkout with main.py) or 'package' (pip / pipx)."""
    if getattr(sys, "frozen", False):
        return "binary"
    return "source" if (Path(__file__).resolve().parent.parent / "main.py").is_file() else "package"


def get_update_notice(use_color: bool = True) -> str | None:
    """Return a formatted one-liner if a newer version is cached, else None."""
    state = _read_state()
    latest = state.get("latest_version")
    if not latest or _version_tuple(latest) <= _version_tuple(__version__):
        return None
    tag = state.get("latest_tag", f"v{latest}")
    kind = install_kind()
    hint = ("type 'update'" if kind == "binary" else PIPX_UPGRADE if kind == "package"
            else f"github.com/{_REPO}/releases")
    from stealthops.formatter import _c
    if use_color:
        return (
            f"  {_c(True, '>', '1;93')} Update Available ............... "
            f"[{_c(True, tag, '1;93')} — {_c(True, hint, '96')}]"
        )
    return f"  > Update Available ............... [{tag} — {hint}]"


def _asset_name() -> str:
    return "stealthops-windows-x64.exe" if sys.platform == "win32" else "stealthops-linux-x64"


def _current_exe() -> Path:
    return Path(sys.executable if getattr(sys, "frozen", False) else sys.argv[0]).resolve()


MAX_BACKUPS = 20


def _backup_names(current: Path) -> list[Path]:
    return [Path(f"{current}.old")] + [Path(f"{current}.old{n}") for n in range(2, MAX_BACKUPS + 1)]


def _free_backup_path(current: Path) -> Path:
    """Where the running binary goes during an update.  A previous backup that is still running
    (an MCP server or console started before the last update) can't be deleted on Windows, so it
    is left alone and the next name is used; cleanup_old_binary removes it later."""
    for path in _backup_names(current):
        if not path.exists():
            return path
        try:
            path.unlink()
            return path
        except OSError:
            continue
    raise OSError(f"no free backup name next to {current} (old StealthOps processes still running? "
                  "close them or reboot, then update again)")


def cleanup_old_binary() -> None:
    """Remove backups left by previous updates; any still in use stays until next time."""
    try:
        current = _current_exe()
    except Exception:
        return
    for old in _backup_names(current):
        try:
            if old.exists():
                old.unlink()
        except Exception:
            pass


def parse_checksums(text: str, asset_name: str) -> str | None:
    """The SHA-256 listed for exactly `asset_name` in a sha256sum-style file, or None."""
    for line in text.splitlines():
        parts = line.split()
        if len(parts) == 2 and parts[1].lstrip("*") == asset_name:
            digest = parts[0].lower()
            if len(digest) == 64 and all(c in "0123456789abcdef" for c in digest):
                return digest
    return None


def expected_checksum(assets: dict, asset_name: str) -> tuple[str | None, str]:
    """(sha256, "") from the release's checksums.txt, or (None, why not)."""
    entry = assets.get("checksums.txt")
    if not entry:
        return None, "the release has no checksums.txt, so the download can't be verified"
    try:
        req = urllib.request.Request(entry["browser_download_url"],
                                     headers={"User-Agent": f"StealthOps/{__version__}"})
        with urllib.request.urlopen(req, timeout=15) as resp:
            text = resp.read(1_000_000).decode("utf-8", "replace")
    except Exception as exc:
        return None, f"could not download checksums.txt ({exc})"
    digest = parse_checksums(text, asset_name)
    if not digest:
        return None, f"checksums.txt has no SHA-256 for {asset_name}"
    return digest, ""


def do_update(use_color: bool = True) -> str | None:
    """Interactive update: fetch latest GitHub release and replace the running binary."""
    if not getattr(sys, "frozen", False):
        if install_kind() == "package":
            print(f"Installed with pip / pipx — upgrade with:  {PIPX_UPGRADE}")
            print("  (pip: pip install --upgrade stealthops)")
        else:
            print("Source install — git pull, or download the latest release from:")
            print(f"  https://github.com/{_REPO}/releases")
        print("")
        return

    print("[update] checking latest release...")
    data = _fetch_latest()
    if not data:
        print("[update] error: could not reach GitHub — check your connection")
        print("")
        return

    tag = data.get("tag_name", "")
    latest = tag.lstrip("v")
    print(f"[update] current: v{__version__}  latest: {tag}")

    if _version_tuple(latest) <= _version_tuple(__version__):
        print("[update] already up to date")
        print("")
        return

    asset_name = _asset_name()
    assets = {a["name"]: a for a in data.get("assets", [])}
    if asset_name not in assets:
        print(f"[update] error: asset '{asset_name}' not found in release {tag}")
        print("")
        return

    asset_url = assets[asset_name]["browser_download_url"]
    asset_size = assets[asset_name].get("size", 0)

    # Fail closed: no published checksum for this binary means nothing is installed.
    expected_sha256, checksum_error = expected_checksum(assets, asset_name)
    if not expected_sha256:
        print(f"[update] error: {checksum_error}; nothing was installed")
        print(f"[update] download it yourself from https://github.com/presack/StealthOps/releases/tag/{tag}")
        print("")
        return

    size_str = f"{asset_size / 1_048_576:.1f} MB" if asset_size else "unknown size"
    print(f"[update] downloading {tag} ({size_str})...")

    current = _current_exe()
    tmp_path: Path | None = None
    try:
        req = urllib.request.Request(
            asset_url,
            headers={"User-Agent": f"StealthOps/{__version__}"},
        )
        with urllib.request.urlopen(req, timeout=120) as resp:
            # Create temp file in the same directory so rename is within-volume
            fd, tmp_name = tempfile.mkstemp(suffix=".new", dir=current.parent)
            tmp_path = Path(tmp_name)
            try:
                with os.fdopen(fd, "wb") as f:
                    while chunk := resp.read(65536):
                        f.write(chunk)
            except Exception:
                tmp_path.unlink(missing_ok=True)
                raise
    except Exception as exc:
        print(f"[update] error downloading: {exc}")
        print("")
        return

    actual = hashlib.sha256(tmp_path.read_bytes()).hexdigest()
    if actual != expected_sha256:
        tmp_path.unlink(missing_ok=True)
        print("[update] error: SHA256 mismatch (download corrupted or altered); nothing was installed")
        print("")
        return
    print("[update] SHA256 verified")

    old_path = Path(str(current) + ".old")
    try:
        tmp_path.chmod(0o755)
        old_path = _free_backup_path(current)
        current.rename(old_path)
        tmp_path.rename(current)
    except Exception as exc:
        # Attempt rollback if we left the binary missing
        if not current.exists() and old_path.exists():
            try:
                old_path.rename(current)
            except Exception:
                pass
        try:
            tmp_path.unlink(missing_ok=True)
        except Exception:
            pass
        print(f"[update] error replacing binary: {exc}")
        print("")
        return

    _write_state({
        "checked_at": time.time(),
        "latest_version": latest,
        "latest_tag": tag,
        "current_version": latest,
    })

    print(f"[update] updated to {tag} — restart StealthOps to use the new version")
    print("")
    return tag


# ---------------------------------------------------------------------------
# Restart after an update
#
# A PyInstaller one-file build unpacks itself to a _MEIxxxx folder and passes the location to
# child processes through _PYI_* / _MEIPASS2 variables, so a child started from it reuses that
# folder instead of unpacking its own.  Restarting with os.execv on Windows starts a NEW process
# (Windows has no exec) while the old one exits and deletes _MEIxxxx: the new console then fails
# with FileNotFoundError ...\_MEIxxxx\base_library.zip.  So: give the child a clean environment
# (PYINSTALLER_RESET_ENVIRONMENT tells the bootloader to unpack afresh) and, on Windows, wait for
# it instead of exiting first.

_PYI_PREFIXES = ("_PYI_", "_MEIPASS")


def restart_env(environ: dict | None = None) -> dict:
    env = {k: v for k, v in (os.environ if environ is None else environ).items()
           if not k.startswith(_PYI_PREFIXES)}
    env["PYINSTALLER_RESET_ENVIRONMENT"] = "1"
    return env


def restart_command(argv: list[str] | None = None) -> list[str]:
    argv = list(sys.argv if argv is None else argv)
    if getattr(sys, "frozen", False):
        return [sys.executable, *argv[1:]]
    return [sys.executable, *argv]


def restart(argv: list[str] | None = None) -> int:
    """Start the (updated) program again with the same arguments.  POSIX replaces this process;
    Windows runs the new one as a child and returns its exit code for the caller to exit with."""
    cmd = restart_command(argv)
    env = restart_env()
    if sys.platform != "win32":
        os.execve(cmd[0], cmd, env)  # does not return
    import subprocess
    try:
        return subprocess.run(cmd, env=env).returncode
    except KeyboardInterrupt:
        return 130
