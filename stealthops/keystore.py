"""Personal-mode API key storage in a user-writable keys.env file.

Keys are stored as ENV_VAR=value pairs. load_into_environ() is called at startup
to inject file keys into os.environ. keys.env wins over environment variables everywhere
(console, CLI, web, MCP server); the environment value it overrode is remembered, so removing
a key from keys.env falls back to the environment variable again.

WIZARD_ORDER is also the web settings page's order (web_ui imports it).
CONFIG_ENTRIES applies to all interfaces (wizard, console set-key, web UI).
"""

from __future__ import annotations

import os
import re
import sys
from pathlib import Path

from stealthops.enrichment import OPTIONAL_KEY_ENV, PROVIDER_SPECS

# Broad target types first, then IP-only, then domain/URL-only.
WIZARD_ORDER = [
    "virustotal",
    "viewdns",
    "mxtoolbox",
    "dnsdb",
    "urlscan",
    "shodan",
    "censys",
    "spur",
    "abuseipdb",
    "greynoise",
    "otx",
    "dnsdumpster",
    "securitytrails",
    "abusech",
    "hybridanalysis",
    "triage",
    "validin",
    # Optional keys: the free tier works without them (higher limits with one).
    "ipinfo",
    "peeringdb",
    "mnemonic",
    "malpedia",
]

# Non-key configuration values shown inline with provider key rows in all UIs.
# Stored in keys.env so users can set them without editing environment variables.
# "before" means the entry appears just above the named provider's key row.
CONFIG_ENTRIES: list[dict] = [
    {
        "name": "dnsdb_root",
        "env_var": "DNSDB_API_ROOT",
        "display_name": "DNSDB API Root",
        "before": "dnsdb",
        "is_url": True,
        "description": (
            "Custom DNSDB API root URL, e.g. https://fsi-NNNN.dnsdb.info/dnsdb/v2. "
            "Leave blank to use the default public endpoint (https://api.dnsdb.info/dnsdb/v2)."
        ),
    },
    {
        "name": "censys_org",
        "env_var": "CENSYS_ORGANIZATION_ID",
        "display_name": "Censys Organization ID",
        "before": "censys",
        "pattern": r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$",
        "description": (
            "Censys Platform organization ID (UUID, shown in the Platform UI under your organization). "
            "Without it the API treats a paid PAT as a free account: no search, aggregate or history."
        ),
    },
]

# Lookup tables built once from CONFIG_ENTRIES
_CONFIG_BY_NAME: dict[str, dict] = {e["name"]: e for e in CONFIG_ENTRIES}
# provider → list of config entries that appear before that provider's key row
_CONFIG_BEFORE: dict[str, list[dict]] = {}
for _ce in CONFIG_ENTRIES:
    _CONFIG_BEFORE.setdefault(_ce.get("before", ""), []).append(_ce)

_TARGET_LABELS: dict[tuple[str, ...], str] = {
    ("ip", "domain", "url"): "IP · Domain · URL",
    ("ip", "domain"): "IP · Domain",
    ("ip", "asn"): "IP · ASN",
    ("ip", "domain", "url", "asn"): "IP · Domain · URL · ASN",
    ("ip",): "IP",
    ("domain", "url"): "Domain · URL",
    ("asn",): "ASN",
}


def _target_label(provider: str) -> str:
    spec = PROVIDER_SPECS.get(provider)
    if not spec:
        return ""
    return _TARGET_LABELS.get(tuple(spec.target_types), " · ".join(spec.target_types))


def _keys_dir() -> Path:
    # STEALTHOPS_KEYS_DIR lets WSL2 point at the Windows key store so both
    # the Windows and Linux binaries share the same keys.env file.
    # Set automatically by the installer; can also be set manually.
    override = os.environ.get("STEALTHOPS_KEYS_DIR")
    if override:
        return Path(override)
    if sys.platform == "win32":
        base = os.environ.get("LOCALAPPDATA", str(Path.home() / "AppData" / "Local"))
        return Path(base) / "StealthOps"
    return Path.home() / ".config" / "stealthops"


def _keys_file() -> Path:
    return _keys_dir() / "keys.env"


class KeyStoreError(OSError):
    """keys.env could not be read or written; the message says which and why."""


def _read_file(strict: bool = False) -> dict[str, str]:
    """keys.env as {VAR: value}.  A missing file is empty.  Any other failure is empty for
    readers, but raises KeyStoreError when strict (writers): rewriting the file from a
    failed read would drop every key in it."""
    path = _keys_file()
    try:
        text = path.read_text(encoding="utf-8-sig")
    except FileNotFoundError:
        return {}
    except Exception as exc:
        if strict:
            raise KeyStoreError(f"could not read {path}: {exc}") from exc
        return {}
    result: dict[str, str] = {}
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        key, _, value = line.partition("=")
        key = key.strip()
        value = value.strip()
        if key:
            result[key] = value
    return result


def _private_dir(path: Path) -> None:
    """Create the key folder owner-only (0700; Windows keeps its per-user ACLs)."""
    if not path.exists():
        path.mkdir(parents=True, exist_ok=True)
        try:
            os.chmod(path, 0o700)
        except OSError:
            pass


def atomic_write_text(path: Path, text: str, mode: int = 0o600) -> None:
    """Write via a unique temp file in the same folder + os.replace: readers never see a
    half-written file and two writers never share a temp name.  POSIX mode `mode`."""
    import tempfile
    fd, tmp = tempfile.mkstemp(prefix=f".{path.name}.", suffix=".tmp", dir=str(path.parent))
    try:
        with os.fdopen(fd, "w", encoding="utf-8", newline="\n") as fh:
            fh.write(text)
            fh.flush()
            os.fsync(fh.fileno())
        try:
            os.chmod(tmp, mode)
        except OSError:
            pass
        os.replace(tmp, path)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise


def _write_file(data: dict[str, str]) -> None:
    path = _keys_file()
    try:
        _private_dir(path.parent)
        lines = [f"{k}={v}" for k, v in sorted(data.items()) if v]
        atomic_write_text(path, "\n".join(lines) + ("\n" if lines else ""))
    except Exception as exc:
        raise KeyStoreError(f"could not save {path}: {exc}") from exc


def _primary_env_var(provider: str) -> str | None:
    spec = PROVIDER_SPECS.get(provider)
    if spec and spec.env_vars:
        return spec.env_vars[0]
    return OPTIONAL_KEY_ENV.get(provider)


def is_optional_key(provider: str) -> bool:
    spec = PROVIDER_SPECS.get(provider)
    return bool(provider in OPTIONAL_KEY_ENV and not (spec and spec.env_vars))


# keys.env wins over the environment.  The environment value a file value replaced is kept,
# so a key removed from keys.env (here or in another process) falls back to it.
_ENV_BEFORE_FILE: dict[str, str | None] = {}
_FROM_FILE: set[str] = set()


def _apply_file_value(env_var: str, value: str) -> None:
    if env_var not in _FROM_FILE:
        _ENV_BEFORE_FILE[env_var] = os.environ.get(env_var)
        _FROM_FILE.add(env_var)
    os.environ[env_var] = value


def _release_file_value(env_var: str) -> None:
    """keys.env no longer has a value: the environment variable it overrode (if any) is used again."""
    if env_var not in _FROM_FILE:
        return
    _FROM_FILE.discard(env_var)
    before = _ENV_BEFORE_FILE.pop(env_var, None)
    if before:
        os.environ[env_var] = before
    else:
        os.environ.pop(env_var, None)


def key_source(env_var: str) -> str | None:
    """Where the value in use comes from: 'keys.env', 'Windows env (WSL)', 'environment' or None."""
    if _read_file().get(env_var):
        return "keys.env"
    if not os.environ.get(env_var):
        return None
    return windows_source_label() if env_var in FROM_WINDOWS else "environment"


def precedence_lines(width: int = 100, indent: str = "  ") -> list[str]:
    """How keys.env and environment variables relate; shown by `providers` and the set-key wizard."""
    import textwrap
    if sys.platform == "win32":
        env_how = ('Windows: setx VIRUSTOTAL_API_KEY "<key>" (new windows see it) or System Properties > '
                   "Environment Variables; WSL reads them too")
    elif in_wsl():
        env_how = "export them in your shell profile; Windows user variables are read too"
    else:
        env_how = "export them in your shell profile or service unit"
    paras = [
        f"set-key saves to {_keys_file()}: the console, CLI, web dashboard and MCP server all read it, "
        "and it wins over environment variables.",
        f"Environment variables ({env_how}) suit keys shared with other tools; one is used when keys.env "
        "has no value for that provider.",
        "Several keys for one provider: comma-separated (key1,key2), in either place.",
    ]
    out: list[str] = []
    for para in paras:
        out.extend(textwrap.wrap(para, width=max(40, width - len(indent)), initial_indent=indent,
                                 subsequent_indent=indent + "  "))
    return out


# ---------------------------------------------------------------- WSL: Windows user env
# Keys kept as Windows user environment variables (HKCU\Environment) are invisible
# inside WSL. The Linux binary reads them through WSL interop (reg.exe), so every
# distro sees them without WSLENV or copies in ~/.bashrc. Never on native Linux.
# STEALTHOPS_WINDOWS_KEYS=off disables it.

WINDOWS_ENV_TTL = 30.0  # seconds: long-running processes re-read at most this often
_REG_LINE = re.compile(r"^\s{4}(\S+)\s{4}(REG_SZ|REG_EXPAND_SZ)\s{4}(.*)$")
_win_env_cache: tuple[float, dict[str, str]] | None = None
# Names this process took from the Windows user environment (for "key source" labels).
FROM_WINDOWS: set[str] = set()


def key_env_names() -> set[str]:
    """Every environment variable StealthOps reads a key or key-like setting from."""
    names = {v.upper() for spec in PROVIDER_SPECS.values() for v in spec.env_vars}
    names.update(OPTIONAL_KEY_ENV.values())
    names.update(e["env_var"].upper() for e in CONFIG_ENTRIES)
    return names


def _wanted_windows_name(name: str, names: set[str]) -> bool:
    return name in names or name.startswith("STEALTHOPS_BUDGET")


def in_wsl() -> bool:
    if not sys.platform.startswith("linux"):
        return False
    if os.environ.get("WSL_DISTRO_NAME") or os.environ.get("WSL_INTEROP"):
        return True
    try:
        return "microsoft" in Path("/proc/sys/kernel/osrelease").read_text().lower()
    except Exception:
        return False


def _reg_exe() -> str | None:
    import shutil
    found = shutil.which("reg.exe")
    if found:
        return found
    # appendWindowsPath=false in /etc/wsl.conf: try the usual mount point
    for candidate in ("/mnt/c/Windows/System32/reg.exe", "/c/Windows/System32/reg.exe"):
        if os.path.exists(candidate):
            return candidate
    return None


def windows_user_env(names: set[str] | None = None, fresh: bool = False) -> dict[str, str]:
    """Key variables from the Windows user environment (HKCU\\Environment): read with winreg on
    Windows (a shell opened before a key was added never inherited it) and through reg.exe inside
    WSL.  Empty elsewhere, when disabled, or on any error (never raises)."""
    global _win_env_cache
    if os.environ.get("STEALTHOPS_WINDOWS_KEYS", "").strip().lower() in ("off", "0", "false", "no"):
        return {}
    wsl = in_wsl()
    native = not wsl and sys.platform == "win32"
    if not native and not wsl:
        return {}
    names = {n.upper() for n in (names or key_env_names())}
    import time
    now = time.monotonic()
    if not fresh and _win_env_cache and now - _win_env_cache[0] < WINDOWS_ENV_TTL:
        allvars = _win_env_cache[1]
    elif native:
        allvars = {}
        try:
            import winreg
            with winreg.OpenKey(winreg.HKEY_CURRENT_USER, "Environment") as reg:
                i = 0
                while True:
                    try:
                        name, value, _ = winreg.EnumValue(reg, i)
                    except OSError:
                        break
                    i += 1
                    if isinstance(value, str) and value.strip():
                        allvars[name.upper()] = value.strip()
        except Exception:
            allvars = {}
        _win_env_cache = (now, allvars)
    else:
        allvars = {}
        exe = _reg_exe()
        if exe:
            try:
                import subprocess
                proc = subprocess.run([exe, "query", r"HKCU\Environment"], capture_output=True,
                                      timeout=5, stdin=subprocess.DEVNULL)
                if proc.returncode == 0:
                    for line in proc.stdout.decode("utf-8", errors="replace").splitlines():
                        m = _REG_LINE.match(line.rstrip("\r"))
                        if m and m.group(3).strip():
                            allvars[m.group(1).upper()] = m.group(3).strip()
            except Exception:
                allvars = {}
        _win_env_cache = (now, allvars)
    return {k: v for k, v in allvars.items() if _wanted_windows_name(k, names)}


def load_into_environ() -> None:
    """Inject file keys into os.environ. Existing env vars are not overwritten.
    Inside WSL, keys still missing are then taken from the Windows user environment
    (precedence: keys.env > process environment > Windows user environment: a keys.env
    value replaces an inherited variable, see _apply_file_value)."""
    for env_var, value in _read_file().items():
        if value:
            _apply_file_value(env_var, value)
    for env_var, value in windows_user_env().items():
        if env_var not in os.environ:
            os.environ[env_var] = value
            FROM_WINDOWS.add(env_var)


def sync_into_environ() -> None:
    """Re-read the keys file and overwrite os.environ with current values.

    Unlike load_into_environ, this always applies file values so that keys
    changed externally (web UI in another process, another terminal) are
    picked up immediately. Called on each console REPL iteration.
    """
    data = _read_file()
    for env_var, value in data.items():
        if value:
            _apply_file_value(env_var, value)
    for env_var in list(_FROM_FILE):
        if not data.get(env_var):
            _release_file_value(env_var)
    for env_var, value in windows_user_env().items():   # a key added since start-up (cached 30 s)
        if env_var not in os.environ:
            os.environ[env_var] = value
            FROM_WINDOWS.add(env_var)


def windows_source_label() -> str:
    return "Windows env (WSL)" if in_wsl() else "Windows env"


def set_key(provider: str, key: str) -> bool:
    """Save or clear a key. Returns False if provider is unknown or has no env var;
    raises KeyStoreError when keys.env can't be read or written (nothing changed then)."""
    env_var = _primary_env_var(provider)
    if not env_var:
        return False
    data = _read_file(strict=True)
    if key:
        data[env_var] = key
    else:
        data.pop(env_var, None)
    _write_file(data)
    if key:
        _apply_file_value(env_var, key)
    else:
        _release_file_value(env_var)
    return True


def delete_key(provider: str) -> bool:
    return set_key(provider, "")


def set_config(name: str, value: str) -> bool:
    """Save or clear a CONFIG_ENTRIES value by its name. Returns False if unknown."""
    entry = _CONFIG_BY_NAME.get(name)
    if not entry:
        return False
    env_var = entry["env_var"]
    value = str(value or "").strip()
    pattern = entry.get("pattern")
    if value and pattern and not re.match(pattern, value):
        return False
    data = _read_file(strict=True)
    if value:
        data[env_var] = value
    else:
        data.pop(env_var, None)
    _write_file(data)
    if value:
        _apply_file_value(env_var, value)
    else:
        _release_file_value(env_var)
    return True


def delete_config(name: str) -> bool:
    return set_config(name, "")


def get_config(name: str) -> dict:
    """Return info dict for a single CONFIG_ENTRIES value (includes value and source)."""
    entry = _CONFIG_BY_NAME.get(name)
    if not entry:
        return {}
    env_var = entry["env_var"]
    file_data = _read_file()
    file_value = file_data.get(env_var, "")
    env_value = os.environ.get(env_var, "")
    if file_value:
        source: str | None = "file"
        value = file_value
    elif env_value:
        source = "env"
        value = env_value
    else:
        source = None
        value = ""
    return {**entry, "value": value, "source": source}


def mask(value: str) -> str:
    if not value:
        return ""
    if len(value) <= 4:
        return "••••"
    return "••••••••" + value[-4:]


def get_all() -> dict[str, dict]:
    """Return key info for all key-bearing providers in WIZARD_ORDER.

    Each entry has: value, source ("env"|"file"|None), masked, display_name,
    env_var, target_label.
    source="env" means the key came from an environment variable not in the keys
    file — it is not editable via the UI.
    """
    file_data = _read_file()
    result: dict[str, dict] = {}
    for provider in WIZARD_ORDER:
        spec = PROVIDER_SPECS.get(provider)
        env_var = _primary_env_var(provider)
        if not spec or not env_var:
            continue
        file_value = file_data.get(env_var, "")
        env_value = os.environ.get(env_var, "")

        if file_value:
            source: str | None = "file"
            value = file_value
        elif env_value:
            source = "env"
            value = env_value
        else:
            source = None
            value = ""

        result[provider] = {
            "value": value,
            "source": source,
            "masked": mask(value),
            "display_name": spec.display_name,
            "env_var": env_var,
            "source_label": ("keys.env" if source == "file"
                             else windows_source_label() if source == "env" and env_var in FROM_WINDOWS
                             else "environment" if source == "env" else None),
            "optional": is_optional_key(provider),
            "target_label": _target_label(provider),
        }
    return result


def run_setup_wizard() -> None:
    """Walk through all providers interactively. Saves each key immediately;
    Ctrl+C stops early but keeps whatever was already saved."""
    print("")
    print("  StealthOps API Key Setup")
    print("  " + "─" * 38)
    import shutil
    for line in precedence_lines(shutil.get_terminal_size((100, 24)).columns):
        print(line)
    print("")
    print("  Press Enter to keep an existing value; a value typed here is saved to keys.env.")
    print("  Type 'done' to finish early, Ctrl+C to stop and keep saved keys.")
    print("")

    all_keys = get_all()
    changes = 0

    for provider in WIZARD_ORDER:
        # Config entries that appear before this provider's key row
        for cfg in _CONFIG_BEFORE.get(provider, []):
            cfg_info = get_config(cfg["name"])
            cfg_source = cfg_info.get("source")
            cfg_current = cfg_info.get("value", "")
            cfg_display = cfg["display_name"]
            if cfg_source == "env":
                suffix = f" [{cfg_current!r} from the environment]"
            else:
                suffix = f" [{cfg_current!r}]" if cfg_current else " [not set — blank uses default]"
            prompt = f"  {cfg_display} ({cfg['env_var']}){suffix}: "
            try:
                new_val = input(prompt).strip()
            except (EOFError, KeyboardInterrupt):
                print("")
                return
            if new_val.lower() == "done":
                return
            if new_val == "":
                continue
            try:
                saved = set_config(cfg["name"], new_val)
            except KeyStoreError as exc:
                print(f"  [not saved: {exc}]")
                continue
            if not saved:
                print("  [not saved — invalid format]")
                continue
            changes += 1
            print("  [saved]")

        info = all_keys.get(provider)
        if not info:
            continue

        source = info["source"]
        current = info["value"]
        display = info["display_name"]
        label = info["target_label"]

        if source == "env":
            suffix = f" [{mask(current)} from the environment]"
        else:
            suffix = f" [{mask(current)}]" if current else (" [not set — optional]" if info.get("optional")
                                                            else " [not set]")
        prompt = f"  {display} ({info['env_var']}; {label}){suffix}: "

        try:
            new_val = input(prompt).strip()
        except (EOFError, KeyboardInterrupt):
            print("")
            break

        if new_val.lower() == "done":
            break
        if new_val == "":
            continue

        try:
            set_key(provider, new_val)
        except KeyStoreError as exc:
            print(f"  [not saved: {exc}]")
            continue
        changes += 1
        print("  [saved]")

    print("")
    if changes:
        print(f"  {changes} key(s) saved.")
    else:
        print("  No changes made.")
    print("")
