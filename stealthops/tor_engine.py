"""Tor process lifecycle and connectivity helpers for StealthOps."""

from __future__ import annotations

import os
import re
import secrets
import shutil
import socket
import subprocess
import sys
import threading
import time
from pathlib import Path
from typing import Callable, Optional

import requests
# stem is imported where it's used (launching Tor, NEWNYM): ~60 ms off every start.

from stealthops.tor_updater import TorUpdater


class TorEngine:
    """Manage Tor detection, launch and connectivity verification."""

    def __init__(
        self,
        socks_host: str = "127.0.0.1",
        socks_port: int = 9050,
        control_port: int = 9051,
        data_dir: str | None = None,
        tor_update_mode: str = "auto",
        tor_update_manifest: str | None = None,
        prefer_system_tor: bool = False,
        update_ttl_hours: int = 24,
        status_callback: Callable[[str], None] | None = None,
    ) -> None:
        self.socks_host = socks_host
        self.socks_port = socks_port
        self.control_port = control_port
        self.data_dir = Path(data_dir) if data_dir else self._default_data_dir()
        self.process: Optional[subprocess.Popen] = None
        self.last_error: Optional[str] = None
        self.last_update_message: Optional[str] = None
        self.status_callback = status_callback
        # Circuit verification cache: (monotonic timestamp, result). verify_circuit()
        # costs a full Tor round trip (~2s), so callers on the query path pass
        # max_age to reuse a recent result instead of re-checking per request.
        self._verify_state: Optional[tuple[float, bool]] = None
        self._verify_lock = threading.Lock()
        # One uncached circuit check at a time: parallel strict-mode steps share its result
        # instead of each hitting check.torproject.org (one slow answer among several used
        # to be stored last and mark Tor down for everything for VERIFY_TTL_FAIL seconds).
        self._verify_flight = threading.Lock()
        # Serializes ensure_tor() so a background warm-up and an on-demand start
        # never launch two Tor processes.
        self._ensure_lock = threading.Lock()
        self.last_exit_ip: Optional[str] = None
        # Circuit isolation (v1.1.51): Tor's SocksPort isolates streams by SOCKS credentials
        # (IsolateSOCKSAuth, on by default), so every StealthOps process sends a random key
        # and gets circuits of its own: the console, MCP server, CLI runs and web UI don't
        # share exits with each other or with other programs on the same Tor.
        # new_circuit() swaps the key; newnym() is Tor's global NEWNYM.
        self.circuit_key: str = self.new_key()
        self._circuit_lock = threading.Lock()
        self._newnym_at = 0.0
        self._warm_thread: Optional[threading.Thread] = None
        # Background warm-up state for status lines: what Tor is doing right now
        # ("downloading Tor (45%)", "starting Tor", "available", "not installed", ...).
        self.phase: Optional[str] = None
        self._tls = threading.local()
        # Called once a background warm-up finishes: on_ready(ok, message).
        self.on_ready: Optional[Callable[[bool, str], None]] = None

        self.tor_update_mode = tor_update_mode
        self.prefer_system_tor = prefer_system_tor
        self.updater = TorUpdater(
            manifest_url=tor_update_manifest,
            ttl_hours=update_ttl_hours,
            status_callback=self._on_status,
        )

    def _on_status(self, message: str) -> None:
        self.last_update_message = message
        low = message.lower()
        if low.startswith("downloading tor bundle"):
            detail = message.split(":", 1)[1].strip() if ":" in message else ""
            pct = re.search(r"\((\d+%)\)", detail)
            self.phase = f"downloading Tor ({pct.group(1)})" if pct else "downloading Tor"
        elif low.startswith("download complete"):
            self.phase = "installing Tor"
        if getattr(self._tls, "background", False):
            return  # a background warm-up never prints over the console prompt
        if not self.status_callback:
            return
        try:
            self.status_callback(message)
        except Exception:
            pass

    @property
    def proxy_url(self) -> str:
        return self.proxy_url_for(self.circuit_key)

    @staticmethod
    def new_key() -> str:
        return "so-" + secrets.token_hex(8)

    def proxy_url_for(self, key: str | None = None) -> str:
        """SOCKS URL for a circuit key: requests with the same key share circuits, a new key gets
        new ones (the password is ignored by Tor; only the pair isolates)."""
        base = f"{self.socks_host}:{self.socks_port}"
        return f"socks5h://{key}:x@{base}" if key else f"socks5h://{base}"

    NEWNYM_SPACING = 10.0   # Tor ignores NEWNYM more often than about every 10 s
    NEW_CIRCUIT_ATTEMPTS = 3

    def check_exit(self, key: str | None = None, timeout: int = 12) -> dict:
        """{ok, exit_ip, error} for one circuit key (default: this process's key), via
        check.torproject.org through that circuit.  Never touches the shared verification cache."""
        if not self._discover_active_proxy():
            return {"ok": False, "exit_ip": None, "error": "tor proxy unavailable"}
        proxy = self.proxy_url_for(key or self.circuit_key)
        try:
            resp = requests.get("https://check.torproject.org/api/ip", proxies={"http": proxy, "https": proxy},
                                timeout=timeout)
            resp.raise_for_status()
            payload = resp.json()
        except (Exception, KeyboardInterrupt) as exc:  # pragma: no cover - network dependent
            return {"ok": False, "exit_ip": None, "error": f"tor circuit check failed: {type(exc).__name__}"}
        ip = str(payload.get("IP") or "") or None
        if not payload.get("IsTor"):
            return {"ok": False, "exit_ip": ip, "error": "proxy reachable but did not verify as tor"}
        return {"ok": True, "exit_ip": ip, "error": None}

    def _local_only(self) -> str | None:
        if self.socks_host not in ("127.0.0.1", "localhost", "::1"):
            return f"refusing: Tor at {self.socks_host} is not local"
        return None

    def new_circuit(self, timeout: int = 12) -> dict:
        """New circuits for this process only: swap the SOCKS isolation key and check the new exit.
        No rate limit, no effect on other programs.  A new circuit can land on the same exit by
        chance: up to NEW_CIRCUIT_ATTEMPTS keys are tried, then changed=False is reported.  On
        failure the old key stays (nothing is ever sent outside Tor)."""
        problem = self._local_only()
        if problem:
            return {"ok": False, "changed": False, "old_exit": self.last_exit_ip, "new_exit": None,
                    "error": problem, "scope": "this process"}
        with self._circuit_lock:
            old = self.last_exit_ip
            if old is None:
                first = self.check_exit(self.circuit_key, timeout)
                old = first.get("exit_ip") if first.get("ok") else None
            result = {"ok": False, "changed": False, "old_exit": old, "new_exit": None, "attempts": 0,
                      "error": None, "scope": "this process"}
            for attempt in range(1, self.NEW_CIRCUIT_ATTEMPTS + 1):
                key = self.new_key()
                got = self.check_exit(key, timeout)
                result["attempts"] = attempt
                if not got.get("ok"):
                    result["error"] = got.get("error")
                    continue
                self.circuit_key = key
                self.last_exit_ip = got["exit_ip"]
                self.last_error = None
                with self._verify_lock:
                    self._verify_state = (time.monotonic(), True)
                result.update(ok=True, error=None, new_exit=got["exit_ip"],
                              changed=bool(old) and got["exit_ip"] != old)
                if result["changed"] or old is None:
                    break
            return result

    def newnym(self, timeout: int = 12) -> dict:
        """Tor's NEWNYM over the local control port (cookie auth): new circuits for EVERY program
        using this Tor.  Spaced at least NEWNYM_SPACING s apart; if the exit is unchanged it waits and
        tries once more, then reports changed=False.  Never raises; never opens a non-Tor route."""
        out = {"ok": False, "changed": False, "old_exit": self.last_exit_ip, "new_exit": None, "signals": 0,
               "error": None, "scope": "every program using this Tor"}
        problem = self._local_only()
        if problem or not self._discover_active_proxy():
            out["error"] = problem or "tor proxy unavailable"
            return out
        try:
            from stem import Signal
            from stem.control import Controller

            with Controller.from_port(address="127.0.0.1", port=self.control_port) as controller:
                controller.authenticate()
                for attempt in (1, 2):
                    wait = self.NEWNYM_SPACING - (time.monotonic() - self._newnym_at)
                    try:
                        wait = max(wait, float(controller.get_newnym_wait()))
                    except Exception:
                        pass
                    if wait > 0:
                        time.sleep(min(wait, self.NEWNYM_SPACING))
                    controller.signal(Signal.NEWNYM)
                    self._newnym_at = time.monotonic()
                    out["signals"] = attempt
                    self.invalidate_verification()
                    ok = self.verify_circuit(timeout=timeout)
                    out.update(ok=ok, new_exit=self.last_exit_ip if ok else None,
                               error=None if ok else self.last_error)
                    if not ok:
                        break
                    out["changed"] = bool(out["old_exit"]) and out["new_exit"] != out["old_exit"]
                    if out["changed"] or not out["old_exit"]:
                        break
        except Exception as exc:
            out["error"] = (f"control port 127.0.0.1:{self.control_port}: {type(exc).__name__}: "
                            f"{str(exc)[:200]}")
        return out

    new_identity = newnym  # Tor Browser's "New Identity" is NEWNYM

    @staticmethod
    def _default_data_dir() -> Path:
        if os.name == "nt":
            base = os.environ.get("LOCALAPPDATA", str(Path.home() / "AppData" / "Local"))
            return Path(base) / "StealthOps" / "tor_data"
        xdg = os.environ.get("XDG_DATA_HOME")
        base = Path(xdg) if xdg else Path.home() / ".local" / "share"
        return base / "stealthops" / "tor_data"

    @staticmethod
    def _app_base_dir() -> Path:
        if getattr(sys, "frozen", False):
            return Path(sys.executable).resolve().parent
        return Path.cwd()

    def _port_open(self, host: str, port: int, timeout: float = 0.8) -> bool:
        try:
            with socket.create_connection((host, port), timeout=timeout):
                return True
        except OSError:
            return False

    def _discover_active_proxy(self) -> bool:
        preferred_ports = [self.socks_port, 9150, 9050]
        seen: set[int] = set()
        for port in preferred_ports:
            if port in seen:
                continue
            seen.add(port)
            if self._port_open(self.socks_host, port):
                self.socks_port = port
                # Typical Tor Browser / Tor daemon defaults.
                self.control_port = 9151 if port == 9150 else 9051
                self.last_update_message = f"using existing tor socks proxy on {self.socks_host}:{port}"
                return True
        return False

    def is_proxy_running(self) -> bool:
        return self._discover_active_proxy()

    def _system_tor_candidates(self) -> list[Path]:
        candidates: list[Path] = []

        path_hit = shutil.which("tor")
        if path_hit:
            candidates.append(Path(path_hit))

        if os.name == "nt":
            candidates.extend(
                [
                    Path(os.environ.get("ProgramFiles", "C:/Program Files")) / "Tor Browser" / "Browser" / "TorBrowser" / "Tor" / "tor.exe",
                    Path(os.environ.get("ProgramFiles", "C:/Program Files")) / "Tor" / "tor.exe",
                    Path(os.environ.get("ProgramFiles(x86)", "C:/Program Files (x86)")) / "Tor" / "tor.exe",
                ]
            )

        return [p for p in candidates if p.exists()]

    def _bundled_tor_path(self) -> Path | None:
        base = self._app_base_dir()
        candidates = [
            base / "tor" / "tor.exe",
            base / "tor" / "tor",
            base / "bin" / "tor.exe",
            base / "bin" / "tor",
        ]

        meipass = getattr(sys, "_MEIPASS", None)
        if meipass:
            root = Path(meipass)
            candidates.extend(
                [
                    root / "tor" / "tor.exe",
                    root / "tor" / "tor",
                    root / "bin" / "tor.exe",
                    root / "bin" / "tor",
                ]
            )

        for candidate in candidates:
            if candidate.exists():
                return candidate
        return None

    def _select_tor_binary(self) -> Optional[str]:
        env_tor = os.environ.get("TOR_PATH")
        if env_tor and Path(env_tor).exists():
            self.last_update_message = "using TOR_PATH override"
            return env_tor

        system_candidates = self._system_tor_candidates()
        system_tor = str(system_candidates[0]) if system_candidates else None

        managed_tor = self.updater.managed_tor_exe
        if not managed_tor.exists():
            bundled = self._bundled_tor_path()
            if bundled:
                bootstrapped = self.updater.bootstrap_from_bundle(bundled.parent)
                if bootstrapped:
                    managed_tor = bootstrapped
                    self.last_update_message = "bootstrapped managed tor from bundled runtime"

        managed_exists = managed_tor.exists()

        selected: str | None
        if self.prefer_system_tor and system_tor:
            selected = system_tor
            self.last_update_message = "using system tor"
        elif managed_exists:
            selected = str(managed_tor)
        elif system_tor:
            selected = system_tor
            self.last_update_message = "using system tor (managed runtime unavailable)"
        else:
            selected = None

        if selected and Path(selected) == managed_tor:
            update_result = self.updater.maybe_update(mode=self.tor_update_mode)
            self.last_update_message = update_result.message
            if update_result.updated and self.updater.managed_tor_exe.exists():
                selected = str(self.updater.managed_tor_exe)

        return selected

    def start_tor(self, timeout: int = 120) -> bool:
        if self._discover_active_proxy():
            self.last_error = None
            return True

        tor_cmd = self._select_tor_binary()
        if not tor_cmd:
            self.last_error = "tor binary not found (set TOR_PATH, install tor, or bundle tor runtime)"
            return False

        self.data_dir.mkdir(parents=True, exist_ok=True)

        if os.name != "nt":
            return self._start_tor_posix(tor_cmd, timeout)

        try:
            from stem.process import launch_tor_with_config

            self.process = launch_tor_with_config(
                config={
                    "SocksPort": str(self.socks_port),
                    "ControlPort": str(self.control_port),
                    "DataDirectory": str(self.data_dir.resolve()),
                    "CookieAuthentication": "1",
                },
                tor_cmd=tor_cmd,
                take_ownership=True,
            )
        except Exception as exc:  # pragma: no cover - depends on runtime tor env
            self.last_error = f"failed launching tor: {exc}"
            return False

        for _ in range(20):
            if self.is_proxy_running():
                self.last_error = None
                return True
            time.sleep(0.5)

        self.last_error = "tor launched but SOCKS port never became reachable"
        return False

    def _start_tor_posix(self, tor_cmd: str, timeout: int) -> bool:
        """Launch Tor on Linux/macOS without stem's bootstrap watcher.

        Uses a direct subprocess so we can set LD_LIBRARY_PATH (the Tor
        Expert Bundle ships libcrypto/libssl alongside the binary and needs
        $ORIGIN resolution to work; some WSL2 configurations break that),
        capture real stderr on failure, and poll the SOCKS port ourselves.
        """
        tor_dir = Path(tor_cmd).parent
        env = os.environ.copy()
        existing_ldpath = env.get("LD_LIBRARY_PATH", "")
        env["LD_LIBRARY_PATH"] = (
            f"{tor_dir}:{existing_ldpath}" if existing_ldpath else str(tor_dir)
        )

        try:
            self.process = subprocess.Popen(
                [
                    tor_cmd,
                    "--SocksPort", str(self.socks_port),
                    "--ControlPort", str(self.control_port),
                    "--DataDirectory", str(self.data_dir.resolve()),
                    "--CookieAuthentication", "1",
                    # Exit when StealthOps exits (stem's take_ownership does this on Windows).
                    "__OwningControllerProcess", str(os.getpid()),
                    "--quiet",
                ],
                stdout=subprocess.DEVNULL,
                stderr=subprocess.PIPE,
                env=env,
            )
        except Exception as exc:
            self.last_error = f"failed launching tor: {exc}"
            return False

        deadline = time.time() + timeout
        while time.time() < deadline:
            if self._port_open(self.socks_host, self.socks_port):
                self.last_error = None
                return True
            if self.process.poll() is not None:
                try:
                    raw = self.process.stderr.read().decode("utf-8", errors="replace").strip()
                    detail = raw[-300:] if raw else "no output captured"
                except Exception:
                    detail = "could not read stderr"
                self.last_error = f"tor exited early: {detail}"
                return False
            time.sleep(0.5)

        try:
            self.process.kill()
        except Exception:
            pass
        self.last_error = "tor did not open SOCKS port within timeout"
        return False

    # Successful verifications are reused for VERIFY_TTL_OK seconds; failures for
    # VERIFY_TTL_FAIL (short, so a Tor that just finished bootstrapping is picked up).
    VERIFY_TTL_OK = 300.0
    VERIFY_TTL_FAIL = 30.0

    def invalidate_verification(self) -> None:
        """Forget the cached circuit check (call after a Tor-routed request fails)."""
        with self._verify_lock:
            self._verify_state = None

    def verify_circuit(self, timeout: int = 12, cached: bool = False, max_age: float | None = None) -> bool:
        """Check that the SOCKS proxy is a working Tor circuit.

        cached=True reuses a recent result (see VERIFY_TTL_OK / VERIFY_TTL_FAIL);
        the default always performs a fresh check (status commands, startup).
        max_age (seconds) caps how old a reused *successful* check may be —
        the MCP path uses a short cap before every active operation.
        """
        if cached:
            # A background warm-up is bringing Tor up: wait for it rather than
            # reporting "down" and letting the caller fall back to direct.
            warm = self._warm_thread
            if warm is not None and warm.is_alive() and warm is not threading.current_thread():
                # A first-time download can take a while on slow links.
                warm.join(timeout=timeout + (600 if "download" in str(self.phase or "") else 120))
            hit = self._fresh_verification(max_age)
            if hit is not None:
                return hit
        asked = time.monotonic()
        with self._verify_flight:
            if cached:
                with self._verify_lock:
                    state = self._verify_state
                if state is not None and state[0] >= asked:
                    return state[1]  # another thread checked while we waited: share its answer
            result = self._verify_circuit_uncached(timeout)
            if not result and self._discover_active_proxy():
                # The proxy is up: one failed check is usually a slow exit or a hiccup at
                # check.torproject.org, not a dead Tor.  Ask once more before saying "down".
                result = self._verify_circuit_uncached(timeout)
            with self._verify_lock:
                self._verify_state = (time.monotonic(), result)
        return result

    def _fresh_verification(self, max_age: float | None) -> bool | None:
        with self._verify_lock:
            state = self._verify_state
        if state is None:
            return None
        age = time.monotonic() - state[0]
        ttl_ok = self.VERIFY_TTL_OK if max_age is None else min(self.VERIFY_TTL_OK, max_age)
        return state[1] if age <= (ttl_ok if state[1] else self.VERIFY_TTL_FAIL) else None

    def _verify_circuit_uncached(self, timeout: int) -> bool:
        if not self._discover_active_proxy():
            self.last_error = "tor proxy unavailable"
            return False

        proxies = {"http": self.proxy_url, "https": self.proxy_url}
        try:
            resp = requests.get(
                "https://check.torproject.org/api/ip",
                proxies=proxies,
                timeout=timeout,
            )
            resp.raise_for_status()
            payload = resp.json()
            is_tor = bool(payload.get("IsTor"))
            self.last_exit_ip = str(payload.get("IP") or "") or None
            if not is_tor:
                self.last_error = "proxy reachable but did not verify as tor"
            else:
                self.last_error = None
            return is_tor
        except (Exception, KeyboardInterrupt) as exc:  # pragma: no cover - network dependent
            self.last_error = f"tor circuit verification failed: {exc}"
            return False

    def ensure_tor(self) -> bool:
        with self._ensure_lock:
            if self.is_verified() and self.is_proxy_running():
                return True  # recently verified (e.g. by the background warm-up)
            if self.is_proxy_running() and self.verify_circuit():
                return True

            started = self.start_tor()
            if not started:
                return False

            return self.verify_circuit()

    def has_tor_binary(self) -> bool:
        """Is any Tor binary available?  Cheap: no update check, no network."""
        env_tor = os.environ.get("TOR_PATH")
        if env_tor and Path(env_tor).exists():
            return True
        if self.updater.managed_tor_exe.exists() or self._bundled_tor_path():
            return True
        return bool(self._system_tor_candidates())

    def status_text(self) -> str:
        """One-line Tor state for status displays (no network)."""
        if self.is_warming():
            return f"{(self.phase or 'starting Tor').capitalize()}..."
        if self.is_verified():
            return "available"
        return self.phase or ("not started" if self.has_tor_binary() else "not installed")

    def wait_for_warm_up(self, timeout: float | None = None) -> None:
        warm = self._warm_thread
        if warm is not None and warm.is_alive() and warm is not threading.current_thread():
            warm.join(timeout=timeout)

    def is_warming(self) -> bool:
        warm = self._warm_thread
        return warm is not None and warm.is_alive()

    def verification_age(self) -> float | None:
        """Seconds since the last circuit check (None if never checked)."""
        with self._verify_lock:
            state = self._verify_state
        return None if state is None else time.monotonic() - state[0]

    def is_verified(self) -> bool:
        """Last circuit check succeeded and is still fresh (no network call)."""
        with self._verify_lock:
            state = self._verify_state
        return bool(state and state[1] and time.monotonic() - state[0] <= self.VERIFY_TTL_OK)

    def warm_up_async(self, install_missing: bool = False, force_update: bool = False) -> bool:
        """Bring Tor up on a daemon thread so the caller (the console prompt) never waits.

        Everything slow happens on the thread: the daily update check, a bundle
        download, starting Tor and verifying the circuit.  The main thread only
        checks for a running proxy or a Tor binary (no network).  With
        install_missing=True a missing Tor is downloaded (managed runtime,
        SHA-256 verified); otherwise phase becomes "not installed" and nothing
        starts.  Progress is kept in `phase` (never printed from the thread);
        `on_ready(ok, message)` fires when it finishes.  Returns True if a
        warm-up is running.
        """
        if self.is_warming():
            return True
        running = self.is_proxy_running()
        have_binary = running or self.has_tor_binary()
        if not have_binary and not install_missing:
            self.phase = "not installed"
            return False
        self.phase = ("Tor running, verifying" if running
                      else "downloading Tor" if (not have_binary or force_update) else "starting Tor")

        def work() -> None:
            self._tls.background = True
            ok = False
            try:
                if force_update or not have_binary:
                    message = self.manage_tor_runtime(force_update=True)
                    if not self.has_tor_binary():
                        self.last_error = f"tor install failed: {message}"
                        self.phase = "install failed"
                        return
                if not running:
                    self.phase = "starting Tor"
                ok = self.ensure_tor()
                self.phase = "available" if ok else "unavailable"
            except Exception as exc:  # pragma: no cover - runtime dependent
                self.last_error = f"tor warm-up failed: {exc}"
                self.phase = "unavailable"
            finally:
                self._tls.background = False
                callback = self.on_ready
                if callback:
                    try:
                        callback(ok, (f"exit {self.last_exit_ip}" if ok and self.last_exit_ip else
                                      "ready" if ok else (self.last_error or "unavailable")))
                    except Exception:
                        pass

        self._warm_thread = threading.Thread(target=work, name="tor-warmup", daemon=True)
        self._warm_thread.start()
        return True

    def manage_tor_runtime(self, force_update: bool = False) -> str:
        messages: list[str] = []

        managed_tor = self.updater.managed_tor_exe
        no_bundle_available = False
        if not managed_tor.exists():
            bundled = self._bundled_tor_path()
            if bundled:
                installed = self.updater.bootstrap_from_bundle(bundled.parent)
                if installed:
                    messages.append("managed tor bootstrapped from bundled runtime")
            else:
                no_bundle_available = True

        mode = "force" if force_update else self.tor_update_mode
        update_result = self.updater.maybe_update(mode=mode)
        if update_result.message:
            messages.append(update_result.message)

        managed_after_update = self.updater.managed_tor_exe.exists()
        if no_bundle_available and not managed_after_update:
            messages.append("no bundled tor runtime found")
            messages.append("provide bundled tor files, set TOR_PATH, or allow official source download")
            messages.append("updater can also attempt official torproject.org source when no manifest is provided")

        tor_ok = self.ensure_tor()
        messages.append("tor verified" if tor_ok else f"tor unavailable: {self.last_error or 'unknown error'}")

        self.last_update_message = "; ".join(messages)
        return self.last_update_message

    PREVIEW_TTL_OK = 6 * 3600
    PREVIEW_TTL_FAIL = 600

    def preview_update_source(self, refresh: bool = False) -> str:
        """Text for the web UI's Tor update note.  Resolving it fetches the Tor Project's download
        index (several seconds), so the answer is kept: 6 h when it worked, 10 min when it failed.
        The web home page used to pay that cost on every load."""
        cached = getattr(self, "_preview_cache", None)
        now = time.monotonic()
        if cached and not refresh and now < cached[0]:
            return cached[1]
        try:
            candidate = self.updater.preview_update_source()
            text = f"Ready to download Tor {candidate['version']} from: {candidate['download_url']}"
            ttl = self.PREVIEW_TTL_OK
        except Exception as exc:
            text = f"Unable to resolve update source: {exc}"
            ttl = self.PREVIEW_TTL_FAIL
        self._preview_cache = (now + ttl, text)
        return text

    def stop_tor(self) -> None:
        if self.process is None:
            return
        try:
            self.process.terminate()
            self.process.wait(timeout=8)
        except Exception:
            try:
                self.process.kill()
            except Exception:
                pass
        finally:
            self.process = None
