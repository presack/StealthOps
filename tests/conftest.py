"""Shared fixtures: a network jail that records every outbound attempt.

Nothing in the test suite may reach the network.  The jail patches the three
places traffic can leave from (requests' Session.request, socket connect /
sendto, and getaddrinfo) and records where each attempt was headed.
"""

from __future__ import annotations

import json
import os
import socket
import sys
import threading
import time
from dataclasses import dataclass, field
from typing import Any, Callable
from urllib.parse import urlencode, urlparse

import pytest
import requests

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)


# ---------------------------------------------------------------------------
# Session-wide guard, below the per-test netjail: whatever thread it comes from (a background
# refresh left over from an earlier test included), a connection or name lookup for anything
# but loopback is refused and recorded, and the run fails at the end.  The netjail fixture
# still decides what a test sees; this only makes sure nothing slips past it.
# ---------------------------------------------------------------------------
_LOOPBACK_NAMES = {"localhost", "127.0.0.1", "::1", "", None}
NETWORK_ESCAPES: list[str] = []


def _is_loopback(host: Any) -> bool:
    if host in _LOOPBACK_NAMES:
        return True
    try:
        import ipaddress
        return ipaddress.ip_address(str(host).split("%")[0]).is_loopback
    except ValueError:
        return False


def _escape(kind: str, host: Any) -> OSError:
    where = os.environ.get("PYTEST_CURRENT_TEST", "outside a test").split(" (")[0]
    NETWORK_ESCAPES.append(f"{kind} {host} ({where}, thread {threading.current_thread().name})")
    return OSError(f"network disabled in tests ({kind} {host})")


_real_connect = socket.socket.connect
_real_connect_ex = socket.socket.connect_ex
_real_getaddrinfo = socket.getaddrinfo


def _guard_connect(self, address):  # noqa: ANN001, ANN202
    host = address[0] if isinstance(address, tuple) else None
    if isinstance(address, tuple) and not _is_loopback(host):
        raise _escape("connect", host)
    return _real_connect(self, address)


def _guard_connect_ex(self, address):  # noqa: ANN001, ANN202
    host = address[0] if isinstance(address, tuple) else None
    if isinstance(address, tuple) and not _is_loopback(host):
        raise _escape("connect", host)
    return _real_connect_ex(self, address)


def _guard_getaddrinfo(host, *args, **kwargs):  # noqa: ANN001, ANN202
    if not _is_loopback(host if not isinstance(host, bytes) else host.decode()):
        raise socket.gaierror(str(_escape("getaddrinfo", host)))
    return _real_getaddrinfo(host, *args, **kwargs)


socket.socket.connect = _guard_connect
socket.socket.connect_ex = _guard_connect_ex
socket.getaddrinfo = _guard_getaddrinfo


def pytest_sessionfinish(session: pytest.Session, exitstatus: int) -> None:
    if NETWORK_ESCAPES:
        print("\n\nNETWORK ACCESS ATTEMPTED DURING TESTS (refused):", file=sys.stderr)
        for line in sorted(set(NETWORK_ESCAPES))[:50]:
            print(f"  {line}", file=sys.stderr)
        session.exitstatus = 1


@dataclass
class Call:
    kind: str            # "http" | "socket" | "getaddrinfo"
    method: str
    url: str
    host: str
    proxies: dict | None = None


@dataclass
class NetJail:
    calls: list[Call] = field(default_factory=list)
    # responder(method, url, kwargs) -> requests.Response | Exception | None
    responder: Callable[[str, str, dict], Any] | None = None

    def hosts(self) -> set[str]:
        return {c.host for c in self.calls if c.host}

    def http_hosts(self) -> set[str]:
        return {c.host for c in self.calls if c.kind == "http"}

    def direct_http(self) -> list[Call]:
        return [c for c in self.calls if c.kind == "http" and not c.proxies]


def make_response(url: str, status: int = 404, body: Any = None, content_type: str = "application/json") -> requests.Response:
    resp = requests.Response()
    resp.status_code = status
    resp.url = url
    payload = {} if body is None else body
    resp._content = (json.dumps(payload) if not isinstance(payload, (bytes, str)) else payload)
    if isinstance(resp._content, str):
        resp._content = resp._content.encode()
    resp.headers["content-type"] = content_type
    resp.encoding = "utf-8"
    resp._content_consumed = True  # lets iter_content() stream the canned body
    return resp


@pytest.fixture
def netjail(monkeypatch: pytest.MonkeyPatch):  # noqa: ANN201 - generator fixture
    jail = NetJail()
    threads_before = set(threading.enumerate())

    def fake_request(self, method, url, params=None, **kwargs):  # noqa: ANN001
        full = url
        if params:
            full = f"{url}{'&' if '?' in url else '?'}{urlencode(params, doseq=True)}"
        proxies = kwargs.get("proxies") or None
        jail.calls.append(Call("http", str(method).upper(), full, urlparse(full).hostname or "", proxies))
        if jail.responder is not None:
            out = jail.responder(str(method).upper(), full, kwargs)
            if isinstance(out, BaseException):
                raise out
            if out is not None:
                return out
        return make_response(full)

    def fake_getaddrinfo(host, *args, **kwargs):  # noqa: ANN001
        jail.calls.append(Call("getaddrinfo", "", "", str(host)))
        raise socket.gaierror("network disabled in tests")

    real_bind = socket.socket.bind
    real_connect = socket.socket.connect
    bound: set[tuple] = set()

    def fake_bind(self, address):  # noqa: ANN001
        real_bind(self, address)
        try:
            bound.add(tuple(self.getsockname()[:2]))
        except OSError:
            pass

    def fake_connect(self, address):  # noqa: ANN001
        # Only in-process socket pairs (e.g. the Windows asyncio self-pipe) may
        # connect: the destination must be a socket this process just bound.
        if isinstance(address, tuple) and tuple(address[:2]) in bound:
            return real_connect(self, address)
        host = address[0] if isinstance(address, tuple) else str(address)
        jail.calls.append(Call("socket", "connect", "", str(host)))
        raise OSError("network disabled in tests")

    def fake_sendto(self, data, *args):  # noqa: ANN001
        address = args[-1]
        host = address[0] if isinstance(address, tuple) else str(address)
        jail.calls.append(Call("socket", "sendto", "", str(host)))
        raise OSError("network disabled in tests")

    monkeypatch.setattr(requests.sessions.Session, "request", fake_request)
    monkeypatch.setattr(socket, "getaddrinfo", fake_getaddrinfo)
    monkeypatch.setattr(socket.socket, "bind", fake_bind)
    monkeypatch.setattr(socket.socket, "connect", fake_connect)
    monkeypatch.setattr(socket.socket, "sendto", fake_sendto)
    yield jail
    # Code under test may leave worker threads running on purpose (network WHOIS races two
    # RDAP servers and doesn't wait for the slower one).  Let them finish while the jail is
    # still up: otherwise they hit the real network after teardown, or land in the next
    # test's recorded calls.
    deadline = time.monotonic() + 3.0
    for thread in set(threading.enumerate()) - threads_before:
        if thread is not threading.current_thread():
            thread.join(max(0.0, deadline - time.monotonic()))


class FakeTor:
    """Stand-in for TorEngine: no process, circuit state set by the test."""

    socks_host = "127.0.0.1"
    socks_port = 9150
    proxy_url = "socks5h://127.0.0.1:9150"

    def __init__(self, up: bool) -> None:
        self.up = up
        self.last_error = None if up else "tor down (test)"
        self.last_exit_ip = "185.220.101.1" if up else None
        self.verify_calls = 0

    def verify_circuit(self, timeout: int = 12, cached: bool = False, max_age: float | None = None) -> bool:
        self.verify_calls += 1
        return self.up

    circuit_key = "so-test"
    _exits = iter(f"185.220.101.{n}" for n in range(2, 250))

    @staticmethod
    def new_key() -> str:
        import secrets
        return "so-" + secrets.token_hex(8)

    def proxy_url_for(self, key=None) -> str:  # noqa: ANN001
        return f"socks5h://{key}:x@127.0.0.1:9150" if key else "socks5h://127.0.0.1:9150"

    def check_exit(self, key=None, timeout: int = 12) -> dict:  # noqa: ANN001
        self.checked_keys = getattr(self, "checked_keys", []) + [key]
        if not self.up:
            return {"ok": False, "exit_ip": None, "error": "tor down (test)"}
        return {"ok": True, "exit_ip": next(self._exits), "error": None}

    def new_circuit(self, timeout: int = 12) -> dict:
        if not self.up:
            return {"ok": False, "changed": False, "old_exit": None, "new_exit": None, "error": "tor down (test)",
                    "scope": "this process"}
        old, self.last_exit_ip = self.last_exit_ip, next(self._exits)
        return {"ok": True, "changed": True, "old_exit": old, "new_exit": self.last_exit_ip, "attempts": 1,
                "error": None, "scope": "this process"}

    def newnym(self, timeout: int = 12) -> dict:
        out = self.new_circuit(timeout)
        out["scope"] = "every program using this Tor"
        return out

    def ensure_tor(self) -> bool:
        return self.up

    def verification_age(self) -> float | None:
        return 1.0

    phase = None
    on_ready = None

    def warm_up_async(self, install_missing: bool = False, force_update: bool = False) -> bool:
        self.warm_calls = getattr(self, "warm_calls", []) + [(install_missing, force_update)]
        return False

    def has_tor_binary(self) -> bool:
        return True

    def status_text(self) -> str:
        return "available" if self.up else "unavailable"

    def wait_for_warm_up(self, timeout: float | None = None) -> None:
        pass

    def invalidate_verification(self) -> None:
        pass

    def is_proxy_running(self) -> bool:
        return self.up

    def is_verified(self) -> bool:
        return self.up

    def is_warming(self) -> bool:
        return False


@pytest.fixture
def tor_down() -> FakeTor:
    return FakeTor(up=False)


@pytest.fixture
def tor_up() -> FakeTor:
    return FakeTor(up=True)


@pytest.fixture
def isolated_env(monkeypatch: pytest.MonkeyPatch, tmp_path) -> None:  # noqa: ANN001
    """No real keys, no keystore, no cache file outside tmp."""
    for name in list(os.environ):
        upper = name.upper()
        if (upper.endswith(("_API_KEY", "_API_ID", "_API_SECRET", "_TOKEN"))
                or upper.startswith(("URLSCAN_", "VALIDIN_", "DNSDB_", "VIEWDNS_", "MXTOOLBOX_", "CENSYS_"))
                or upper.startswith("STEALTHOPS_BUDGET") or upper == "STEALTHOPS_SHODAN_SCAN_MAX_IPS"):
            monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("CACHE_PATH", str(tmp_path / "cache.db"))
    monkeypatch.setenv("STEALTHOPS_KEYS_DIR", str(tmp_path / "keys"))


@pytest.fixture(autouse=True)
def _no_windows_keys(monkeypatch: pytest.MonkeyPatch) -> None:
    """Tests run under WSL must never read the developer's real Windows keys via reg.exe."""
    from stealthops import keystore
    monkeypatch.setenv("STEALTHOPS_WINDOWS_KEYS", "off")
    monkeypatch.setattr(keystore, "_win_env_cache", None)
    monkeypatch.setattr(keystore, "FROM_WINDOWS", set())
    monkeypatch.setattr(keystore, "_FROM_FILE", set())         # keys.env overrides are per test
    monkeypatch.setattr(keystore, "_ENV_BEFORE_FILE", {})


@pytest.fixture(autouse=True)
def _no_tranco_spacing(monkeypatch: pytest.MonkeyPatch, tmp_path) -> None:  # noqa: ANN001
    """Tranco calls are spaced ~1 s apart in production; tests never reach the real API.
    Case exports go to the test's tmp folder, never ~/Downloads."""
    from stealthops.enrichment.providers import tranco
    monkeypatch.setattr(tranco, "MIN_INTERVAL", 0.0)
    # Some tests run lookup() without netjail (fake provider runs): keep the Tranco rank
    # off the network unless a test puts tranco.REAL_RANK back (under netjail).
    monkeypatch.setattr(tranco, "rank", lambda domain, proxies=None: {"source": "tranco", "domain": domain,
                                                                       "ranked": False})
    monkeypatch.setenv("STEALTHOPS_EXPORT_DIR", str(tmp_path / "exports"))


@pytest.fixture
def svc(isolated_env):  # noqa: ANN001
    """A service with no API keys and Tor up."""
    from stealthops.service import StealthService
    return StealthService(tor_engine=FakeTor(up=True), load_keystore=False, allow_active=True)


@pytest.fixture
def svc_keyed(isolated_env, monkeypatch):  # noqa: ANN001
    """A service with every fake API key set, a fresh budget ledger and Tor up."""
    from stealthops import budget
    from helpers import FAKE_KEYS
    from stealthops.service import StealthService
    for k, v in FAKE_KEYS.items():
        monkeypatch.setenv(k, v)
    budget._reset_for_tests()
    return StealthService(tor_engine=FakeTor(up=True), load_keystore=False, allow_active=True)


@pytest.fixture(autouse=True)
def _no_vt_quota_calls(monkeypatch: pytest.MonkeyPatch) -> None:
    """VirusTotal key quotas are read before VT calls; tests count calls, so the quota read is
    stubbed (unknown quota = configured limits, key order unchanged).  tests/test_vt_quota.py
    restores it."""
    from stealthops.enrichment.providers import virustotal
    monkeypatch.setattr(virustotal, "quotas", lambda key: {"error": "quota read disabled in tests"})
    from stealthops import budget
    budget.set_runtime_limits("virustotal", None)
    budget.set_runtime_limits("virustotal_search", None)


@pytest.fixture(autouse=True)
def _fresh_feed_caches(tmp_path_factory: pytest.TempPathFactory, monkeypatch: pytest.MonkeyPatch) -> None:
    """Reference lists (stealthops.feeds) live in memory and on disk: a fresh empty folder per
    test, no launch warm-up thread."""
    from stealthops import cloud_ranges, feeds
    monkeypatch.setenv("STEALTHOPS_FEEDS_DIR", str(tmp_path_factory.mktemp("feeds")))
    monkeypatch.setenv("STEALTHOPS_FEEDS_WARMUP", "off")
    feeds.reset()
    from stealthops.enrichment.providers import abusech, spamhaus
    spamhaus._feeds.clear()
    abusech._feodo.clear()
    abusech._sslbl.clear()
    from stealthops.enrichment.providers import torproject
    torproject._feeds.clear()
    # Cloud range lists: an empty in-memory set, so nothing downloads; tests that need ranges
    # call cloud_ranges.load_entries() with synthetic prefixes.
    cloud_ranges.reset()
    cloud_ranges.load_entries({})
    # No background loader either: a test that calls reset() and then lookup() would start a
    # refresh thread that outlives the test and downloads the real lists.
    monkeypatch.setattr(cloud_ranges, "ensure_loading", lambda: None)


@pytest.fixture(autouse=True)
def _no_update_check(monkeypatch: pytest.MonkeyPatch, tmp_path_factory: pytest.TempPathFactory) -> None:
    """cli.main() and the console start a background release check (api.github.com) and keep
    its state in the user profile: tests get neither."""
    from stealthops import updater
    monkeypatch.setattr(updater, "check_for_update_background", lambda *a, **k: None)
    from stealthops import cli
    monkeypatch.setattr(cli, "check_for_update_background", lambda *a, **k: None)
    state_dir = tmp_path_factory.mktemp("update_state")
    monkeypatch.setattr(updater, "_state_dir", lambda: state_dir)


@pytest.fixture(autouse=True)
def _no_user_env_keys(monkeypatch: pytest.MonkeyPatch) -> None:
    """Tests never read the developer's real Windows user-environment keys (HKCU\\Environment);
    tests of that path patch service._read_user_env themselves."""
    from stealthops import service
    monkeypatch.setattr(service, "_read_user_env", lambda names: {})
