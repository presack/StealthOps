"""v1.1.36: console never waits for Tor; headers flow; target contact never falls back to direct."""

from __future__ import annotations

import argparse
import threading
import time

import pytest

from conftest import FakeTor
from tor_engine import TorEngine


def _engine(monkeypatch, tmp_path, *, binary: bool, proxy: bool = False, start_ok: bool = True):  # noqa: ANN001
    eng = TorEngine(data_dir=tmp_path / "tor", status_callback=lambda m: printed.append(m))
    printed: list[str] = []
    eng.printed = printed  # type: ignore[attr-defined]
    state = {"binary": binary}
    gate = threading.Event()
    monkeypatch.setattr(eng, "has_tor_binary", lambda: state["binary"])
    monkeypatch.setattr(eng, "is_proxy_running", lambda: proxy)

    def install(force_update: bool = False) -> str:
        eng._on_status("downloading tor bundle: 7.0 / 14.0 MB (50%)")
        gate.wait(5)
        eng._on_status("download complete: 14.0 MB")
        state["binary"] = True
        return "installed tor 15.0"

    def ensure() -> bool:
        if start_ok:
            eng.last_exit_ip = "185.220.101.1"
        else:
            eng.last_error = "tor failed to start (test)"
        return start_ok

    monkeypatch.setattr(eng, "manage_tor_runtime", install)
    monkeypatch.setattr(eng, "ensure_tor", ensure)
    return eng, gate


class TestWarmUp:
    def test_missing_tor_downloads_in_background(self, monkeypatch, tmp_path) -> None:  # noqa: ANN001
        eng, gate = _engine(monkeypatch, tmp_path, binary=False)
        ready: list[tuple[bool, str]] = []
        eng.on_ready = lambda ok, msg: ready.append((ok, msg))
        started = time.monotonic()
        assert eng.warm_up_async(install_missing=True) is True
        assert time.monotonic() - started < 0.5  # returned at once
        for _ in range(100):
            if eng.phase == "downloading Tor (50%)":
                break
            time.sleep(0.01)
        assert eng.status_text() == "Downloading tor (50%)..."
        gate.set()
        eng.wait_for_warm_up(5)
        assert eng.phase == "available" and ready == [(True, "exit 185.220.101.1")]
        assert eng.printed == []  # progress never printed over the prompt

    def test_without_install_missing_nothing_starts(self, monkeypatch, tmp_path) -> None:  # noqa: ANN001
        eng, _ = _engine(monkeypatch, tmp_path, binary=False)
        assert eng.warm_up_async() is False and eng.phase == "not installed" and not eng.is_warming()

    def test_running_proxy_is_reported_and_failure_notified(self, monkeypatch, tmp_path) -> None:  # noqa: ANN001
        eng, _ = _engine(monkeypatch, tmp_path, binary=True, proxy=True, start_ok=False)
        ready: list[tuple[bool, str]] = []
        eng.on_ready = lambda ok, msg: ready.append((ok, msg))
        eng.warm_up_async(install_missing=True)
        eng.wait_for_warm_up(5)
        assert ready == [(False, "tor failed to start (test)")] and eng.phase == "unavailable"

    def test_foreground_status_still_prints(self, monkeypatch, tmp_path) -> None:  # noqa: ANN001
        eng, _ = _engine(monkeypatch, tmp_path, binary=True)
        eng._on_status("update check skipped (ttl)")
        assert eng.printed == ["update check skipped (ttl)"]


class TestTargetNeverDirect:
    def test_headers_not_sent_when_tor_down(self, netjail, tor_down) -> None:  # noqa: ANN001
        from core_ops import QueryConfig, StealthQueryEngine
        eng = StealthQueryEngine(tor_down, QueryConfig(route_mode="stealth", block_non_tor=False))
        out = eng.header_inspect("https://evil-target.example/")
        assert "never falls back" in out["header_error"] and netjail.calls == []

    def test_dns_fallback_unchanged(self, tor_down) -> None:  # noqa: ANN001
        from core_ops import QueryConfig, StealthQueryEngine
        eng = StealthQueryEngine(tor_down, QueryConfig(route_mode="strict", block_non_tor=False))
        assert eng._proxies_for("dns") is None  # still falls back (with a warning) for DNS


def _console(monkeypatch, capsys, tor, lines):  # noqa: ANN001
    import console
    feed = iter(lines)
    monkeypatch.setattr("builtins.input", lambda prompt="": next(feed))
    monkeypatch.setattr(console.os, "system", lambda cmd: 0)
    args = argparse.Namespace(mode="stealth", json=False, block_non_tor=False, headers=False, enrich="off",
                              no_color=True, install_tor=False)
    assert console.run_console(args, tor) == 0
    return capsys.readouterr().out


class TestConsoleFlow:
    def test_banner_without_waiting_and_headers_on(self, netjail, isolated_env, monkeypatch, capsys) -> None:  # noqa: ANN001
        tor = FakeTor(up=False)
        out = _console(monkeypatch, capsys, tor, ["headers on", "headers", "exit"])
        assert tor.warm_calls[0] == (True, False)  # background warm-up with install, at startup
        assert "http headers: on, via Tor in the background (Tor unavailable" in out
        assert "never sent direct" in out
        assert "usage: headers" in out  # no query yet: nothing to fetch
        assert not [c for c in netjail.calls if "evil-target" in (c.url + c.host)]

    def test_headers_fetches_last_target(self, netjail, isolated_env, monkeypatch, capsys) -> None:  # noqa: ANN001
        import console
        tor = FakeTor(up=True)
        monkeypatch.setattr(console, "execute_query", lambda *a, **k: (0, {"target": "evil-target.example"}))
        fetched: list[str] = []
        from core_ops import StealthQueryEngine
        monkeypatch.setattr(StealthQueryEngine, "header_inspect",
                            lambda self, url: fetched.append(url) or {"url": url, "status_code": 200, "headers": {}})
        out = _console(monkeypatch, capsys, tor, ["evil-target.example", "headers on", "headers", "exit"])
        assert "'headers' fetches them for evil-target.example now" in out
        assert "fetching via Tor in the background (Tor available)" in out
        for _ in range(100):
            if fetched:
                break
            time.sleep(0.01)
        assert fetched == ["evil-target.example"]
