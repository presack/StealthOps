"""Tor warm-up (the console never waits for Tor) and the shared circuit check."""

from __future__ import annotations

import threading
import time

import pytest

from conftest import FakeTor
from stealthops.tor_engine import TorEngine


def _tor_engine(monkeypatch, tmp_path, *, binary: bool, proxy: bool = False, start_ok: bool = True):  # noqa: ANN001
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
        eng, gate = _tor_engine(monkeypatch, tmp_path, binary=False)
        ready: list[tuple[bool, str]] = []
        eng.on_ready = lambda ok, msg: ready.append((ok, msg))
        started = time.monotonic()
        assert eng.warm_up_async(install_missing=True) is True
        assert time.monotonic() - started < 0.5  # returned at once
        for _ in range(3000):
            if eng.phase == "downloading Tor (50%)":
                break
            time.sleep(0.01)
        assert eng.status_text() == "Downloading tor (50%)..."
        gate.set()
        eng.wait_for_warm_up(5)
        assert eng.phase == "available" and ready == [(True, "exit 185.220.101.1")]
        assert eng.printed == []  # progress never printed over the prompt

    def test_without_install_missing_nothing_starts(self, monkeypatch, tmp_path) -> None:  # noqa: ANN001
        eng, _ = _tor_engine(monkeypatch, tmp_path, binary=False)
        assert eng.warm_up_async() is False and eng.phase == "not installed" and not eng.is_warming()

    def test_running_proxy_is_reported_and_failure_notified(self, monkeypatch, tmp_path) -> None:  # noqa: ANN001
        eng, _ = _tor_engine(monkeypatch, tmp_path, binary=True, proxy=True, start_ok=False)
        ready: list[tuple[bool, str]] = []
        eng.on_ready = lambda ok, msg: ready.append((ok, msg))
        eng.warm_up_async(install_missing=True)
        eng.wait_for_warm_up(5)
        assert ready == [(False, "tor failed to start (test)")] and eng.phase == "unavailable"

    def test_foreground_status_still_prints(self, monkeypatch, tmp_path) -> None:  # noqa: ANN001
        eng, _ = _tor_engine(monkeypatch, tmp_path, binary=True)
        eng._on_status("update check skipped (ttl)")
        assert eng.printed == ["update check skipped (ttl)"]


class TestCircuitCheck:
    """One failed request through Tor must not mark Tor down for every parallel strict-mode step."""

    def _engine(self, monkeypatch, tmp_path, answers):  # noqa: ANN001
        from stealthops.tor_engine import TorEngine
        eng = TorEngine(data_dir=tmp_path / "tor")
        calls: list[int] = []

        def check(timeout):  # noqa: ANN001
            calls.append(1)
            time.sleep(0.05)
            return answers[min(len(calls), len(answers)) - 1]
        monkeypatch.setattr(eng, "_verify_circuit_uncached", check)
        monkeypatch.setattr(eng, "_discover_active_proxy", lambda: True)
        return eng, calls

    def test_parallel_callers_share_one_check(self, monkeypatch, tmp_path) -> None:  # noqa: ANN001
        eng, calls = self._engine(monkeypatch, tmp_path, [True])
        results: list[bool] = []
        threads = [threading.Thread(target=lambda: results.append(eng.verify_circuit(cached=True))) for _ in range(8)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        assert results == [True] * 8 and len(calls) == 1

    def test_failed_check_is_retried_while_proxy_runs(self, monkeypatch, tmp_path) -> None:  # noqa: ANN001
        eng, calls = self._engine(monkeypatch, tmp_path, [False, True])
        assert eng.verify_circuit(cached=True) is True and len(calls) == 2

    def test_request_failure_keeps_good_check_while_proxy_runs(self, tmp_path) -> None:  # noqa: ANN001
        from stealthops.core_ops import QueryConfig, StealthQueryEngine
        tor = FakeTor(up=True)
        invalidated: list[int] = []
        tor.invalidate_verification = lambda: invalidated.append(1)
        eng = StealthQueryEngine(tor, QueryConfig(route_mode="strict", block_non_tor=True))
        tor.is_proxy_running = lambda: True
        eng._tor_failed()
        assert invalidated == []
        tor.is_proxy_running = lambda: False
        eng._tor_failed()
        assert invalidated == [1]

    def test_blocked_message_says_why(self) -> None:
        from stealthops.core_ops import QueryConfig, StealthQueryEngine
        eng = StealthQueryEngine(FakeTor(up=False), QueryConfig(route_mode="strict", block_non_tor=True))
        with pytest.raises(RuntimeError) as err:
            eng._proxies_for("dns")
        assert "tor down (test)" in str(err.value) and "'block off'" in str(err.value)
