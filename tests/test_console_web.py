"""Console `web`: background server command per install kind, and startup failures reported."""

from __future__ import annotations

import argparse
import subprocess
import sys

from stealthops import console


def _args() -> argparse.Namespace:
    return argparse.Namespace(host="127.0.0.1", port=5000, tor_update="auto", tor_update_manifest=None,
                              prefer_system_tor=False, mode=None)


def _capture(monkeypatch) -> list:  # noqa: ANN001
    calls: list = []
    real_popen = subprocess.Popen

    def fake_popen(cmd, **kw):  # noqa: ANN001, ANN202
        calls.append(cmd)
        return real_popen([sys.executable, "-c", "pass"], stderr=subprocess.PIPE)
    monkeypatch.setattr(console.subprocess, "Popen", fake_popen)
    return calls


def test_pip_install_uses_module(monkeypatch) -> None:  # noqa: ANN001
    calls = _capture(monkeypatch)
    monkeypatch.setattr(console.os.path, "isfile", lambda p: False)
    console.run_web_background(_args()).wait()
    assert calls[0][:3] == [sys.executable, "-m", "stealthops"] and "--web" in calls[0]


def test_source_checkout_uses_main_py(monkeypatch) -> None:  # noqa: ANN001
    calls = _capture(monkeypatch)
    console.run_web_background(_args()).wait()
    assert calls[0][1].endswith("main.py")


def test_startup_failure_is_reported() -> None:
    proc = subprocess.Popen([sys.executable, "-c", "import sys; sys.stderr.write('port in use\\n'); sys.exit(3)"],
                            stderr=subprocess.PIPE)
    import collections
    import threading
    proc.stderr_tail = collections.deque(maxlen=8)

    def drain() -> None:
        for raw in iter(proc.stderr.readline, b""):
            proc.stderr_tail.append(raw.decode().rstrip())
    threading.Thread(target=drain, daemon=True).start()
    reason = console.web_start_failure(proc, wait=5)
    assert reason == "exit code 3: port in use"


def test_running_server_is_not_a_failure() -> None:
    proc = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(5)"], stderr=subprocess.PIPE)
    try:
        assert console.web_start_failure(proc, wait=0.5) is None
    finally:
        proc.kill()
        proc.wait()
