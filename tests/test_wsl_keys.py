"""Inside WSL the Linux binary reads keys from the Windows user environment via reg.exe."""

from __future__ import annotations

import os
import subprocess

import pytest

from stealthops import keystore

VT = "vt-key-from-windows-0000"
SH = "shodan-key-from-windows-1111"

REG_OUTPUT = (
    "\r\n"
    "HKEY_CURRENT_USER\\Environment\r\n"
    "    Path    REG_EXPAND_SZ    C:\\Users\\someone\\bin;%USERPROFILE%\\x\r\n"
    f"    VIRUSTOTAL_API_KEY    REG_SZ    {VT}\r\n"
    f"    SHODAN_API_KEY    REG_SZ    {SH},second-key\r\n"
    "    CENSYS_ORGANIZATION_ID    REG_SZ    00000000-0000-4000-8000-000000000000\r\n"
    "    STEALTHOPS_BUDGET_VIRUSTOTAL    REG_SZ    day=900\r\n"
    "    UNRELATED_API_KEY    REG_SZ    not-ours\r\n"
    "    GREYNOISE_API_KEY    REG_SZ    \r\n"
    "\r\n"
)


@pytest.fixture
def wsl(isolated_env, monkeypatch):  # noqa: ANN001
    """Pretend to be WSL with a fake reg.exe; records how often it ran."""
    calls: list[list[str]] = []

    def fake_run(args, **kw):  # noqa: ANN001, ANN003
        calls.append(list(args))
        return subprocess.CompletedProcess(args, 0, stdout=REG_OUTPUT.encode(), stderr=b"")

    monkeypatch.delenv("STEALTHOPS_WINDOWS_KEYS", raising=False)
    monkeypatch.setattr(keystore, "in_wsl", lambda: True)
    monkeypatch.setattr(keystore, "_reg_exe", lambda: "/mnt/c/Windows/System32/reg.exe")
    monkeypatch.setattr(subprocess, "run", fake_run)
    return calls


def test_parses_only_stealthops_names(wsl) -> None:  # noqa: ANN001
    got = keystore.windows_user_env()
    assert got == {
        "VIRUSTOTAL_API_KEY": VT,
        "SHODAN_API_KEY": f"{SH},second-key",
        "CENSYS_ORGANIZATION_ID": "00000000-0000-4000-8000-000000000000",
        "STEALTHOPS_BUDGET_VIRUSTOTAL": "day=900",
    }
    assert wsl == [["/mnt/c/Windows/System32/reg.exe", "query", r"HKCU\Environment"]]


def test_cached_between_calls(wsl) -> None:  # noqa: ANN001
    keystore.windows_user_env()
    keystore.windows_user_env()
    assert len(wsl) == 1
    keystore.windows_user_env(fresh=True)
    assert len(wsl) == 2


def test_load_precedence(wsl, monkeypatch) -> None:  # noqa: ANN001
    monkeypatch.setenv("SHODAN_API_KEY", "process-key")  # process environment wins
    keystore._write_file({"CENSYS_ORGANIZATION_ID": "11111111-1111-4111-8111-111111111111"})  # keys.env next
    monkeypatch.delenv("VIRUSTOTAL_API_KEY", raising=False)
    monkeypatch.delenv("CENSYS_ORGANIZATION_ID", raising=False)
    keystore.load_into_environ()
    assert os.environ["SHODAN_API_KEY"] == "process-key"
    assert os.environ["CENSYS_ORGANIZATION_ID"] == "11111111-1111-4111-8111-111111111111"
    assert os.environ["VIRUSTOTAL_API_KEY"] == VT
    assert keystore.FROM_WINDOWS == {"VIRUSTOTAL_API_KEY", "STEALTHOPS_BUDGET_VIRUSTOTAL"}


def test_service_reports_windows_source(wsl, monkeypatch) -> None:  # noqa: ANN001
    from stealthops.service import StealthService
    monkeypatch.delenv("VIRUSTOTAL_API_KEY", raising=False)
    from conftest import FakeTor
    svc = StealthService(tor_engine=FakeTor(up=False))
    assert svc.manager._keys["virustotal"] == [VT]
    assert svc._key_source("virustotal") == {"keys_configured": 1,
                                             "key_source": "Windows user environment (via WSL)"}


def test_disabled_and_outside_wsl(wsl, monkeypatch) -> None:  # noqa: ANN001
    monkeypatch.setenv("STEALTHOPS_WINDOWS_KEYS", "off")
    assert keystore.windows_user_env() == {}
    monkeypatch.delenv("STEALTHOPS_WINDOWS_KEYS")
    monkeypatch.setattr(keystore, "in_wsl", lambda: False)
    monkeypatch.setattr(keystore.sys, "platform", "linux")      # native Linux: no Windows store at all
    assert keystore.windows_user_env() == {}
    assert wsl == []


def test_native_windows_reads_user_environment(isolated_env, monkeypatch) -> None:  # noqa: ANN001
    """A console / web started from a shell older than a key still sees it (2026-12-23 review)."""
    import sys
    import types

    class Key:
        def __enter__(self): return self  # noqa: ANN204, E704
        def __exit__(self, *a): return False  # noqa: ANN002, ANN204, E704
    values = [("VIRUSTOTAL_API_KEY", VT, 1), ("PATH", "C:\\x", 2)]

    def enum(key, i):  # noqa: ANN001, ANN202
        if i >= len(values):
            raise OSError
        return values[i]
    fake = types.SimpleNamespace(HKEY_CURRENT_USER=1, OpenKey=lambda *a: Key(), EnumValue=enum)
    monkeypatch.setitem(sys.modules, "winreg", fake)
    monkeypatch.delenv("STEALTHOPS_WINDOWS_KEYS", raising=False)
    monkeypatch.setattr(keystore, "in_wsl", lambda: False)
    monkeypatch.setattr(keystore.sys, "platform", "win32")
    monkeypatch.delenv("VIRUSTOTAL_API_KEY", raising=False)
    assert keystore.windows_user_env() == {"VIRUSTOTAL_API_KEY": VT}
    keystore.sync_into_environ()
    assert os.environ["VIRUSTOTAL_API_KEY"] == VT and keystore.key_source("VIRUSTOTAL_API_KEY") == "Windows env"


def test_reg_failure_is_silent(wsl, monkeypatch) -> None:  # noqa: ANN001
    def boom(*a, **k):  # noqa: ANN002, ANN003
        raise subprocess.TimeoutExpired("reg.exe", 5)
    monkeypatch.setattr(subprocess, "run", boom)
    assert keystore.windows_user_env() == {}


def test_in_wsl_false_on_windows_and_native_linux(monkeypatch) -> None:  # noqa: ANN001
    monkeypatch.setattr(keystore.sys, "platform", "win32")
    assert keystore.in_wsl() is False
    monkeypatch.setattr(keystore.sys, "platform", "linux")
    monkeypatch.delenv("WSL_DISTRO_NAME", raising=False)
    monkeypatch.delenv("WSL_INTEROP", raising=False)
    monkeypatch.setattr(keystore.Path, "read_text", lambda self: "6.8.0-generic")
    assert keystore.in_wsl() is False
    monkeypatch.setenv("WSL_DISTRO_NAME", "kali-linux")
    assert keystore.in_wsl() is True
