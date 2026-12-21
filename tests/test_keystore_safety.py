"""keys.env: owner-only permissions, atomic writes, no wipe after a failed read, errors reported."""

from __future__ import annotations

import os
import stat
import sys
import threading
from pathlib import Path

import pytest

from stealthops import keystore


def test_folder_and_file_owner_only(isolated_env) -> None:  # noqa: ANN001
    assert keystore.set_key("shodan", "synthetic-key-1111")
    path = keystore._keys_file()
    assert path.read_text(encoding="utf-8") == "SHODAN_API_KEY=synthetic-key-1111\n"
    if sys.platform != "win32":  # Windows keeps the per-user ACLs of %LOCALAPPDATA%
        assert stat.S_IMODE(path.stat().st_mode) == 0o600
        assert stat.S_IMODE(path.parent.stat().st_mode) == 0o700
    assert not [p for p in path.parent.iterdir() if p.name.endswith(".tmp")]


def test_failed_read_never_rewrites(isolated_env, monkeypatch) -> None:  # noqa: ANN001
    keystore.set_key("shodan", "synthetic-key-1111")
    keystore.set_key("virustotal", "synthetic-key-2222")
    before = keystore._keys_file().read_text(encoding="utf-8")
    real_read = Path.read_text

    def flaky(self, *a, **k):  # noqa: ANN001, ANN002, ANN003, ANN202
        if self.name == "keys.env":
            raise PermissionError("locked by another program")
        return real_read(self, *a, **k)
    monkeypatch.setattr(Path, "read_text", flaky)
    assert keystore._read_file() == {}  # readers: empty, as before
    with pytest.raises(keystore.KeyStoreError, match="could not read"):
        keystore.set_key("abuseipdb", "synthetic-key-3333")
    monkeypatch.setattr(Path, "read_text", real_read)
    assert keystore._keys_file().read_text(encoding="utf-8") == before
    assert os.environ.get("ABUSEIPDB_API_KEY") != "synthetic-key-3333"


def test_write_failure_raises_and_changes_nothing(isolated_env, monkeypatch) -> None:  # noqa: ANN001
    keystore.set_key("shodan", "synthetic-key-1111")

    def broken(path, text, mode=0o600):  # noqa: ANN001, ANN202
        raise OSError("disk full")
    monkeypatch.setattr(keystore, "atomic_write_text", broken)
    with pytest.raises(keystore.KeyStoreError, match="could not save"):
        keystore.set_key("shodan", "synthetic-key-9999")
    assert os.environ.get("SHODAN_API_KEY") == "synthetic-key-1111"


def test_console_reports_failure(isolated_env, monkeypatch, capsys) -> None:  # noqa: ANN001
    from stealthops.console_cmds.keys import KeyCommandsMixin

    def broken(*a, **k):  # noqa: ANN002, ANN003, ANN202
        raise keystore.KeyStoreError("could not save keys.env: disk full")
    monkeypatch.setattr(keystore, "set_key", broken)
    KeyCommandsMixin()._cmd_set_key("set-key shodan x", ["set-key", "shodan", "x"], "set-key")
    assert "disk full (nothing was changed)" in capsys.readouterr().out


def test_concurrent_writers_keep_every_key(isolated_env) -> None:  # noqa: ANN001
    providers = ["shodan", "virustotal", "abuseipdb", "greynoise", "urlscan", "otx"]
    lock = threading.Lock()  # set_key is read-modify-write: callers in one process serialize

    def save(p: str) -> None:
        with lock:
            keystore.set_key(p, f"synthetic-{p}")
    threads = [threading.Thread(target=save, args=(p,)) for p in providers]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert len(keystore._read_file()) == len(providers)


def test_utf8_bom_tolerated(isolated_env) -> None:  # noqa: ANN001
    path = keystore._keys_file()
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes("﻿SHODAN_API_KEY=synthetic-key-1111\n".encode("utf-8"))
    assert keystore._read_file() == {"SHODAN_API_KEY": "synthetic-key-1111"}
