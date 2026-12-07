"""Self-update: a backup still held by a running process never blocks an update."""

from __future__ import annotations

from pathlib import Path

import pytest

from stealthops import updater


def _locked(monkeypatch, names: set[str]) -> None:  # noqa: ANN001
    real = Path.unlink

    def unlink(self, missing_ok=False):  # noqa: ANN001
        if self.name in names:
            raise PermissionError(5, "Access is denied", str(self))
        return real(self, missing_ok=missing_ok)
    monkeypatch.setattr(Path, "unlink", unlink)


def test_backup_in_use_gets_the_next_name(tmp_path, monkeypatch) -> None:  # noqa: ANN001
    exe = tmp_path / "stealthops.exe"
    exe.write_bytes(b"new")
    (tmp_path / "stealthops.exe.old").write_bytes(b"running")
    _locked(monkeypatch, {"stealthops.exe.old"})
    assert updater._free_backup_path(exe) == tmp_path / "stealthops.exe.old2"
    (tmp_path / "stealthops.exe.old2").write_bytes(b"stale")  # deletable: reused
    assert updater._free_backup_path(exe) == tmp_path / "stealthops.exe.old2"


def test_all_names_in_use_is_a_clear_error(tmp_path, monkeypatch) -> None:  # noqa: ANN001
    exe = tmp_path / "stealthops.exe"
    names = {p.name for p in updater._backup_names(exe)}
    for name in names:
        (tmp_path / name).write_bytes(b"x")
    _locked(monkeypatch, names)
    with pytest.raises(OSError, match="reboot"):
        updater._free_backup_path(exe)


def test_cleanup_removes_what_it_can(tmp_path, monkeypatch) -> None:  # noqa: ANN001
    exe = tmp_path / "stealthops.exe"
    exe.write_bytes(b"current")
    for name in ("stealthops.exe.old", "stealthops.exe.old2", "stealthops.exe.old3"):
        (tmp_path / name).write_bytes(b"x")
    _locked(monkeypatch, {"stealthops.exe.old2"})
    monkeypatch.setattr(updater, "_current_exe", lambda: exe)
    updater.cleanup_old_binary()
    assert sorted(p.name for p in tmp_path.iterdir()) == ["stealthops.exe", "stealthops.exe.old2"]


class TestRestart:
    def test_env_drops_pyinstaller_state(self) -> None:
        env = updater.restart_env({"PATH": "x", "_PYI_ARCHIVE_FILE": "a", "_PYI_APPLICATION_HOME_DIR": "b",
                                   "_MEIPASS2": "c", "STEALTHOPS_KEYS_DIR": "k"})
        assert env == {"PATH": "x", "STEALTHOPS_KEYS_DIR": "k", "PYINSTALLER_RESET_ENVIRONMENT": "1"}

    def test_command_frozen_and_source(self, monkeypatch) -> None:  # noqa: ANN001
        import sys
        monkeypatch.setattr(sys, "executable", "C:/x/stealthops.exe")
        monkeypatch.setattr(sys, "frozen", True, raising=False)
        assert updater.restart_command(["C:/x/stealthops.exe", "--console"]) == ["C:/x/stealthops.exe", "--console"]
        monkeypatch.setattr(sys, "frozen", False)
        assert updater.restart_command(["main.py", "--console"]) == ["C:/x/stealthops.exe", "main.py", "--console"]

    def test_windows_waits_for_child(self, monkeypatch) -> None:  # noqa: ANN001
        import subprocess
        import sys
        seen: dict = {}

        class Done:
            returncode = 3
        monkeypatch.setattr(sys, "platform", "win32")
        monkeypatch.setenv("_PYI_ARCHIVE_FILE", "old")
        monkeypatch.setattr(subprocess, "run", lambda cmd, env: seen.update(cmd=cmd, env=env) or Done())
        assert updater.restart(["main.py"]) == 3
        assert "_PYI_ARCHIVE_FILE" not in seen["env"] and seen["env"]["PYINSTALLER_RESET_ENVIRONMENT"] == "1"
