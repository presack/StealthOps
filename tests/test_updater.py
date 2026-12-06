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
