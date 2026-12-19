"""stealthops new-case: investigation folder with the bundled CLAUDE.md template."""
import datetime as dt
import sys

import pytest

from stealthops import new_case


def test_template_is_bundled_and_generic():
    text = new_case.template_path().read_text(encoding="utf-8")
    assert "StealthOps investigation template" in text
    assert new_case._NAME_PLACEHOLDER in text and new_case._DATE_PLACEHOLDER in text
    # Key handling rule must stay in the template.
    assert "Keys never go into the chat" in text
    assert "--configure-keys" in text


def test_creates_folder_layout_and_fills_header(tmp_path):
    res = new_case.create_case(tmp_path / "MyCase", started=dt.date(2026, 1, 2))
    root = tmp_path / "MyCase"
    text = (root / "CLAUDE.md").read_text(encoding="utf-8")
    assert "- **Investigation:** MyCase" in text
    assert "- **Started:** 2026-01-02" in text
    assert new_case._NAME_PLACEHOLDER not in text
    for sub in new_case.SUBDIRS:
        assert (root / sub).is_dir()
    assert res["overwritten"] is False
    assert set(res["created_dirs"]) == set(new_case.SUBDIRS)


def test_name_option_collapses_whitespace(tmp_path):
    new_case.create_case(tmp_path / "c", name="Phish  kit\nwave 2")
    text = (tmp_path / "c" / "CLAUDE.md").read_text(encoding="utf-8")
    assert "- **Investigation:** Phish kit wave 2\n" in text


def test_existing_claude_md_is_kept_unless_forced(tmp_path):
    root = tmp_path / "case"
    root.mkdir()
    (root / "CLAUDE.md").write_text("my notes", encoding="utf-8")
    (root / "notes").mkdir()
    with pytest.raises(FileExistsError):
        new_case.create_case(root)
    assert (root / "CLAUDE.md").read_text(encoding="utf-8") == "my notes"
    res = new_case.create_case(root, force=True)
    assert res["overwritten"] is True
    assert "notes" not in res["created_dirs"]
    assert "StealthOps investigation template" in (root / "CLAUDE.md").read_text(encoding="utf-8")


def test_path_that_is_a_file_is_refused(tmp_path):
    f = tmp_path / "file.txt"
    f.write_text("x", encoding="utf-8")
    with pytest.raises(NotADirectoryError):
        new_case.create_case(f)


def test_cli_dispatch(tmp_path, monkeypatch, capsys):
    from stealthops import cli
    monkeypatch.setattr(sys, "argv", ["stealthops", "new-case", str(tmp_path / "Case1")])
    assert cli.main() == 0
    out = capsys.readouterr().out
    assert "claude mcp add -s user stealthops" in out
    assert (tmp_path / "Case1" / "CLAUDE.md").is_file()
    # Second run refuses to overwrite.
    monkeypatch.setattr(sys, "argv", ["stealthops", "new-case", str(tmp_path / "Case1")])
    assert cli.main() == 1
    assert "already exists" in capsys.readouterr().err


def test_print_writes_nothing(tmp_path, monkeypatch, capsys):
    monkeypatch.chdir(tmp_path)
    assert new_case.main(["--print"]) == 0
    assert "StealthOps investigation template" in capsys.readouterr().out
    assert list(tmp_path.iterdir()) == []


def test_missing_folder_is_an_error(capsys):
    with pytest.raises(SystemExit) as exc:
        new_case.main([])
    assert exc.value.code == 2


def test_force_refresh_keeps_case_name_and_start_date(tmp_path):
    root = tmp_path / "folder"
    new_case.create_case(root, name="Wave 3", started=dt.date(2025, 5, 6))
    new_case.create_case(root, force=True)
    text = (root / "CLAUDE.md").read_text(encoding="utf-8")
    assert "- **Investigation:** Wave 3\n" in text
    assert "- **Started:** 2025-05-06\n" in text
    # An explicit --name still wins.
    new_case.create_case(root, name="Renamed", force=True)
    assert "- **Investigation:** Renamed\n" in (root / "CLAUDE.md").read_text(encoding="utf-8")
