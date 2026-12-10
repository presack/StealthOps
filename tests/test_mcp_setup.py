"""Console `mcp` command: registrations, Claude Desktop edits, setup flow, stdio self-test."""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

import pytest

from stealthops import mcp_setup as ms


@pytest.fixture
def configs(tmp_path, monkeypatch):  # noqa: ANN001, ANN201
    user = tmp_path / "claude.json"
    desktop = tmp_path / "desktop" / "claude_desktop_config.json"
    work = tmp_path / "work"
    work.mkdir()
    monkeypatch.setenv("CLAUDE_CONFIG_PATH", str(user))
    monkeypatch.setenv("CLAUDE_DESKTOP_CONFIG", str(desktop))
    monkeypatch.chdir(work)
    return user, desktop, work


def _argv(*flags: str) -> list[str]:
    return [*ms.base_command(), *flags]


class TestFlags:
    def test_server_argv(self) -> None:
        assert ms.server_argv() == ms.base_command()
        assert ms.server_argv(True, True, "strict")[-4:] == ["--allow-active", "--allow-downloads", "--mode", "strict"]
        assert ms.server_argv(allow_scans=True)[-1] == "--allow-scans"

    @pytest.mark.parametrize("args,expected", [
        (["mcp"], {"allow_active": False, "allow_downloads": False, "allow_scans": False, "mode": "stealth"}),
        (["mcp", "--allow-active", "--mode", "public"], {"allow_active": True, "allow_downloads": False, "allow_scans": False, "mode": "public"}),
        (["mcp", "--mode=strict", "--allow-downloads"], {"allow_active": False, "allow_downloads": True, "allow_scans": False, "mode": "strict"}),
        (["mcp", "--allow-scans"], {"allow_active": False, "allow_downloads": False, "allow_scans": True, "mode": "stealth"}),
    ])
    def test_parse(self, args, expected) -> None:  # noqa: ANN001
        assert ms.parse_flags(args) == expected

    def test_absolute_command(self) -> None:
        assert Path(ms.base_command()[0]).is_absolute()
        assert ms.base_command()[-1] == "mcp"


class TestRegistrations:
    def test_finds_every_kind(self, configs) -> None:  # noqa: ANN001
        user, desktop, work = configs
        argv = _argv("--allow-active")
        user.write_text(json.dumps({
            "mcpServers": {"stealthops": {"type": "stdio", "command": argv[0], "args": argv[1:]}},
            "projects": {str(work): {"mcpServers": {"stealthops": {"command": "/old/stealthops", "args": ["mcp"]}}},
                         "/elsewhere": {"mcpServers": {"other": {"command": "x"}}}}}), encoding="utf-8")
        (work / ".mcp.json").write_text(json.dumps({"mcpServers": {"stealthops": {"type": "http", "url": "x"}}}))
        desktop.parent.mkdir()
        desktop.write_text(json.dumps({"mcpServers": {"stealthops": {"command": argv[0],
                                                                     "args": [*argv[1:], "--mode", "strict"]}}}))
        found, problems = ms.find_registrations()
        assert problems == []
        by_scope = {e["scope"]: e for e in found}
        assert by_scope["user"]["allow_active"] is True and ms.matches_install(by_scope["user"])
        assert not ms.matches_install(by_scope["local (this folder)"])
        assert "not a stdio entry" in by_scope["project (.mcp.json)"]["note"]
        assert by_scope["app"]["mode"] == "strict"
        text = "\n".join(ms.status_lines())
        assert "runs a different copy: /old/stealthops mcp" in text and "active tools: ON" in text

    def test_broken_json_reported_not_raised(self, configs) -> None:  # noqa: ANN001
        user, _, _ = configs
        user.write_text("{not json", encoding="utf-8")
        found, problems = ms.find_registrations()
        assert found == [] and "unreadable" in problems[0]
        assert "not registered" in "\n".join(ms.status_lines())


class TestDesktopEdit:
    def test_register_keeps_others_and_backs_up(self, configs) -> None:  # noqa: ANN001
        _, desktop, _ = configs
        desktop.parent.mkdir()
        desktop.write_text(json.dumps({"mcpServers": {"other": {"command": "x"}}, "theme": "dark"}))
        ok, msg = ms.register_claude_desktop(_argv("--allow-active"))
        assert ok and "backup" in msg
        data = json.loads(desktop.read_text())
        assert data["theme"] == "dark" and data["mcpServers"]["other"] == {"command": "x"}
        assert data["mcpServers"]["stealthops"]["args"][-1] == "--allow-active"
        assert len(list(desktop.parent.glob("*.bak-*"))) == 1
        ok, _ = ms.unregister_claude_desktop(desktop)
        assert ok and "stealthops" not in json.loads(desktop.read_text())["mcpServers"]

    def test_creates_missing_file(self, configs) -> None:  # noqa: ANN001
        _, desktop, _ = configs
        ok, msg = ms.register_claude_desktop(_argv())
        assert ok and "backup" not in msg and json.loads(desktop.read_text())["mcpServers"]["stealthops"]

    def test_refuses_broken_file(self, configs) -> None:  # noqa: ANN001
        _, desktop, _ = configs
        desktop.parent.mkdir()
        desktop.write_text("{broken")
        ok, msg = ms.register_claude_desktop(_argv())
        assert not ok and "not touching" in msg and desktop.read_text() == "{broken"


class TestClaudeCode:
    def test_add_replaces_existing(self, monkeypatch) -> None:  # noqa: ANN001
        calls: list[list[str]] = []
        monkeypatch.setattr(ms, "claude_cli", lambda: "claude")
        ok, _ = ms.register_claude_code(_argv("--allow-active"), "user",
                                        run=lambda a, **kw: calls.append(a) or subprocess.CompletedProcess(a, 0, "", ""))
        assert ok
        assert calls[0][:5] == ["claude", "mcp", "remove", "-s", "user"]
        assert calls[1][:6] == ["claude", "mcp", "add", "-s", "user", "stealthops"]
        assert calls[1][6] == "--" and calls[1][-1] == "--allow-active"

    def test_no_cli(self, monkeypatch) -> None:  # noqa: ANN001
        monkeypatch.setattr(ms, "claude_cli", lambda: None)
        assert ms.register_claude_code(_argv())[0] is False


class TestSetupFlow:
    def _run(self, answers: list[str], test_ok: bool = True) -> tuple[int, str, list]:
        feed = iter(answers)
        said: list[str] = []
        tested: list = []

        def fake_test(argv):  # noqa: ANN001, ANN202
            tested.append(argv)
            return {"ok": True, "server": "stealthops x", "tools": ["a", "b"], "seconds": 0.1} if test_ok else \
                {"ok": False, "error": "server exited (code 1)", "seconds": 0.1, "stderr_tail": "boom"}
        rc = ms.setup(lambda prompt="": next(feed), said.append, fake_test)
        return rc, "\n".join(said), tested

    def test_desktop_with_flags(self, configs, monkeypatch) -> None:  # noqa: ANN001
        _, desktop, _ = configs
        monkeypatch.setattr(ms, "claude_cli", lambda: None)
        rc, text, tested = self._run(["y", "", "", "strict", "3"])
        assert rc == 0 and "self-test OK" in text and "Restart Claude" in text
        args = json.loads(desktop.read_text())["mcpServers"]["stealthops"]["args"]
        assert args[-3:] == ["--allow-active", "--mode", "strict"] and "--allow-downloads" not in args
        assert tested[0][-3:] == ["--allow-active", "--mode", "strict"]

    def test_defaults_are_safe_and_print_only(self, configs, monkeypatch) -> None:  # noqa: ANN001
        _, desktop, _ = configs
        monkeypatch.setattr(ms, "claude_cli", lambda: None)  # no CLI: default choice is "print"
        rc, text, tested = self._run(["", "", "", "", ""])
        assert rc == 0 and tested[0] == ms.base_command() and not desktop.exists()
        assert "claude mcp add -s user stealthops --" in text and '"mcpServers"' in text

    def test_scans_flag_registered(self, configs, monkeypatch) -> None:  # noqa: ANN001
        _, desktop, _ = configs
        monkeypatch.setattr(ms, "claude_cli", lambda: None)
        rc, text, tested = self._run(["", "", "y", "", "3"])
        assert rc == 0 and "scan credit" in text
        args = json.loads(desktop.read_text())["mcpServers"]["stealthops"]["args"]
        assert "--allow-scans" in args and "--allow-active" not in args and "--allow-downloads" not in args

    def test_bad_mode_asked_again(self, configs, monkeypatch) -> None:  # noqa: ANN001
        monkeypatch.setattr(ms, "claude_cli", lambda: None)
        rc, text, _ = self._run(["", "", "", "stelth", "public", "4"])
        assert rc == 0 and "pick public, stealth or strict" in text

    def test_failed_self_test_not_registered_by_default(self, configs, monkeypatch) -> None:  # noqa: ANN001
        _, desktop, _ = configs
        monkeypatch.setattr(ms, "claude_cli", lambda: None)
        rc, text, _ = self._run(["", "", "", "", "3", ""], test_ok=False)
        assert rc == 1 and "FAILED" in text and "boom" in text and not desktop.exists()

    def test_remove(self, configs) -> None:  # noqa: ANN001
        _, desktop, _ = configs
        ms.register_claude_desktop(_argv())
        said: list[str] = []
        assert ms.remove(lambda p="": "1", said.append) == 0
        assert "stealthops" not in json.loads(desktop.read_text())["mcpServers"]


class TestSelfTest:
    def test_real_server_handshake(self, tmp_path, monkeypatch) -> None:  # noqa: ANN001
        monkeypatch.setenv("CACHE_PATH", str(tmp_path / "c.db"))
        monkeypatch.setenv("STEALTHOPS_KEYS_DIR", str(tmp_path / "k"))
        res = ms.self_test(ms.server_argv(), timeout=90)
        assert res["ok"], res
        assert "lookup" in res["tools"] and "active_fetch" not in res["tools"]
        res = ms.self_test(ms.server_argv(allow_active=True), timeout=90)
        assert res["ok"] and "active_fetch" in res["tools"]

    def test_stdout_noise_detected(self) -> None:
        res = ms.self_test([sys.executable, "-c", "print('hello', flush=True); import sys; sys.stdin.read()"], timeout=30)
        assert not res["ok"] and "non-JSON" in res["error"]

    def test_crash_reported_with_stderr(self) -> None:
        res = ms.self_test([sys.executable, "-c", "import sys; sys.stderr.write('kaboom\\n'); sys.exit(3)"], timeout=30)
        assert not res["ok"] and "exited (code 3)" in res["error"] and "kaboom" in res["stderr_tail"]

    def test_missing_command(self) -> None:
        res = ms.self_test([str(Path("no") / "such" / "binary.exe")], timeout=5)
        assert not res["ok"] and "could not start" in res["error"]


def test_console_usage(capsys) -> None:  # noqa: ANN001
    ms.console_command(["mcp", "bogus"])
    assert "usage: mcp" in capsys.readouterr().out
