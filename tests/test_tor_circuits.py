"""Tor circuit isolation (per-process SOCKS key), new_circuit, NEWNYM, and exit reporting."""

from __future__ import annotations

import argparse
import asyncio
import json
from urllib.parse import urlparse

import pytest

from conftest import FakeTor, make_response
from helpers import TARGET_DOMAIN
from stealthops import tor_engine as tor_mod
from stealthops.tor_engine import TorEngine


def _engine(tmp_path, monkeypatch):  # noqa: ANN001
    eng = TorEngine(data_dir=str(tmp_path / "tor"))
    monkeypatch.setattr(eng, "_discover_active_proxy", lambda: True)
    monkeypatch.setattr(tor_mod.time, "sleep", lambda s: None)
    return eng


def _user(proxies) -> str | None:  # noqa: ANN001
    return urlparse((proxies or {}).get("https", "")).username


class ExitByKey:
    """check.torproject.org answering with an exit chosen per SOCKS key (scripted list per call)."""

    def __init__(self, exits):  # noqa: ANN001
        self.exits = list(exits)
        self.keys: list = []

    def __call__(self, method, url, kw):  # noqa: ANN001
        if "check.torproject.org" in url:
            self.keys.append(_user(kw.get("proxies")))
            ip = self.exits.pop(0) if len(self.exits) > 1 else self.exits[0]
            return make_response(url, 200, {"IsTor": True, "IP": ip})
        return make_response(url, 404, {})


class TestIsolationKey:
    def test_each_process_has_its_own_key(self, tmp_path) -> None:  # noqa: ANN001
        a, b = TorEngine(data_dir=str(tmp_path / "a")), TorEngine(data_dir=str(tmp_path / "b"))
        assert a.circuit_key != b.circuit_key and a.circuit_key.startswith("so-")
        assert a.proxy_url == f"socks5h://{a.circuit_key}:x@127.0.0.1:9050"
        assert a.proxy_url_for(None) == "socks5h://127.0.0.1:9050"

    def test_verification_and_engine_use_the_key(self, netjail, tmp_path, monkeypatch) -> None:  # noqa: ANN001
        from stealthops.core_ops import QueryConfig, StealthQueryEngine
        eng = _engine(tmp_path, monkeypatch)
        netjail.responder = ExitByKey(["185.220.101.7"])
        assert eng.verify_circuit() is True and eng.last_exit_ip == "185.220.101.7"
        assert netjail.responder.keys == [eng.circuit_key]
        proxies = StealthQueryEngine(eng, QueryConfig(route_mode="strict"))._proxies_for("target")
        assert _user(proxies) == eng.circuit_key


class TestNewCircuit:
    def test_new_key_new_exit(self, netjail, tmp_path, monkeypatch) -> None:  # noqa: ANN001
        eng = _engine(tmp_path, monkeypatch)
        eng.last_exit_ip = "185.220.101.1"
        old_key = eng.circuit_key
        netjail.responder = ExitByKey(["185.220.101.2"])
        out = eng.new_circuit()
        assert out == {"ok": True, "changed": True, "old_exit": "185.220.101.1", "new_exit": "185.220.101.2",
                       "attempts": 1, "error": None, "scope": "this process"}
        assert eng.circuit_key != old_key and netjail.responder.keys == [eng.circuit_key]
        assert eng.is_verified() and eng.last_exit_ip == "185.220.101.2"

    def test_same_exit_retried_then_reported(self, netjail, tmp_path, monkeypatch) -> None:  # noqa: ANN001
        eng = _engine(tmp_path, monkeypatch)
        eng.last_exit_ip = "185.220.101.1"
        netjail.responder = ExitByKey(["185.220.101.1"])
        out = eng.new_circuit()
        assert out["ok"] is True and out["changed"] is False and out["attempts"] == TorEngine.NEW_CIRCUIT_ATTEMPTS
        assert len(set(netjail.responder.keys)) == TorEngine.NEW_CIRCUIT_ATTEMPTS  # a fresh key each try

    def test_failure_keeps_old_key_and_never_goes_direct(self, netjail, tmp_path, monkeypatch) -> None:  # noqa: ANN001
        eng = _engine(tmp_path, monkeypatch)
        eng.last_exit_ip = "185.220.101.1"
        old_key = eng.circuit_key
        netjail.responder = lambda m, url, kw: ConnectionError("socks down")
        out = eng.new_circuit()
        assert out["ok"] is False and out["error"] and eng.circuit_key == old_key
        assert netjail.calls and all(c.proxies for c in netjail.calls)  # every attempt went to the SOCKS proxy

    def test_remote_tor_refused(self, netjail, tmp_path, monkeypatch) -> None:  # noqa: ANN001
        eng = _engine(tmp_path, monkeypatch)
        eng.socks_host = "203.0.113.5"
        assert "not local" in eng.new_circuit()["error"] and "not local" in eng.newnym()["error"]
        assert netjail.calls == []


class FakeController:
    instances: list = []
    fail_auth = False

    def __init__(self) -> None:
        self.signals: list = []
        FakeController.instances.append(self)

    @classmethod
    def from_port(cls, address="127.0.0.1", port=9051):  # noqa: ANN001, ANN206
        cls.last_address = (address, port)
        return cls()

    def __enter__(self):  # noqa: ANN204
        return self

    def __exit__(self, *exc) -> None:  # noqa: ANN002
        pass

    def authenticate(self) -> None:
        if FakeController.fail_auth:
            raise RuntimeError("cookie not readable")

    def get_newnym_wait(self) -> float:
        return 0.0

    def signal(self, sig) -> None:  # noqa: ANN001
        self.signals.append(sig)


class TestNewnym:
    @pytest.fixture(autouse=True)
    def _controller(self, monkeypatch):  # noqa: ANN001
        FakeController.instances = []
        FakeController.fail_auth = False
        import stem.control
        monkeypatch.setattr(stem.control, "Controller", FakeController)  # tor_engine imports it at call time

    def test_newnym_signals_and_reverifies(self, netjail, tmp_path, monkeypatch) -> None:  # noqa: ANN001
        eng = _engine(tmp_path, monkeypatch)
        eng.last_exit_ip = "185.220.101.1"
        netjail.responder = ExitByKey(["185.220.101.9"])
        out = eng.newnym()
        assert out["ok"] and out["changed"] and out["new_exit"] == "185.220.101.9" and out["signals"] == 1
        assert FakeController.last_address == ("127.0.0.1", eng.control_port)
        assert FakeController.instances[0].signals == [__import__("stem").Signal.NEWNYM]
        assert out["scope"] == "every program using this Tor"
        assert eng.new_identity.__func__ is TorEngine.newnym  # tracker-facing alias

    def test_same_exit_waits_and_retries_once(self, netjail, tmp_path, monkeypatch) -> None:  # noqa: ANN001
        slept: list = []
        eng = _engine(tmp_path, monkeypatch)
        monkeypatch.setattr(tor_mod.time, "sleep", lambda s: slept.append(s))
        eng.last_exit_ip = "185.220.101.1"
        netjail.responder = ExitByKey(["185.220.101.1"])
        out = eng.newnym()
        assert out["ok"] and out["changed"] is False and out["signals"] == 2
        assert slept and max(slept) <= TorEngine.NEWNYM_SPACING  # second signal spaced ~10 s

    def test_auth_failure_sends_nothing(self, netjail, tmp_path, monkeypatch) -> None:  # noqa: ANN001
        FakeController.fail_auth = True
        eng = _engine(tmp_path, monkeypatch)
        out = eng.newnym()
        assert out["ok"] is False and "cookie not readable" in out["error"]
        assert FakeController.instances[0].signals == [] and netjail.calls == []


class TestServiceCircuits:
    def _svc(self, isolated_env):  # noqa: ANN001
        from stealthops.service import StealthService
        return StealthService(tor_engine=FakeTor(up=True), load_keystore=False, allow_active=True)

    def test_active_fetch_reports_exit(self, netjail, isolated_env) -> None:  # noqa: ANN001
        s = self._svc(isolated_env)
        netjail.responder = lambda m, url, kw: make_response(url, 200, "<html><title>x</title></html>", "text/html")
        out = s.active_fetch(f"https://{TARGET_DOMAIN}/", save_evidence=False)
        assert out["route"]["exit_ip"] == "185.220.101.1" and out["route"]["circuit"] == "process"
        assert out["route"]["exit_checked_at"]
        assert _user(netjail.calls[-1].proxies) is None  # FakeTor's process proxy

    def test_new_circuit_is_one_off(self, netjail, isolated_env) -> None:  # noqa: ANN001
        s = self._svc(isolated_env)
        netjail.responder = lambda m, url, kw: make_response(url, 200, "<html></html>", "text/html")
        out = s.active_fetch(f"https://{TARGET_DOMAIN}/", save_evidence=False, new_circuit=True)
        key = s.tor.checked_keys[-1]
        assert out["route"]["circuit"] == "one-off" and out["route"]["exit_ip"] != "185.220.101.1"
        assert _user(netjail.calls[-1].proxies) == key and key != s.tor.circuit_key
        assert s.tor.last_exit_ip == "185.220.101.1"  # the process circuit is untouched
        again = s.asset_hash(f"https://{TARGET_DOMAIN}/a.js", new_circuit=True)
        assert _user(netjail.calls[-1].proxies) == s.tor.checked_keys[-1] != key
        assert again["route"]["circuit"] == "one-off"

    def test_new_circuit_tor_down_sends_nothing(self, netjail, isolated_env) -> None:  # noqa: ANN001
        from stealthops.service import StealthService
        s = StealthService(tor_engine=FakeTor(up=False), load_keystore=False, allow_active=True)
        out = s.active_fetch(f"https://{TARGET_DOMAIN}/", new_circuit=True)
        assert out["error"] == "tor_unavailable" and out["sent"] is False and netjail.calls == []

    def test_timeout_suggests_new_circuit(self, netjail, isolated_env) -> None:  # noqa: ANN001
        import requests
        s = self._svc(isolated_env)
        netjail.responder = lambda m, url, kw: requests.exceptions.ConnectTimeout("timed out")
        out = s.active_fetch(f"https://{TARGET_DOMAIN}/")
        assert out["error_class"] == "timeout" and "new_circuit" in out["hint"]
        assert out["route"]["exit_ip"] == "185.220.101.1"

    def test_tor_new_circuit_envelope(self, netjail, isolated_env) -> None:  # noqa: ANN001
        s = self._svc(isolated_env)
        out = s.tor_new_circuit()
        data = out["results"]["tor"]["data"]
        assert out.get("error") is None and data["changed"] and out["route"]["exit_ip"] == data["new_exit"]
        assert s.tor_new_identity()["results"]["tor"]["data"]["scope"] == "every program using this Tor"


class TestConsoleAndMcp:
    def _run(self, monkeypatch, capsys, tor, lines):  # noqa: ANN001
        from stealthops import console
        feed = iter(lines)
        monkeypatch.setattr("builtins.input", lambda prompt="": next(feed))
        monkeypatch.setattr(console.os, "system", lambda cmd: 0)
        args = argparse.Namespace(mode="stealth", json=False, block_non_tor=False, headers=False, enrich="off",
                                  no_color=True, install_tor=False)
        assert console.run_console(args, tor) == 0
        return capsys.readouterr().out

    def test_tor_new_and_new_all(self, isolated_env, monkeypatch, capsys) -> None:  # noqa: ANN001
        tor = FakeTor(up=True)
        calls: list = []
        monkeypatch.setattr(tor, "newnym", lambda timeout=12: calls.append("newnym") or
                            {"ok": True, "changed": True, "old_exit": "a", "new_exit": "b",
                             "scope": "every program using this Tor"}, raising=False)
        out = self._run(monkeypatch, capsys, tor, ["tor new", "tor new all", "tor bogus", "exit"])
        assert "Tor exit 185.220.101.1 -> " in out and "(this process)" in out
        assert calls == ["newnym"] and "every program using this Tor" in out
        assert "usage: tor <install|status|new|new all>" in out

    def test_change_text(self) -> None:
        from stealthops.console_parse import tor_change_text
        assert "same exit" in tor_change_text({"ok": True, "changed": False, "old_exit": "a", "new_exit": "a"})
        assert "nothing sent outside Tor" in tor_change_text({"ok": False, "error": "tor proxy unavailable"})

    def test_mcp_tool_and_param(self, netjail, isolated_env) -> None:  # noqa: ANN001
        from mcp import Client
        from stealthops.mcp_server import build_server
        from stealthops.service import StealthService
        s = StealthService(tor_engine=FakeTor(up=True), load_keystore=False, allow_active=True)

        async def go():  # noqa: ANN202
            async with Client(build_server(s, allow_active=True)) as client:
                tools = {t.name: t for t in (await client.list_tools()).tools}
                res = await client.call_tool("tor_new_circuit", {})
                return tools, res
        tools, res = asyncio.run(go())
        assert "tor_new_circuit" in tools and "tor_new_identity" not in tools
        assert "new_circuit" in json.dumps(tools["active_fetch"].input_schema)
        assert "new_circuit" in json.dumps(tools["asset_hash"].input_schema)
        assert res.structured_content["results"]["tor"]["data"]["changed"] is True
