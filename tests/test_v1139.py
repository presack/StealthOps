"""v1.1.39: console case/export/baseline commands, case capture of lookups, web passive-only + context."""

from __future__ import annotations

import argparse
import asyncio
import shlex
import time
from urllib.parse import urlencode

import pytest

import console
from conftest import FakeTor
from formatter import format_envelope


@pytest.fixture
def case_env(isolated_env, monkeypatch, tmp_path):  # noqa: ANN001
    monkeypatch.setenv("STEALTHOPS_CASES_DB", str(tmp_path / "cases.db"))
    monkeypatch.setenv("STEALTHOPS_EXPORT_DIR", str(tmp_path / "exports"))
    return tmp_path


class TestParse:
    @pytest.mark.parametrize("line, expected", [
        ("case open op-falcon phishing kit wave", ("case_open", {"name": "op-falcon", "description": "phishing kit wave"})),
        ("case", ("case_show", {"include_noise": True})),
        ("case show tier=pivot,detect type=domain nonoise",
         ("case_show", {"include_noise": False, "tiers": ["pivot", "detect"], "type": "domain"})),
        ("case tag 198.51.100[.]7 detect C2 panel", ("case_tag", {"value": "198.51.100.7", "tier": "detect", "note": "C2 panel"})),
        ("case add evil-target[.]example,198.51.100.9 tier=pivot",
         ("case_add", {"values": ["evil-target.example", "198.51.100.9"], "tier": "pivot"})),
        ("cases", ("case_list", {})),
        ("case close", ("case_close", {})),
        ("export csv tier=pivot raw", ("export", {"format": "csv", "include_noise": False, "defang": False,
                                                   "tiers": ["pivot"]})),
        ("export", ("export", {"format": "json", "include_noise": False, "defang": True})),
        ("baseline *.panel.example asn=AS64500 n=30 since=2026-01-01",
         ("baseline_check", {"name_pattern": "*.panel.example", "asn": "64500", "n": 30, "seen_after": "2026-01-01"})),
    ])
    def test_commands(self, line: str, expected: tuple) -> None:
        assert console.parse_pivot_command(shlex.split(line)) == expected

    def test_usage(self) -> None:
        for line in ("case open", "case tag x notatier", "case add", "export pdf", "baseline", "case frobnicate"):
            assert console.parse_pivot_command(shlex.split(line)).startswith("usage:")


LOOKUP = {"dns": {"a": ["198.51.100.7"], "ns": ["ns1.host.example."]},
          "mx": {"mx": [{"host": "mx.host.example", "priority": 10}, {"host": ".", "priority": 0}]},
          "enrichment": {"providers": {"virustotal": {"error": "budget_exhausted: day limit"}}}}


class TestCaseCapture:
    def test_lookup_entities_and_rendering(self, case_env) -> None:  # noqa: ANN001
        from service import StealthService
        svc = StealthService(tor_engine=FakeTor(up=False), load_keystore=False)
        assert svc.case_capture("evil-target.example", LOOKUP) == 0  # no case open: nothing recorded
        svc.case_open("op-test")
        assert svc.case_capture("evil-target.example", LOOKUP) == 4
        assert svc.case_capture("evil-target.example", LOOKUP) == 0  # merged, not duplicated
        svc.case_tag("198.51.100.7", "detect", note="C2 panel")
        text = format_envelope(svc.case_show())
        assert "detect  ip       198.51.100.7" in text and "note: C2 panel" in text
        assert "nameserver of evil-target.example" in text and "case 'op-test': 4 entities (detect 1" in text
        assert "* case 'op-test'" in format_envelope(svc.case_list())
        exported = format_envelope(svc.export(format="csv"))
        assert "saved: " in exported and "(4 entities" in exported
        assert (case_env / "exports").exists()


class TestConsoleCase:
    def test_prompt_capture_and_export(self, case_env, monkeypatch, capsys) -> None:  # noqa: ANN001
        monkeypatch.setattr(console, "execute_query", lambda *a, **k: (0, dict(LOOKUP)))
        prompts: list[str] = []
        lines = iter(["case open op-console", "evil-target.example", "case", "export csv", "case close",
                      "198.51.100.200", "exit"])

        def fake_input(prompt: str = "") -> str:
            prompts.append(prompt)
            return next(lines)
        monkeypatch.setattr("builtins.input", fake_input)
        monkeypatch.setattr(console.os, "system", lambda cmd: 0)
        args = argparse.Namespace(mode="public", json=False, block_non_tor=False, headers=False, enrich="off",
                                  no_color=True, install_tor=False)
        assert console.run_console(args, FakeTor(up=False)) == 0
        out = capsys.readouterr().out
        assert "stealthops[op-console]> " in prompts and prompts[-1] == "stealthops> "
        assert "[case op-console] +4 entities" in out
        assert "=== CASE SHOW ===" in out and "saved: " in out
        assert out.count("+4 entities") == 1  # nothing recorded after `case close`


def _call(app, path: str, method: str = "POST", form: dict | None = None):  # noqa: ANN001
    from starlette.requests import Request
    route = next(r for r in app.routes if getattr(r, "path", "") == path and method in r.methods)
    body = urlencode(form or {}, doseq=True).encode()
    sent = {"done": False}

    async def receive() -> dict:
        if sent["done"]:
            return {"type": "http.disconnect"}
        sent["done"] = True
        return {"type": "http.request", "body": body, "more_body": False}
    scope = {"type": "http", "method": method, "path": path, "query_string": b"", "client": ("127.0.0.1", 5000),
             "headers": [(b"content-type", b"application/x-www-form-urlencoded")]}
    request = Request(scope, receive)
    kwargs = {k: v for k, v in (form or {}).items() if k in ("target", "route_mode") and not isinstance(v, list)}
    return asyncio.run(route.endpoint(request, **kwargs))


class TestWebPassive:
    def test_passive_job_and_toggle(self, netjail, isolated_env, monkeypatch) -> None:  # noqa: ANN001
        import web_ui
        from core_ops import StealthQueryEngine
        seen: list[bool] = []

        def fake_staged(self, target, on_update=None, include_headers=True):  # noqa: ANN001
            seen.append(self.config.passive_only)
            return {"address": {"query": target}, "passive_only": True,
                    "popularity": {"domain": target, "ranked": False}}
        monkeypatch.setattr(StealthQueryEngine, "run_all_staged", fake_staged)
        monkeypatch.setattr(web_ui, "internet_available", lambda timeout=1.0: True)
        monkeypatch.setattr(web_ui.TorEngine, "warm_up_async", lambda self, **k: False)
        app = web_ui.build_app()
        resp = _call(app, "/query/start", form={"target": "evil-target[.]example", "route_mode": "public",
                                                "passive_only": "1"})
        import json
        job_id = json.loads(resp.body)["job_id"]
        route = next(r for r in app.routes if getattr(r, "path", "") == "/query/status/{job_id}")
        for _ in range(200):
            status = json.loads(asyncio.run(route.endpoint(job_id)).body)
            if status.get("done"):
                break
            time.sleep(0.01)
        assert seen == [True]
        assert "Passive only: third-party sources only" in status["html"]
        assert "Not in the Tranco top 1M (evil-target.example)" in status["html"]
        import cache
        assert cache.get("evil-target.example", "full-passive") and not cache.get("evil-target.example", "full")
        html_page = app_page(app)
        assert "name='passive_only' value='1' checked" in html_page  # sticky after a passive run


def app_page(app) -> str:  # noqa: ANN001
    import inspect
    from starlette.requests import Request
    route = next(r for r in app.routes if getattr(r, "path", "") == "/" and "GET" in r.methods)
    scope = {"type": "http", "method": "GET", "path": "/", "query_string": b"", "client": ("127.0.0.1", 5000),
             "headers": []}
    params = inspect.signature(route.endpoint).parameters
    kwargs = {"request": Request(scope)} if "request" in params else {}
    resp = asyncio.run(route.endpoint(**kwargs))
    return resp.body.decode() if hasattr(resp, "body") else str(resp)
