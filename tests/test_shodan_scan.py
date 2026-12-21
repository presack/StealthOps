"""Shodan on-demand scans: gates, budget, key order, polling, results, console + MCP wiring."""

from __future__ import annotations

import asyncio
import json
from urllib.parse import parse_qs, urlparse

import pytest

from conftest import FakeTor, make_response
from helpers import FAKE_KEYS, TARGET_DOMAIN, TARGET_IP, _banner, assert_no_secrets
from stealthops import budget, cache, shodan_scan
from stealthops.core_ops import StealthQueryEngine
from stealthops.service import StealthService

SECOND_KEY = "FAKESHODANsecondkey0123456789"
SCAN_ID = "Mo8W7itcWumiy9Ay"


@pytest.fixture
def scanner(isolated_env, monkeypatch):  # noqa: ANN001
    """Keyed service with scans allowed and no polling delays."""
    for k, v in FAKE_KEYS.items():
        monkeypatch.setenv(k, v)
    budget._reset_for_tests()
    monkeypatch.setattr(shodan_scan, "POLL_DELAYS", (0,))
    return StealthService(tor_engine=FakeTor(up=True), load_keystore=False, allow_scans=True)


def _key_of(url: str) -> str:
    return (parse_qs(urlparse(url).query).get("key") or [""])[0]


class Shodan:
    """Fake api.shodan.io: per-key scan credits, a scan that goes QUEUE -> DONE, current host data."""

    def __init__(self, credits=None, statuses=("QUEUE", "DONE"), submit_error=None):  # noqa: ANN001
        self.credits = credits or {FAKE_KEYS["SHODAN_API_KEY"]: 100}
        self.statuses = list(statuses)
        self.submit_error = submit_error
        self.submits: list[tuple[str, dict]] = []

    def __call__(self, method, url, kw):  # noqa: ANN001
        key = _key_of(url)
        if "/api-info" in url:
            return make_response(url, 200, {"plan": "dev", "query_credits": 100, "scan_credits": self.credits.get(key, 0)})
        if method == "POST" and url.split("?")[0].endswith("/shodan/scan"):
            self.submits.append((key, dict(kw.get("data") or {})))
            if self.submit_error and self.submit_error[0] == key:
                return make_response(url, self.submit_error[1], {"error": "Insufficient scan credits"})
            ips = str((kw.get("data") or {}).get("ips") or "").split(",")
            return make_response(url, 200, {"id": SCAN_ID, "count": len(ips), "credits_left": self.credits[key] - len(ips)})
        if f"/shodan/scan/{SCAN_ID}" in url:
            status = self.statuses.pop(0) if len(self.statuses) > 1 else self.statuses[0]
            return make_response(url, 200, {"id": SCAN_ID, "status": status, "count": 1,
                                            "created": "2026-12-10T10:00:00.000000"})
        if f"/shodan/host/{TARGET_IP}" in url:
            new = _banner(port=443, ts="2099-01-01T00:00:00.000000", title="Fresh Panel")
            new["vulns"] = {"CVE-2024-0001": {}, "CVE-2023-9999": {}}
            old = _banner(port=22, ts="2020-01-01T00:00:00.000000")
            old["http"] = {}
            old["product"] = "OpenSSH"
            old["data"] = "SSH-2.0-OpenSSH_9.6\r\n"
            return make_response(url, 200, {"ip_str": TARGET_IP, "org": "Example Hosting", "ports": [22, 443],
                                            "vulns": ["CVE-2024-0001"], "hostnames": [f"panel.{TARGET_DOMAIN}"],
                                            "last_update": "2099-01-01T00:00:00", "data": [old, new]})
        return make_response(url, 404, {})


def _posts(netjail) -> list:  # noqa: ANN001
    return [c for c in netjail.calls if c.method == "POST"]


class TestGates:
    def test_library_refuses_without_allow_scans(self, netjail, svc_keyed) -> None:  # noqa: ANN001
        out = svc_keyed.shodan_scan(TARGET_IP)
        assert out["error"] == "scans_disabled" and out["sent"] is False
        assert netjail.calls == []

    def test_passive_only_refused(self, netjail, scanner) -> None:  # noqa: ANN001
        scanner.passive_only = True
        out = scanner.shodan_scan(TARGET_IP)
        assert out["error"] == "passive_only" and out["sent"] is False and "passive off" in out["detail"]
        assert netjail.calls == []

    @pytest.mark.parametrize("target", ["10.0.0.5", "192.0.2.10", "127.0.0.1", "100.64.1.1", "224.0.0.1", "::1"])
    def test_non_public_ips_rejected(self, netjail, scanner, target) -> None:  # noqa: ANN001
        out = scanner.shodan_scan(target)
        assert out["error"].startswith("not_scannable") and out["sent"] is False
        assert netjail.calls == []

    @pytest.mark.parametrize("target", [f"{TARGET_IP}/24", f"{TARGET_IP},1.0.0.1", f"{TARGET_IP} 1.0.0.1"])
    def test_cidr_and_lists_rejected(self, netjail, scanner, target) -> None:  # noqa: ANN001
        assert scanner.shodan_scan(target)["error"].startswith("single_target_only")
        assert netjail.calls == []

    def test_cdn_edge_skipped_unless_asked(self, netjail, scanner, monkeypatch) -> None:  # noqa: ANN001
        monkeypatch.setattr(shodan_scan.noise, "cdn_for_ip", lambda ip, *a: "Cloudflare")
        assert scanner.shodan_scan(TARGET_IP)["error"].startswith("cdn_address")
        netjail.responder = Shodan()
        out = scanner.shodan_scan(TARGET_IP, include_cdn=True, dry_run=True)
        assert out["plan"]["ips"] == [TARGET_IP]

    def test_no_key(self, netjail, isolated_env) -> None:  # noqa: ANN001
        s = StealthService(tor_engine=FakeTor(up=True), load_keystore=False, allow_scans=True)
        assert s.shodan_scan(TARGET_IP)["error"] == "missing_api_key" and netjail.calls == []


class TestDomainTargets:
    def _resolve(self, monkeypatch, ips):  # noqa: ANN001
        monkeypatch.setattr(StealthQueryEngine, "_dns", lambda self, name, rtype: (list(ips), None))

    def test_domain_resolves_and_filters(self, netjail, scanner, monkeypatch) -> None:  # noqa: ANN001
        self._resolve(monkeypatch, [TARGET_IP, "10.1.2.3", "1.0.0.1"])
        monkeypatch.setattr(shodan_scan.noise, "cdn_for_ip", lambda ip, *a: "Cloudflare" if ip == "1.0.0.1" else None)
        netjail.responder = Shodan()
        out = scanner.shodan_scan(TARGET_DOMAIN, dry_run=True)
        assert out["plan"]["ips"] == [TARGET_IP] and out["sent"] is False and out["target_type"] == "domain"
        reasons = {s["ip"]: s["reason"] for s in out["plan"]["skipped"]}
        assert "CDN" in reasons["1.0.0.1"] and "not a public" in reasons["10.1.2.3"]
        assert _posts(netjail) == []

    def test_cap_enforced(self, netjail, scanner, monkeypatch) -> None:  # noqa: ANN001
        many = [f"149.112.112.{i}" for i in range(1, 7)]
        self._resolve(monkeypatch, many)
        out = scanner.shodan_scan(TARGET_DOMAIN)
        assert out["error"].startswith("too_many_ips") and out["candidate_ips"] == many
        assert _posts(netjail) == []
        netjail.responder = Shodan()
        assert scanner.shodan_scan(TARGET_DOMAIN, max_ips=6, dry_run=True)["plan"]["credits_needed"] == 6
        monkeypatch.setenv("STEALTHOPS_SHODAN_SCAN_MAX_IPS", "8")
        assert scanner.shodan_scan(TARGET_DOMAIN, dry_run=True)["plan"]["credits_needed"] == 6

    def test_resolution_failure(self, netjail, scanner, monkeypatch) -> None:  # noqa: ANN001
        def boom(self, name, rtype):  # noqa: ANN001, ANN202
            raise RuntimeError("Tor required and unavailable")
        monkeypatch.setattr(StealthQueryEngine, "_dns", boom)
        assert scanner.shodan_scan(TARGET_DOMAIN)["error"].startswith("resolve_failed")


class TestSubmitAndPoll:
    def test_dry_run_sends_no_scan(self, netjail, scanner) -> None:  # noqa: ANN001
        netjail.responder = Shodan()
        out = scanner.shodan_scan(TARGET_IP, dry_run=True)
        assert out["dry_run"] is True and out["sent"] is False
        assert out["plan"] == {"ips": [TARGET_IP], "skipped": [], "credits_needed": 1, "scan_credits_left": 100,
                               "budget_remaining": 100}
        assert any("public index" in w for w in out["warnings"])
        assert _posts(netjail) == [] and budget.usage("shodan_scan").get("month", 0) == 0

    def test_submit_poll_done_returns_fresh_services(self, netjail, scanner) -> None:  # noqa: ANN001
        fake = Shodan()
        netjail.responder = fake
        cache.put(TARGET_IP, "shodan:history", {"stale": True})
        out = scanner.shodan_scan(TARGET_IP, wait=True, timeout=30)
        assert "error" not in out
        assert out["scan_id"] == SCAN_ID and out["scan_status"] == "DONE" and out["sent"] is True
        assert fake.submits[0][1] == {"ips": TARGET_IP}
        data = out["results"]["shodan"]["data"]
        assert data["scan"]["polls"] == 2
        host = data["hosts"][TARGET_IP]
        ports = {s["port"]: s for s in host["services"]}
        assert ports[443].get("new_in_scan") is True and "new_in_scan" not in ports[22]
        assert ports[443]["vulns"] == ["CVE-2023-9999", "CVE-2024-0001"] and ports[22]["banner"].startswith("SSH-2.0")
        assert host["services_seen_by_scan"] == 1
        assert budget.usage("shodan_scan")["month"] == 1
        assert cache.get(TARGET_IP, "shodan:history") is None  # stale host data dropped
        values = {(e["type"], e["value"]) for e in out["entities"]}
        assert ("ip", TARGET_IP) in values and ("domain", f"panel.{TARGET_DOMAIN}") in values
        assert_no_secrets(json.dumps(out))

    def test_submit_without_wait_then_status(self, netjail, scanner) -> None:  # noqa: ANN001
        netjail.responder = Shodan(statuses=("PROCESSING",))
        out = scanner.shodan_scan(TARGET_IP)
        assert out["scan_id"] == SCAN_ID and "hosts" not in out["results"]["shodan"]["data"]
        assert any("shodan_scan_status" in w for w in out["warnings"])
        pending = scanner.shodan_scan_status(SCAN_ID)
        assert pending["scan_status"] == "PROCESSING" and "hosts" not in pending["results"]["shodan"]["data"]
        assert pending["sent"] is False
        netjail.responder = Shodan(statuses=("DONE",))
        done = scanner.shodan_scan_status(SCAN_ID)
        assert done["scan_status"] == "DONE" and TARGET_IP in done["results"]["shodan"]["data"]["hosts"]
        assert_no_secrets(json.dumps(done))

    def test_timeout_hands_back_scan_id(self, netjail, scanner) -> None:  # noqa: ANN001
        netjail.responder = Shodan(statuses=("QUEUE",))
        out = scanner.shodan_scan(TARGET_IP, wait=True, timeout=1)
        assert out["scan_status"] == "QUEUE" and any("still QUEUE" in w for w in out["warnings"])

    def test_status_of_unknown_scan_needs_ip(self, netjail, scanner) -> None:  # noqa: ANN001
        netjail.responder = Shodan(statuses=("DONE",))
        out = scanner.shodan_scan_status(SCAN_ID)
        assert any("pass ip=" in w for w in out["warnings"])
        with_ip = scanner.shodan_scan_status(SCAN_ID, ip=TARGET_IP)
        assert TARGET_IP in with_ip["results"]["shodan"]["data"]["hosts"]
        assert scanner.shodan_scan_status("bad id!")["error"] == "invalid_scan_id"


class TestBudgetAndKeys:
    def test_budget_synced_from_scan_credits(self, netjail, scanner) -> None:  # noqa: ANN001
        netjail.responder = Shodan(credits={FAKE_KEYS["SHODAN_API_KEY"]: 7})
        out = scanner.shodan_scan(TARGET_IP, dry_run=True)
        assert out["plan"]["scan_credits_left"] == 7
        assert budget.limits_for("shodan_scan") == {"month": 7}
        assert budget.limits_source("shodan_scan") == "provider account"

    def test_budget_env_wins_and_blocks(self, netjail, scanner, monkeypatch) -> None:  # noqa: ANN001
        monkeypatch.setenv("STEALTHOPS_BUDGET_SHODAN_SCAN", "month=1")
        budget.record("shodan_scan")
        netjail.responder = Shodan()
        out = scanner.shodan_scan(TARGET_IP)
        assert out["error"] == "budget_exhausted" and out["sent"] is False
        assert _posts(netjail) == []

    def test_zero_credits_refused(self, netjail, scanner) -> None:  # noqa: ANN001
        netjail.responder = Shodan(credits={FAKE_KEYS["SHODAN_API_KEY"]: 0})
        out = scanner.shodan_scan(TARGET_IP)
        assert out["error"] == "no_scan_credits" and _posts(netjail) == []

    def test_key_with_most_scan_credits_first_and_fallback(self, netjail, scanner, monkeypatch) -> None:  # noqa: ANN001
        first = FAKE_KEYS["SHODAN_API_KEY"]
        monkeypatch.setenv("SHODAN_API_KEY", f"{first},{SECOND_KEY}")
        scanner.manager.reload_keys()
        fake = Shodan(credits={first: 5, SECOND_KEY: 50}, statuses=("DONE",), submit_error=(SECOND_KEY, 403))
        netjail.responder = fake
        out = scanner.shodan_scan(TARGET_IP)
        assert [k for k, _ in fake.submits] == [SECOND_KEY, first]  # most credits first, 403 -> next key
        assert out["scan_id"] == SCAN_ID
        record = cache.get(shodan_scan._scan_key(SCAN_ID), shodan_scan.SCAN_SCOPE)[0]
        assert record["key_index"] == 0 and "key" not in json.dumps(record).replace("key_index", "")
        status_calls = []
        netjail.responder = lambda m, url, kw: (status_calls.append(_key_of(url)), fake(m, url, kw))[1]
        scanner.shodan_scan_status(SCAN_ID)
        assert status_calls[0] == first  # status asks the account that submitted
        blob = json.dumps(out)
        assert SECOND_KEY not in blob
        assert_no_secrets(blob)

    def test_refused_submit_spends_nothing(self, netjail, scanner) -> None:  # noqa: ANN001
        netjail.responder = Shodan(submit_error=(FAKE_KEYS["SHODAN_API_KEY"], 403))
        out = scanner.shodan_scan(TARGET_IP)
        assert out["error"].startswith("shodan: http 403") and out["sent"] is False
        assert budget.usage("shodan_scan").get("month", 0) == 0
        assert_no_secrets(json.dumps(out))

    def test_list_providers_shows_scan_budget(self, netjail, scanner) -> None:  # noqa: ANN001
        netjail.responder = Shodan(credits={FAKE_KEYS["SHODAN_API_KEY"]: 42})
        shodan = scanner.list_providers()["results"]["providers"]["shodan"]
        assert shodan["scan_budget"]["limits"] == {"month": 42} and shodan["scans_enabled"] is True
        assert shodan["accounts"][0]["scan_credits"] == 42


class TestConsole:
    def test_parse(self) -> None:
        from stealthops.console_parse import parse_shodan_scan, parse_pivot_command
        assert parse_shodan_scan(["shodan", "scan", "149.112.112[.]112", "wait"]) == {
            "action": "submit", "target": TARGET_IP, "wait": True, "include_cdn": False}
        assert parse_shodan_scan(["sh", "scan"], TARGET_DOMAIN)["target"] == TARGET_DOMAIN
        assert parse_shodan_scan(["shodan", "scan", "status", SCAN_ID]) == {"action": "status", "scan_id": SCAN_ID}
        assert parse_shodan_scan(["shodan", "scan"]).startswith("usage")
        assert parse_shodan_scan(["shodan", "history", TARGET_IP]) is None
        assert parse_pivot_command(["shodan", "scan", TARGET_IP]) is None  # never reaches the pivot path

    def test_prompt_text(self) -> None:
        from stealthops.console_parse import shodan_scan_prompt_text
        text = shodan_scan_prompt_text({"plan": {"ips": [TARGET_IP], "credits_needed": 1, "scan_credits_left": 9,
                                                 "budget_remaining": 9, "skipped": []}})
        assert "1 scan credit" in text and "9 left" in text and "public index" in text

    def _run(self, monkeypatch, lines):  # noqa: ANN001
        import argparse
        from stealthops import console
        for k, v in FAKE_KEYS.items():
            monkeypatch.setenv(k, v)
        budget._reset_for_tests()
        feed = iter(lines)
        monkeypatch.setattr("builtins.input", lambda prompt="": next(feed))
        monkeypatch.setattr(console.os, "system", lambda cmd: 0)
        args = argparse.Namespace(mode="public", json=False, block_non_tor=False, headers=False, enrich="off",
                                  no_color=True, install_tor=False)
        assert console.run_console(args, FakeTor(up=False)) == 0

    def test_declining_sends_nothing(self, netjail, isolated_env, monkeypatch, capsys) -> None:  # noqa: ANN001
        netjail.responder = Shodan()
        self._run(monkeypatch, [f"shodan scan {TARGET_IP}", "n", "exit"])
        out = capsys.readouterr().out
        assert "public index" in out and "1 scan credit" in out and "cancelled: nothing was sent" in out
        assert _posts(netjail) == []

    def test_accepting_submits_once(self, netjail, isolated_env, monkeypatch, capsys) -> None:  # noqa: ANN001
        fake = Shodan(statuses=("QUEUE",))
        netjail.responder = fake
        self._run(monkeypatch, [f"shodan scan {TARGET_IP}", "y", "exit"])
        out = capsys.readouterr().out
        assert len(fake.submits) == 1 and f"scan {SCAN_ID}" in out
        assert_no_secrets(out)

    def test_passive_mode_blocks(self, netjail, isolated_env, monkeypatch, capsys) -> None:  # noqa: ANN001
        netjail.responder = Shodan()
        self._run(monkeypatch, ["passive on", f"shodan scan {TARGET_IP}", "exit"])
        out = capsys.readouterr().out
        assert "error: passive_only" in out and _posts(netjail) == []

    def test_formatter_renders_services(self, netjail, scanner) -> None:  # noqa: ANN001
        from stealthops.formatter import format_shodan_scan
        netjail.responder = Shodan(statuses=("DONE",))
        text = format_shodan_scan(scanner.shodan_scan(TARGET_IP, wait=True, timeout=5))
        assert "status DONE" in text and "443/tcp" in text and "CVE-2024-0001" in text and "Fresh Panel" in text
        assert "* = banner collected by this scan" in text
        assert_no_secrets(text)


class TestMcp:
    async def _names(self, service, **flags):  # noqa: ANN001
        from mcp import Client
        from stealthops.mcp_server import build_server
        async with Client(build_server(service, **flags)) as client:
            return {t.name: t for t in (await client.list_tools()).tools}

    def test_tools_only_with_flag(self, scanner) -> None:  # noqa: ANN001
        assert "shodan_scan" not in asyncio.run(self._names(scanner))
        assert "shodan_scan_status" not in asyncio.run(self._names(scanner, allow_active=True, allow_downloads=True))
        tools = asyncio.run(self._names(scanner, allow_scans=True))
        assert {"shodan_scan", "shodan_scan_status"} <= set(tools)
        desc = tools["shodan_scan"].description or ""
        assert "SPENDS SHODAN SCAN CREDITS" in desc and "Ask the user first" in desc
        assert tools["shodan_scan"].annotations.read_only_hint is False

    def test_mcp_defaults_to_dry_run(self, netjail, scanner) -> None:  # noqa: ANN001
        from mcp import Client
        from stealthops.mcp_server import build_server
        netjail.responder = Shodan()

        async def go():  # noqa: ANN202
            async with Client(build_server(scanner, allow_scans=True)) as client:
                return await client.call_tool("shodan_scan", {"target": TARGET_IP})
        result = asyncio.run(go())
        assert result.structured_content["dry_run"] is True and _posts(netjail) == []

    def test_main_passes_flag(self, netjail, isolated_env, monkeypatch) -> None:  # noqa: ANN001
        from stealthops import mcp_server
        seen = {}
        monkeypatch.setattr(mcp_server, "build_server", lambda service, **kw: seen.update(kw, svc=service) or
                            type("S", (), {"run": lambda self, transport: None})())
        assert mcp_server.main(["--allow-scans"]) == 0
        assert seen["allow_scans"] is True and seen["svc"].allow_scans is True
        assert mcp_server.main([]) == 0
        assert seen["allow_scans"] is False and seen["svc"].allow_scans is False
