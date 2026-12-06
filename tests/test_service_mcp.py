"""Phase 2/3 safety tests: service layer + MCP server.

Required by the design note:
1. Active tools send nothing when Tor is down.
2. No API key appears in any tool result or log, including error paths.
3. Passive tools never contact the target.
4. The server starts and lists its tools (active ones only with --allow-active);
   `stealthops mcp` prints an install hint when the SDK is missing.
Plus: budgets, urlscan submission, paging, defang, Tor-only fetch hygiene.
"""

from __future__ import annotations

import asyncio
import json
import logging
import os
import subprocess
import sys

import pytest
import requests

from conftest import ROOT, FakeTor, make_response
from test_safety_phase1 import FAKE_KEYS, TARGET_DOMAIN, TARGET_IP, assert_no_secrets

import service as service_mod
from service import StealthService


@pytest.fixture
def svc_down(isolated_env):  # noqa: ANN001
    return StealthService(tor_engine=FakeTor(up=False), load_keystore=False)


@pytest.fixture
def svc_up(isolated_env):  # noqa: ANN001
    return StealthService(tor_engine=FakeTor(up=True), load_keystore=False)


@pytest.fixture
def keyed(monkeypatch, isolated_env):  # noqa: ANN001
    for name, value in FAKE_KEYS.items():
        monkeypatch.setenv(name, value)


# ---------------------------------------------------------------------------
# 1. Active tools: Tor down => nothing sent
# ---------------------------------------------------------------------------

class TestTorDown:
    @pytest.mark.parametrize("call", [
        lambda s: s.active_fetch(f"https://{TARGET_DOMAIN}/login"),
        lambda s: s.active_fetch(f"http://{TARGET_IP}/"),
        lambda s: s.asset_hash(f"https://{TARGET_DOMAIN}/kit.zip"),
        lambda s: s.ns_lookup(TARGET_DOMAIN),
    ])
    def test_returns_tor_unavailable_and_sends_nothing(self, netjail, svc_down, call) -> None:  # noqa: ANN001
        result = call(svc_down)
        assert result["error"] == "tor_unavailable"
        assert result["sent"] is False
        assert result["route"]["fallback_used"] is False
        assert netjail.calls == [], f"traffic with Tor down: {netjail.calls}"

    def test_no_parameter_enables_fallback(self) -> None:
        import inspect
        for name in ("active_fetch", "asset_hash", "ns_lookup"):
            params = inspect.signature(getattr(StealthService, name)).parameters
            assert not any("fallback" in p or "proxy" in p or "direct" in p for p in params), name

    def test_engines_always_block_non_tor(self, svc_up) -> None:  # noqa: ANN001
        for passive in (True, False):
            for mode in ("public", "stealth", "strict"):
                assert svc_up._engine(passive, mode).config.block_non_tor is True

    def test_active_check_reuse_capped(self, netjail, svc_up, monkeypatch) -> None:  # noqa: ANN001
        seen = {}
        orig = svc_up.tor.verify_circuit

        def spy(timeout=12, cached=False, max_age=None):  # noqa: ANN001
            seen["max_age"] = max_age
            return orig(timeout, cached, max_age)
        monkeypatch.setattr(svc_up.tor, "verify_circuit", spy)
        netjail.responder = lambda m, url, kw: make_response(url, 200, b"<html></html>", "text/html")
        svc_up.active_fetch(f"https://{TARGET_DOMAIN}/")
        assert seen["max_age"] == service_mod.TOR_MAX_AGE <= 60


class TestActiveFetchHygiene:
    def test_every_request_goes_through_socks5h(self, netjail, svc_up) -> None:  # noqa: ANN001
        html = (b"<html><head><title>Sign in</title><script src='/js/app.js?v=3.1'></script>"
                b"<link href='https://cdn.example/x.css'></head><form action='/post.php'></form></html>")
        netjail.responder = lambda m, url, kw: make_response(url, 200, html, "text/html; charset=utf-8")
        result = svc_up.active_fetch(f"https://{TARGET_DOMAIN}/login")
        assert result["sent"] is True and not result.get("error")
        data = result["results"]["fetch"]["data"]
        assert data["title"] == "Sign in"
        assert f"https://{TARGET_DOMAIN}/js/app.js?v=3.1" in data["asset_urls"]
        assert f"https://{TARGET_DOMAIN}/post.php" in data["asset_urls"]
        assert len(data["body_sha256"]) == 64
        http = [c for c in netjail.calls if c.kind == "http"]
        assert http and all(c.method == "GET" for c in http)
        assert all(c.proxies and c.proxies.get("https", "").startswith("socks5h://") for c in http)

    @pytest.mark.parametrize("url", [
        "http://127.0.0.1/", "http://10.0.0.5/admin", "http://192.168.1.1/", "http://[::1]/",
        "http://localhost:8080/", "file:///etc/passwd", "ftp://x.example/", "https://user:pw@x.example/",
        "http://abc.onion/",
    ])
    def test_refuses_local_and_odd_urls(self, netjail, svc_up, url) -> None:  # noqa: ANN001
        result = svc_up.active_fetch(url)
        assert result.get("error") and result.get("sent") is False
        assert netjail.calls == []

    def test_truncation_detected(self, netjail, svc_up) -> None:  # noqa: ANN001
        netjail.responder = lambda m, url, kw: make_response(url, 200, b"A" * 5000, "application/octet-stream")
        result = svc_up.asset_hash(f"https://{TARGET_DOMAIN}/big.bin", max_bytes=2048)
        data = result["results"]["asset"]["data"]
        assert data["truncated"] is True and data["size"] == 2048
        assert result["entities"] == []  # never publish a hash of partial content as an IOC


# ---------------------------------------------------------------------------
# 2. Keys never in output (tool results, MCP wire, logs)
# ---------------------------------------------------------------------------

class TestNoKeysInOutput:
    def test_lookup_error_paths(self, netjail, svc_up, keyed) -> None:  # noqa: ANN001
        netjail.responder = lambda m, url, kw: requests.ConnectionError(f"Max retries exceeded: {url} {kw.get('headers')}")
        for target in (TARGET_IP, TARGET_DOMAIN):
            assert_no_secrets(json.dumps(svc_up.lookup(target, "all")))
            assert_no_secrets(json.dumps(svc_up.dns_history(target)))

    def test_list_providers(self, netjail, svc_up, keyed) -> None:  # noqa: ANN001
        out = svc_up.list_providers()
        assert out["results"]["providers"]["shodan"]["key_configured"] is True
        assert_no_secrets(json.dumps(out))

    def test_internal_errors_redacted(self, svc_up, keyed, monkeypatch) -> None:  # noqa: ANN001
        def boom(*a, **k):  # noqa: ANN001
            raise RuntimeError(f"crash with {FAKE_KEYS['SHODAN_API_KEY']}")
        monkeypatch.setattr(svc_up, "_resolve_providers", boom)
        out = svc_up.lookup(TARGET_IP)
        assert out["error"].startswith("internal_error")
        assert_no_secrets(json.dumps(out))

    def test_log_filter(self, svc_up, keyed) -> None:  # noqa: ANN001
        from mcp_server import _RedactingFilter
        record = logging.LogRecord("x", logging.WARNING, __file__, 1, "leak %s", (FAKE_KEYS["VIRUSTOTAL_API_KEY"],), None)
        _RedactingFilter(svc_up.manager.secret_values).filter(record)
        assert_no_secrets(record.getMessage())

    def test_mcp_wire_output(self, netjail, svc_up, keyed) -> None:  # noqa: ANN001
        netjail.responder = lambda m, url, kw: requests.ConnectionError(f"failed: {url}")
        texts = asyncio.run(_mcp_calls(svc_up, [("lookup", {"target": TARGET_IP, "providers": ["shodan", "ipinfo", "viewdns"]}),
                                                ("list_providers", {})]))
        assert_no_secrets("\n".join(texts))


async def _mcp_calls(service, calls, allow_active=False):  # noqa: ANN001
    from mcp import Client
    from mcp_server import build_server

    server = build_server(service, allow_active=allow_active)
    out = []
    async with Client(server) as client:
        for name, args in calls:
            result = await client.call_tool(name, args)
            out.append(json.dumps(result.structured_content) if result.structured_content is not None else "")
            out.extend(getattr(block, "text", "") for block in result.content)
    return out


# ---------------------------------------------------------------------------
# 3. Passive tools never contact the target
# ---------------------------------------------------------------------------

class TestPassiveTools:
    def test_never_contact_target_or_live_dns(self, netjail, svc_up, keyed) -> None:  # noqa: ANN001
        for target in (TARGET_DOMAIN, f"https://{TARGET_DOMAIN}/login", TARGET_IP):
            svc_up.lookup(target, "all")
            svc_up.dns_history(target, ["dnsdb", "validin"])
        svc_up.rdap_domain(TARGET_DOMAIN)
        svc_up.list_providers()
        hosts = netjail.hosts()
        assert TARGET_DOMAIN not in hosts and TARGET_IP not in hosts, hosts
        assert "cloudflare-dns.com" not in hosts
        assert not [c for c in netjail.calls if c.method == "sendto"]  # no UDP DNS
        assert not [c for c in netjail.calls if "mxtoolbox" in c.host]  # resolver-class provider
        assert not [c for c in netjail.calls if "/dnsrecord/" in c.url or "/reversedns/" in c.url]  # ViewDNS live lookups

    def test_urlscan_never_submits_via_service(self, netjail, svc_up, keyed, monkeypatch) -> None:  # noqa: ANN001
        monkeypatch.setenv("URLSCAN_SUBMIT_ON_MISS", "1")
        netjail.responder = lambda m, url, kw: make_response(url, 200, {"results": [], "total": 0})
        svc_up.lookup(f"https://{TARGET_DOMAIN}/x", ["urlscan"])
        assert not [c for c in netjail.calls if c.method == "POST"]

    def test_resolver_class_provider_refused(self, netjail, svc_up, keyed) -> None:  # noqa: ANN001
        out = svc_up.lookup(TARGET_DOMAIN, ["mxtoolbox"])
        assert "mxtoolbox" not in (out.get("results") or {})
        assert any(s["provider"] == "mxtoolbox" and s["reason"].startswith("not_passive") for s in out["skipped"])
        assert netjail.calls == []

    def test_opt_in_provider_only_when_named(self, netjail, svc_up, keyed, monkeypatch) -> None:  # noqa: ANN001
        monkeypatch.setenv("VALIDIN_API_KEY", "FAKEVALIDINkey0123456789abc")
        svc_up.manager.reload_keys()
        assert "validin" not in svc_up.lookup(TARGET_DOMAIN)["results"]


# ---------------------------------------------------------------------------
# Budgets, cache, shape
# ---------------------------------------------------------------------------

class TestBudgetsAndShape:
    def test_budget_enforced_before_call(self, netjail, svc_up, keyed, monkeypatch) -> None:  # noqa: ANN001
        monkeypatch.setenv("STEALTHOPS_BUDGET_VIRUSTOTAL", "day=1")
        netjail.responder = lambda m, url, kw: make_response(url, 200, {"data": {"attributes": {}}})
        first = svc_up.lookup(TARGET_IP, ["virustotal"], fresh=True)
        assert first["results"]["virustotal"]["error"] != "budget_exhausted"
        vt_calls = len([c for c in netjail.calls if "virustotal" in c.host])
        second = svc_up.lookup(TARGET_IP, ["virustotal"], fresh=True)
        entry = second["results"]["virustotal"]
        assert entry["error"] == "budget_exhausted" and entry["budget"]["resets_at"]
        assert len([c for c in netjail.calls if "virustotal" in c.host]) == vt_calls, "exhausted budget still called"
        assert second["quota"]["virustotal"]["remaining"]["day"] == 0

    def test_cache_hit_spends_no_budget(self, netjail, svc_up, keyed, monkeypatch) -> None:  # noqa: ANN001
        monkeypatch.setenv("STEALTHOPS_BUDGET_VIRUSTOTAL", "day=1")
        netjail.responder = lambda m, url, kw: make_response(url, 200, {"data": {"attributes": {}}})
        svc_up.lookup(TARGET_IP, ["virustotal"])
        again = svc_up.lookup(TARGET_IP, ["virustotal"])
        assert again["results"]["virustotal"]["cached_at"] and again["results"]["virustotal"]["ok"]

    def test_every_mode_is_blocked_since_v1137(self, netjail, keyed, monkeypatch) -> None:  # noqa: ANN001
        from enrichment.manager import EnrichmentManager
        monkeypatch.setenv("STEALTHOPS_BUDGET_VIRUSTOTAL", "day=1")
        netjail.responder = lambda m, url, kw: make_response(url, 200, {"data": {"attributes": {}}})
        manager = EnrichmentManager()
        assert not manager.run_one(TARGET_IP, "virustotal").get("error")
        second = manager.run_one(TARGET_IP, "virustotal")
        assert second["error"].startswith("budget_exhausted: day limit 1") and second["budget"]["window"] == "day"
        assert manager.run(TARGET_IP, "virustotal")["providers"]["virustotal"]["error"].startswith("budget_exhausted")
        import budget
        assert budget.usage("virustotal")["day"] == 1 and len(netjail.calls) == 1  # blocked calls cost nothing

    def test_off_switch_and_per_user_keys_count_only(self, netjail, keyed, monkeypatch) -> None:  # noqa: ANN001
        from enrichment.manager import EnrichmentManager
        import budget
        monkeypatch.setenv("STEALTHOPS_BUDGET_VIRUSTOTAL", "day=1")
        netjail.responder = lambda m, url, kw: make_response(url, 200, {"data": {"attributes": {}}})
        per_user = EnrichmentManager(key_overrides={"virustotal": "user-key-0123456789"})
        for _ in range(2):
            assert not per_user.run_one(TARGET_IP, "virustotal").get("error")
        monkeypatch.setenv("STEALTHOPS_BUDGETS", "off")
        assert not EnrichmentManager().run_one(TARGET_IP, "virustotal").get("error")
        assert budget.usage("virustotal")["day"] == 3

    def test_result_shape_and_paging(self, netjail, svc_up, keyed) -> None:  # noqa: ANN001
        domains = [f"site{i}.example.org" for i in range(120)]
        netjail.responder = lambda m, url, kw: make_response(url, 200, {"response": {"domains": [{"name": d} for d in domains]}})
        first = svc_up.lookup(TARGET_IP, ["viewdns"], limit=50)
        for key in ("schema_version", "tool", "target", "target_type", "route", "results", "entities",
                    "warnings", "truncated", "next_offset", "quota", "generated_at"):
            assert key in first, key
        assert first["schema_version"] == 1 and first["route"]["passive_only"] is True
        if first["entity_count"] > 50:
            assert first["truncated"] and first["next_offset"] == 50 and len(first["entities"]) == 50
            second = svc_up.lookup(TARGET_IP, ["viewdns"], limit=50, offset=50)
            assert {e["value"] for e in second["entities"]}.isdisjoint({e["value"] for e in first["entities"]})

    def test_defang(self, netjail, svc_up, keyed) -> None:  # noqa: ANN001
        out = svc_up.lookup(TARGET_DOMAIN, ["virustotal"], defang=True)
        assert out["target"] == "evil-target[.]example" and out["defanged"] is True


# ---------------------------------------------------------------------------
# 4. Server startup / tool listing / install hint
# ---------------------------------------------------------------------------

PASSIVE_TOOLS = {"lookup", "list_providers", "rdap_domain", "dns_history", "ns_lookup", "tor_status", "urlscan_search",
                 "vt_relations", "evidence_list", "evidence_get",
                 "reverse_lookup", "record_search", "shodan_search", "shodan_history", "fingerprint_search", "bulk_lookup", "bulk_status", "urlscan_result",
                 "ct_search", "baseline_check"}
CASE_TOOLS = {"case_open", "case_close", "case_list", "case_show", "case_tag", "case_add", "export"}
ACTIVE_TOOLS = {"active_fetch", "asset_hash"}


async def _list(service, allow_active):  # noqa: ANN001
    from mcp import Client
    from mcp_server import build_server
    async with Client(build_server(service, allow_active=allow_active)) as client:
        tools = (await client.list_tools()).tools
        resources = (await client.list_resources()).resources
        prompts = (await client.list_prompts()).prompts
        method = await client.read_resource("stealthops://methodology")
        return tools, resources, prompts, method


class TestServer:
    def test_default_server_has_no_active_tools(self, svc_down) -> None:  # noqa: ANN001
        tools, resources, prompts, method = asyncio.run(_list(svc_down, False))
        names = {t.name for t in tools}
        assert names == PASSIVE_TOOLS | CASE_TOOLS
        assert all(t.annotations.read_only_hint for t in tools if t.name in PASSIVE_TOOLS)
        for t in tools:  # case tools write only the local case store
            if t.name in CASE_TOOLS:
                assert t.annotations.open_world_hint is False and t.annotations.destructive_hint is False
        assert [str(r.uri) for r in resources] == ["stealthops://methodology"]
        assert [p.name for p in prompts] == ["investigate_target"]
        assert "Attribution language" in method.contents[0].text

    def test_allow_active_registers_active_tools(self, svc_down) -> None:  # noqa: ANN001
        tools, *_ = asyncio.run(_list(svc_down, True))
        by_name = {t.name: t for t in tools}
        assert set(by_name) == PASSIVE_TOOLS | CASE_TOOLS | ACTIVE_TOOLS
        for name in ACTIVE_TOOLS:
            assert by_name[name].annotations.read_only_hint is False
            assert "CONTACTS THE TARGET" in (by_name[name].description or "")

    def test_active_tool_via_mcp_with_tor_down(self, netjail, svc_down) -> None:  # noqa: ANN001
        texts = asyncio.run(_mcp_calls(svc_down, [("active_fetch", {"url": f"https://{TARGET_DOMAIN}/"})], allow_active=True))
        assert '"tor_unavailable"' in texts[0] and '"sent": false' in texts[0]
        assert netjail.calls == []

    def test_stdio_server_lists_tools(self, tmp_path) -> None:  # noqa: ANN001
        """Real subprocess over stdio: proves nothing else is written to stdout."""
        script = (
            "import asyncio, sys\n"
            "from mcp import Client\n"
            "from mcp.client.stdio import StdioServerParameters\n"
            "async def main():\n"
            "    p = StdioServerParameters(command=sys.executable, args=['main.py', 'mcp'], cwd=sys.argv[1], env=dict(__import__('os').environ))\n"
            "    async with Client(p) as c:\n"
            "        print(sorted(t.name for t in (await c.list_tools()).tools))\n"
            "asyncio.run(main())\n"
        )
        env = dict(os.environ, CACHE_PATH=str(tmp_path / "c.db"), STEALTHOPS_KEYS_DIR=str(tmp_path / "k"))
        out = subprocess.run([sys.executable, "-c", script, ROOT], capture_output=True, text=True, timeout=120, env=env)
        assert out.returncode == 0, out.stderr[-2000:]
        assert str(sorted(PASSIVE_TOOLS | CASE_TOOLS)) in out.stdout

    def test_install_hint_without_sdk(self, tmp_path) -> None:  # noqa: ANN001
        script = (
            "import sys; sys.modules['mcp'] = None\n"
            "sys.argv = ['main.py', 'mcp']\n"
            "import main; raise SystemExit(main.main())\n"
        )
        env = dict(os.environ, CACHE_PATH=str(tmp_path / "c.db"), STEALTHOPS_KEYS_DIR=str(tmp_path / "k"))
        out = subprocess.run([sys.executable, "-c", script], capture_output=True, text=True, timeout=60, cwd=ROOT, env=env)
        assert out.returncode == 2
        assert "pip install" in out.stderr and out.stdout == ""
