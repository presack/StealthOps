"""v1.1.26: retest fixes (cache versioning, partial providers, benign scanners, comment grouping)."""

from __future__ import annotations

import pytest

import cache
import entities as ent
import noise
from conftest import FakeTor, make_response
from service import StealthService
from test_safety_phase1 import FAKE_KEYS, TARGET_DOMAIN, TARGET_IP


@pytest.fixture
def svc(isolated_env, monkeypatch):  # noqa: ANN001
    for k, v in FAKE_KEYS.items():
        monkeypatch.setenv(k, v)
    return StealthService(tor_engine=FakeTor(up=True), load_keystore=False)


class TestCacheVersioning:
    def test_entry_from_older_build_not_served(self, isolated_env, monkeypatch) -> None:  # noqa: ANN001
        monkeypatch.setattr(cache, "_version_tag", lambda: "1.1.22+1")
        cache.put("acme.com.de", "mcp:rdap", {"domain": "com.de"})
        assert cache.get("acme.com.de", "mcp:rdap")
        monkeypatch.setattr(cache, "_version_tag", lambda: "1.1.26+1")
        assert cache.get("acme.com.de", "mcp:rdap") is None

    def test_validin_scope_survives_upgrades(self, isolated_env, monkeypatch) -> None:  # noqa: ANN001
        monkeypatch.setattr(cache, "_version_tag", lambda: "1.1.22+1")
        cache.put(TARGET_DOMAIN, "validin:api", {"records": 1})
        monkeypatch.setattr(cache, "_version_tag", lambda: "1.1.26+1")
        assert cache.get(TARGET_DOMAIN, "validin:api")

    def test_rdap_rejects_cached_parent_zone_and_fresh_bypasses(self, svc, monkeypatch) -> None:  # noqa: ANN001
        from core_ops import StealthQueryEngine
        calls = []
        monkeypatch.setattr(StealthQueryEngine, "whois_lookup", lambda self, d, on_retry=None: (
            calls.append(d) or {"domain": "acme.com.de", "registrar": "Real Registrar", "whois_warning": "via RDAP"}))
        cache.put("acme.com.de", "mcp:rdap", {"domain": "com.de", "registrar": "DENIC parent"})
        out = svc.rdap_domain("acme.com.de")
        assert out["results"]["rdap"]["data"]["registrar"] == "Real Registrar" and len(calls) == 1
        svc.rdap_domain("acme.com.de")
        assert len(calls) == 1  # now cached
        svc.rdap_domain("acme.com.de", fresh=True)
        assert len(calls) == 2

    def test_provider_parent_zone_warning(self, svc, monkeypatch) -> None:  # noqa: ANN001
        monkeypatch.setattr(svc.manager, "run_one", lambda t, p, passive_only=False:
                            {"domain_name": "com.de", "subdomains": ["a.acme.com.de"]})
        out = svc.lookup("acme.com.de", ["viewdns"])
        assert "parent zone" in out["results"]["viewdns"]["registration_scope_warning"]
        assert any("parent zone" in w for w in out["warnings"])


class TestPartialProviders:
    def test_viewdns_whois_timeout_keeps_other_data(self, netjail) -> None:  # noqa: ANN001
        from enrichment.providers import viewdns

        def responder(m, url, kw):  # noqa: ANN001
            if "/whois/v2/" in url:
                return make_response(url, 504, "gateway timeout", content_type="text/plain")
            if "/reverseip/" in url:
                return make_response(url, 200, {"response": {"domains": [{"name": "cohost.example"}]}})
            return make_response(url, 200, {"response": {}})
        netjail.responder = responder
        out = viewdns.run(TARGET_DOMAIN, "k")
        assert "error" not in out and out["partial_whois_error"]
        assert out["reverseip_domains"] == ["cohost.example"]

    def test_viewdns_error_when_nothing_worked(self, netjail) -> None:  # noqa: ANN001
        from enrichment.providers import viewdns
        netjail.responder = lambda m, url, kw: make_response(url, 500, "down", content_type="text/plain")
        assert "error" in viewdns.run(TARGET_DOMAIN, "k")

    def test_service_treats_error_with_data_as_partial(self, svc, monkeypatch) -> None:  # noqa: ANN001
        monkeypatch.setattr(svc.manager, "run_one", lambda t, p, passive_only=False:
                            {"error": "whois/v2: read timeout", "reverseip_domains": ["cohost.example"]})
        out = svc.lookup(TARGET_DOMAIN, ["viewdns"])
        entry = out["results"]["viewdns"]
        assert entry["ok"] and entry["partial"] and entry["partial_errors"]["error"].startswith("whois/v2")
        assert ("domain", "cohost.example") in {(e["type"], e["value"]) for e in out["entities"]}


class TestBenignScanners:
    def test_greynoise_benign_is_low(self, netjail) -> None:  # noqa: ANN001
        from enrichment.providers import greynoise
        netjail.responder = lambda m, url, kw: make_response(url, 200, {"ip": TARGET_IP, "noise": True, "riot": False,
                                                                        "classification": "benign", "name": "Shodan.io"})
        assert greynoise.run(TARGET_IP, "k")["risk_level"] == "low"

    def test_known_benign_scanner_flag(self, svc, monkeypatch) -> None:  # noqa: ANN001
        payloads = {"greynoise": {"classification": "benign", "name": "Shodan.io", "noise": True},
                    "abuseipdb": {"abuse_confidence_score": 100, "risk_level": "high"}}
        monkeypatch.setattr(svc.manager, "run_one", lambda t, p, passive_only=False: payloads[p])
        out = svc.lookup(TARGET_IP, ["greynoise", "abuseipdb"])
        assert out["noise"]["known_benign_scanner"] and "Shodan.io" in out["noise"]["known_benign_scanner_reason"]
        assert any("known benign scanner" in w for w in out["warnings"])

    def test_unclassified_scanner_not_benign(self) -> None:
        block = noise.assess(TARGET_IP, "ip", {"greynoise": {"data": {"classification": "unknown", "noise": True}}})
        assert block["known_benign_scanner"] is False


class TestAbuseComments:
    def test_comments_grouped_by_pattern(self, netjail) -> None:  # noqa: ANN001
        from enrichment.providers import abuseipdb
        tool = "(https://github.com/sefinek/UFW-AbuseIPDB-Reporter)"
        reports = [{"reportedAt": f"2026-12-0{i}T00:00:00Z", "categories": [14],
                    "comment": f"Blocked by UFW [{port}/tcp] from {TARGET_IP}:{40000 + i} TTL={40 + i} {tool}"}
                   for i, port in enumerate((22, 80, 443, 8080), start=1)]
        reports.append({"reportedAt": "2026-11-01T00:00:00Z", "categories": [21], "comment": "GET /x.php from hxxp://drop.example/a.sh"})
        netjail.responder = lambda m, url, kw: make_response(url, 200, {"data": {"abuseConfidenceScore": 50, "reports": reports}})
        out = abuseipdb.run(TARGET_IP, "k")
        top = out["report_comments"][0]
        assert top["times_reported"] == 4 and top["pattern"].startswith("Blocked by UFW [<n>/tcp] from <ip>")
        assert "<reporter-tool>" in top["pattern"]
        assert len(out["report_comments"]) == 2

    def test_reporter_tool_url_tagged_noise(self) -> None:
        found = ent.text_entities("see https://github.com/sefinek/UFW-AbuseIPDB-Reporter and http://drop.example/a.sh",
                                  "abuseipdb", "mentioned in abuse report comment")
        tags = {e["value"]: e.get("noise") for e in found if e["type"] == "url"}
        assert tags["https://github.com/sefinek/UFW-AbuseIPDB-Reporter"] == "reporter_tool"
        assert tags["http://drop.example/a.sh"] is None
