"""Mnemonic passive DNS (fallback for DNSDB) and the Tor exit / relay check."""
from __future__ import annotations

from conftest import make_response
from stealthops import entities as ent
from stealthops.enrichment import EnrichmentManager, PROVIDER_ALIASES, PROVIDER_SPECS
from stealthops.enrichment.providers import mnemonic, torproject

MS_2025 = 1735689600000   # 2025-01-01T00:00:00Z
MS_2026 = 1767225600000   # 2026-01-01T00:00:00Z

PDNS_DOMAIN = {"responseCode": 200, "count": 3, "data": [
    {"query": "evil-target.example", "answer": "203.0.113.10", "rrtype": "a", "createdTimestamp": MS_2025,
     "lastUpdatedTimestamp": MS_2026, "firstSeenTimestamp": 0, "lastSeenTimestamp": 0, "times": 12},
    {"query": "evil-target.example", "answer": "2001:db8::10", "rrtype": "a", "firstSeenTimestamp": MS_2025,
     "lastSeenTimestamp": MS_2025, "times": 2},
]}
PDNS_IP = {"responseCode": 200, "count": 1, "data": [
    {"query": "relay.example.com", "answer": "203.0.113.10", "rrtype": "a", "firstSeenTimestamp": MS_2025,
     "lastSeenTimestamp": MS_2026, "times": 5}]}


class TestMnemonic:
    def test_domain_rows(self, netjail):  # noqa: ANN001
        seen = {}
        netjail.responder = lambda m, url, kw: (seen.update(url=url, h=kw.get("headers")), make_response(url, 200, PDNS_DOMAIN))[1]
        out = mnemonic.run("evil-target.example", "")
        assert seen["url"].startswith("https://api.mnemonic.no/pdns/v3/evil-target.example")
        assert "Argus-API-Key" not in seen["h"]
        first, second = out["records"]
        assert first["answer"] == "203.0.113.10" and first["first_seen"] == "2025-01-01T00:00:00Z"
        assert first["last_seen"] == "2026-01-01T00:00:00Z" and first["count"] == 12
        assert second["rrtype"] == "AAAA"
        assert out["record_count"] == 3 and out["limit_hit"] is True
        found = {(e["type"], e["value"]): e for e in ent.extract("mnemonic", out)}
        assert found[("ip", "203.0.113.10")]["first_seen"] == "2025-01-01T00:00:00Z"

    def test_ip_names_and_key(self, netjail, monkeypatch):  # noqa: ANN001
        monkeypatch.setenv("MNEMONIC_API_KEY", "mn-secret")
        seen = {}
        netjail.responder = lambda m, url, kw: (seen.update(h=kw.get("headers")), make_response(url, 200, PDNS_IP))[1]
        out = mnemonic.run("203.0.113.10", "")
        assert seen["h"]["Argus-API-Key"] == "mn-secret"
        assert out["names"] == ["relay.example.com"]
        found = ent.extract("mnemonic", out)
        assert found[0]["value"] == "relay.example.com" and "resolved to this IP" in found[0]["relation"]
        assert "mn-secret" in EnrichmentManager().secret_values()

    def test_quota_error_is_transient(self, netjail):  # noqa: ANN001
        netjail.responder = lambda m, url, kw: make_response(url, 429, {"message": "quota"})
        out = mnemonic.run("evil-target.example", "")
        assert "quota" in out["error"] and out["transient"] is True

    def test_fallback_only_without_dnsdb(self, monkeypatch):
        assert PROVIDER_SPECS["mnemonic"].fallback_for == ("dnsdb",) and PROVIDER_ALIASES["mn"] == "mnemonic"
        monkeypatch.delenv("DNSDB_API_KEY", raising=False)
        assert "mnemonic" in EnrichmentManager().resolve_requested("all")
        monkeypatch.setenv("DNSDB_API_KEY", "k")
        manager = EnrichmentManager()
        assert "mnemonic" not in manager.resolve_requested("all")
        assert manager.resolve_requested("mnemonic") == ["mnemonic"]  # named: always
        from stealthops.web_render import free_providers
        assert "mnemonic" not in free_providers() and "torproject" in free_providers()


class TestDnsHistoryFallback:
    def test_no_dnsdb_key_uses_mnemonic(self, netjail, svc, monkeypatch):  # noqa: ANN001
        monkeypatch.delenv("DNSDB_API_KEY", raising=False)
        svc.manager.reload_keys()
        netjail.responder = lambda m, url, kw: make_response(url, 200, PDNS_DOMAIN)
        out = svc.dns_history("evil-target.example")
        assert "mnemonic" in out["results"] and "dnsdb" not in out["results"]
        assert any("Mnemonic passive DNS used" in w for w in out["warnings"])

    def test_dnsdb_failure_falls_back(self, netjail, svc_keyed, monkeypatch):  # noqa: ANN001
        monkeypatch.setenv("DNSDB_API_KEY", "k")
        svc_keyed.manager.reload_keys()

        def responder(m, url, kw):  # noqa: ANN001
            if "mnemonic" in url:
                return make_response(url, 200, PDNS_DOMAIN)
            return make_response(url, 503, {"error": "down"})
        netjail.responder = responder
        out = svc_keyed.dns_history("evil-target.example")
        assert out["results"]["mnemonic"]["ok"] and out["results"]["dnsdb"]["error"]
        assert out["warnings"][0].startswith("dnsdb failed")
        assert ("ip", "203.0.113.10") in {(e["type"], e["value"]) for e in out["entities"]}


SUMMARY = {"relays": [
    {"n": "ExampleRelay", "f": "F" * 40, "a": ["203.0.113.20", "[2001:db8::20]"], "r": True},
    {"n": "OtherRelay", "f": "E" * 40, "a": ["198.51.100.30"], "r": False}]}
DETAILS = {"relays": [{"nickname": "ExampleRelay", "fingerprint": "F" * 40, "running": True,
                       "flags": ["Exit", "Running", "Valid"], "as": "AS64500", "as_name": "Example Hosting",
                       "first_seen": "2024-05-01 00:00:00", "last_seen": "2026-01-01 00:00:00",
                       "contact": "operator at relay.example.com", "effective_family": ["F" * 40, "D" * 40]}]}


def _tor_responder(m, url, kw):  # noqa: ANN001
    if "torbulkexitlist" in url:
        return make_response(url, 200, "203.0.113.21\n203.0.113.20\n", content_type="text/plain")
    if "/summary" in url:
        return make_response(url, 200, SUMMARY)
    if "/details" in url:
        return make_response(url, 200, DETAILS)
    return make_response(url, 404, {})


class TestTor:
    def test_exit_relay_with_details(self, netjail):  # noqa: ANN001
        netjail.responder = _tor_responder
        out = torproject.run("203.0.113.20", "")
        assert out["tor_exit"] and out["tor_relay"]
        relay = out["relays"][0]
        assert relay["nickname"] == "ExampleRelay" and relay["family_size"] == 2 and relay["link"].endswith("F" * 40)
        assert "Tor users" in out["note"] and torproject.summary(out) == "Tor: exit relay address"

    def test_ipv6_relay_and_exit_only_and_none(self, netjail):  # noqa: ANN001
        netjail.responder = _tor_responder
        assert torproject.run("2001:db8::20", "")["tor_relay"] is True
        exit_only = torproject.run("203.0.113.21", "")
        assert exit_only["tor_exit"] and not exit_only["tor_relay"] and "relays" not in exit_only
        none = torproject.run("192.0.2.1", "")
        assert not none["tor_exit"] and not none["tor_relay"] and "ExoneraTor" in none["note"]
        lists = sum(1 for c in netjail.calls if "torbulkexitlist" in c.url or c.url.endswith("/summary?type=relay"))
        assert lists == 2  # both lists downloaded once, then matched from memory

    def test_lists_down(self, netjail):  # noqa: ANN001
        netjail.responder = lambda m, url, kw: make_response(url, 503, "down", content_type="text/plain")
        out = torproject.run("203.0.113.20", "")
        assert out["error"] and out["transient"]

    def test_registered(self):
        assert PROVIDER_SPECS["torproject"].target_types == ("ip",) and PROVIDER_ALIASES["tr"] == "torproject"

    def test_core_check_never_downloads(self, netjail):  # noqa: ANN001
        netjail.responder = _tor_responder
        out = torproject.check(["203.0.113.20"], wait=0)
        assert out == {"checked": 0, "matches": [], "status": "unavailable"} and not netjail.calls
        assert torproject.format_lines(out, single_ip=True) == ["  Tor lists not downloaded yet"]

    def test_core_check_uses_lists_on_hand(self, netjail):  # noqa: ANN001
        netjail.responder = _tor_responder
        torproject.run("192.0.2.1", "")              # the provider (or the launch warm-up) downloads them
        before = len(netjail.calls)
        out = torproject.check(["203.0.113.20", "198.51.100.30", "192.0.2.1", "203.0.113.20"])
        assert len(netjail.calls) == before and out["checked"] == 3
        assert out["matches"] == [{"ip": "203.0.113.20", "role": "exit", "nickname": "ExampleRelay"},
                                  {"ip": "198.51.100.30", "role": "relay", "nickname": "OtherRelay"}]
        lines = torproject.format_lines(out, single_ip=False)
        assert lines[0].startswith("  203.0.113.20  Tor EXIT relay ExampleRelay: traffic") and "not an exit" in lines[1]
        assert torproject.format_lines(torproject.check(["192.0.2.1"]), single_ip=True) == [
            "  not a Tor exit or relay (last week's lists)"]
        assert torproject.format_lines(torproject.check(["192.0.2.1"]), single_ip=False) == []

    def test_compact_render(self, netjail):  # noqa: ANN001
        from stealthops.enrichment_render import EnrichmentRenderer
        netjail.responder = _tor_responder
        text = EnrichmentRenderer(False).render({"selection": ["torproject"], "resolved": ["torproject"],
                                                 "providers": {"torproject": torproject.run("203.0.113.20", "")}})
        assert "Selection:" not in text and "checked" not in text and "tor_exit" not in text
        assert "[Tor relays] Tor exit relay: traffic from this IP comes from Tor users" in text
        assert "ExampleRelay" in text and "Exit, Running, Valid" in text and "AS64500 (Example Hosting)" in text
        assert "2024-05-01" in text and "operator" in text
        none = EnrichmentRenderer(False).render({"selection": ["torproject"], "resolved": ["torproject"],
                                                 "providers": {"torproject": torproject.run("192.0.2.1", "")}})
        assert none.count("\n- ") == 1 and "Not a Tor exit or relay" in none
        assert "- Open in Tor Metrics: https://metrics.torproject.org/rs.html#search/192.0.2.1" in none


class TestMnemonicZero:
    def test_absence_explained(self, netjail):  # noqa: ANN001
        netjail.responder = lambda m, url, kw: make_response(url, 200, {"responseCode": 200, "count": 0, "data": []})
        out = mnemonic.run("evil-target.example", "")
        assert out["not_seen"] is True and "absence means little" in out["note"]
        assert "not seen" in mnemonic.summary(out)
