"""v1.1.23: field-note fixes.

Output shaping (paging, caps, skipped, partial errors, rrtype collapse,
entity merging), provider corrections (GreyNoise 404, ViewDNS spam, Spur
label), rate safety (429 retry, per-provider concurrency) and registration
lookups (Public Suffix List, zone registries, mismatch detection,
normalized RDAP schema, privacy-proxy IDs).  All offline (netjail).
"""

from __future__ import annotations

import threading
import time

import pytest

from conftest import FakeTor, make_response
from test_safety_phase1 import FAKE_KEYS, TARGET_DOMAIN, TARGET_IP

import entities as ent
import psl
import service as service_mod
from service import StealthService, normalize_registration


@pytest.fixture
def svc(isolated_env):  # noqa: ANN001
    return StealthService(tor_engine=FakeTor(up=True), load_keystore=False)


@pytest.fixture
def keyed(monkeypatch, isolated_env):  # noqa: ANN001
    for name, value in FAKE_KEYS.items():
        monkeypatch.setenv(name, value)


# ---------------------------------------------------------------------------
# Provider corrections
# ---------------------------------------------------------------------------

class TestProviders:
    def test_greynoise_404_is_a_negative_result(self, netjail) -> None:  # noqa: ANN001
        from enrichment.providers import greynoise
        netjail.responder = lambda m, url, kw: make_response(url, 404, {"ip": TARGET_IP, "noise": False, "riot": False,
                                                                        "message": "IP not observed scanning the internet or contained in RIOT data set."})
        out = greynoise.run(TARGET_IP, "k")
        assert "error" not in out
        assert out["noise"] is False and out["riot"] is False and out["observed"] is False

    def test_greynoise_other_errors_still_errors(self, netjail) -> None:  # noqa: ANN001
        from enrichment.providers import greynoise
        netjail.responder = lambda m, url, kw: make_response(url, 401, {"message": "bad key"})
        assert "error" in greynoise.run(TARGET_IP, "k")

    def test_viewdns_spam_uses_ip_param_and_skips_domains(self, netjail) -> None:  # noqa: ANN001
        from enrichment.providers import viewdns
        netjail.responder = lambda m, url, kw: make_response(url, 200, {"response": {}})
        viewdns.run(TARGET_IP, "k")
        spam = [c.url for c in netjail.calls if "/spamdblookup/" in c.url]
        assert spam and all(f"ip={TARGET_IP}" in u and "host=" not in u for u in spam)
        netjail.calls.clear()
        viewdns.run(TARGET_DOMAIN, "k")
        assert not [c for c in netjail.calls if "/spamdblookup/" in c.url]

    def test_spur_organization_relabelled(self, netjail) -> None:  # noqa: ANN001
        from enrichment.providers import spur
        netjail.responder = lambda m, url, kw: make_response(url, 200, {"ip": TARGET_IP, "organization": "Jane Customer",
                                                                        "as": {"number": 1, "organization": "Hoster"}})
        out = spur.run(TARGET_IP, "k")
        assert out["whois_organization"] == "Jane Customer" and "organization" not in out
        assert out["as_organization"] == "Hoster"


# ---------------------------------------------------------------------------
# Rate safety
# ---------------------------------------------------------------------------

class TestRateSafety:
    def test_429_retried_then_succeeds(self, monkeypatch, keyed) -> None:  # noqa: ANN001
        from enrichment import manager as mgr_mod
        monkeypatch.setattr(mgr_mod, "RATE_LIMIT_RETRY_DELAYS", (0.0, 0.0))
        calls = []

        class Adapter:
            @staticmethod
            def run(target, key):  # noqa: ANN001
                calls.append(1)
                return {"error": "http 429: too many concurrent requests"} if len(calls) < 2 else {"ok": 1}

        monkeypatch.setitem(mgr_mod._PROVIDER_ADAPTERS, "censys", Adapter)
        out = mgr_mod.EnrichmentManager()._run_provider("censys", TARGET_IP, "k")
        assert out == {"ok": 1} and len(calls) == 2

    def test_429_gives_up_marked_rate_limited(self, monkeypatch, keyed) -> None:  # noqa: ANN001
        from enrichment import manager as mgr_mod
        monkeypatch.setattr(mgr_mod, "RATE_LIMIT_RETRY_DELAYS", (0.0,))

        class Adapter:
            @staticmethod
            def run(target, key):  # noqa: ANN001
                return {"error": "http 429: rate limit exceeded"}

        monkeypatch.setitem(mgr_mod._PROVIDER_ADAPTERS, "censys", Adapter)
        out = mgr_mod.EnrichmentManager()._run_provider("censys", TARGET_IP, "k")
        assert out.get("rate_limited") is True

    def test_non_429_errors_not_retried(self, monkeypatch, keyed) -> None:  # noqa: ANN001
        from enrichment import manager as mgr_mod
        calls = []

        class Adapter:
            @staticmethod
            def run(target, key):  # noqa: ANN001
                calls.append(1)
                return {"error": "http 401: unauthorized"}

        monkeypatch.setitem(mgr_mod._PROVIDER_ADAPTERS, "censys", Adapter)
        mgr_mod.EnrichmentManager()._run_provider("censys", TARGET_IP, "k")
        assert len(calls) == 1

    def test_censys_never_runs_concurrently(self, monkeypatch, keyed) -> None:  # noqa: ANN001
        from enrichment import manager as mgr_mod
        active, peak, lock = [0], [0], threading.Lock()

        class Adapter:
            @staticmethod
            def run(target, key):  # noqa: ANN001
                with lock:
                    active[0] += 1
                    peak[0] = max(peak[0], active[0])
                time.sleep(0.05)
                with lock:
                    active[0] -= 1
                return {"ok": 1}

        monkeypatch.setitem(mgr_mod._PROVIDER_ADAPTERS, "censys", Adapter)
        manager = mgr_mod.EnrichmentManager()
        threads = [threading.Thread(target=manager._run_provider, args=("censys", TARGET_IP, "k")) for _ in range(4)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        assert peak[0] == 1


# ---------------------------------------------------------------------------
# Output shaping
# ---------------------------------------------------------------------------

def _many_domains_responder(n: int = 120):
    domains = [f"site{i}.example.org" for i in range(n)]
    return lambda m, url, kw: make_response(url, 200, {"response": {"domains": [{"name": d} for d in domains]}})


class TestOutputShape:
    def test_later_pages_return_entities_only(self, netjail, svc, keyed) -> None:  # noqa: ANN001
        netjail.responder = _many_domains_responder()
        first = svc.lookup(TARGET_IP, ["viewdns"], limit=50)
        assert first["results"] and first["next_offset"] == 50
        calls_after_first = len(netjail.calls)
        second = svc.lookup(TARGET_IP, ["viewdns"], limit=50, offset=50)
        assert second["results"] == {} and second["results_omitted"]
        assert len(second["entities"]) == 50
        assert len(netjail.calls) == calls_after_first, "page 2 must come from cache"
        last = svc.lookup(TARGET_IP, ["viewdns"], limit=50, offset=100)
        assert last["next_offset"] is None

    def test_provider_lists_capped_entities_complete(self, netjail, svc, keyed) -> None:  # noqa: ANN001
        netjail.responder = _many_domains_responder()
        out = svc.lookup(TARGET_IP, ["viewdns"], limit=500)
        data = out["results"]["viewdns"]["data"]
        assert all(len(v) <= service_mod.RESULT_LIST_CAP for v in data.values() if isinstance(v, list))
        assert out["entity_count"] >= 120 and len(out["entities"]) == out["entity_count"]

    def test_summary_mode(self, netjail, svc, keyed) -> None:  # noqa: ANN001
        netjail.responder = _many_domains_responder()
        out = svc.lookup(TARGET_IP, ["viewdns"], summary=True)
        data = out["results"]["viewdns"]["data"]
        assert out["summary"] is True
        assert not any(isinstance(v, list) for v in data.values())
        assert any(k.endswith("_count") for k in data)

    def test_unconfigured_providers_listed_as_skipped(self, netjail, svc, monkeypatch) -> None:  # noqa: ANN001
        monkeypatch.setenv("VIRUSTOTAL_API_KEY", FAKE_KEYS["VIRUSTOTAL_API_KEY"])
        svc.manager.reload_keys()
        out = svc.lookup(TARGET_DOMAIN)
        skipped = {s["provider"]: s["reason"] for s in out["skipped"]}
        assert skipped.get("otx") == "missing_api_key"
        assert skipped.get("shodan", "").startswith("unsupported_target_type")
        assert "otx" not in out["results"] and "virustotal" in out["results"]
        assert "validin" not in skipped  # on-demand providers aren't "missing"

    def test_partial_errors_become_warnings(self, monkeypatch, svc, keyed) -> None:  # noqa: ANN001
        monkeypatch.setattr(svc.manager, "run_one", lambda target, provider, passive_only=False:
                            {"ok_part": 1, "reverseip_error": "http 500: upstream"})
        out = svc.lookup(TARGET_IP, ["viewdns"])
        entry = out["results"]["viewdns"]
        assert entry["ok"] is True and entry["partial_errors"] == {"reverseip_error": "http 500: upstream"}
        assert any("reverseip_error" in w for w in out["warnings"])

    def test_soa_and_hinfo_collapsed(self) -> None:
        payload = {"rrsets": [{"rrtype": "A", "rdata": ["1.2.3.4"]}, {"rrtype": "SOA", "rdata": ["x"]},
                              {"rrtype": "SOA", "rdata": ["y"]}, {"rrtype": "HINFO", "rdata": ["RFC8482"]}]}
        out, dropped = service_mod._collapse_low_value_rrsets(payload)
        assert [r["rrtype"] for r in out["rrsets"]] == ["A"] and dropped == {"SOA": 2, "HINFO": 1}

    def test_entities_merged_per_source(self) -> None:
        merged = ent.dedupe([
            {"type": "ip", "value": "1.2.3.4", "source": "dnsdb", "relation": "a A", "first_seen": "2024-03-01"},
            {"type": "ip", "value": "1.2.3.4", "source": "dnsdb", "relation": "b A", "first_seen": "2024-01-01",
             "last_seen": "2024-12-01"},
            {"type": "ip", "value": "1.2.3.4", "source": "urlscan", "relation": "page IP"},
        ])
        assert len(merged) == 2
        dnsdb = next(e for e in merged if e["source"] == "dnsdb")
        assert dnsdb["relations"] == ["a A", "b A"] and dnsdb["relation"] == "a A"
        assert dnsdb["first_seen"] == "2024-01-01" and dnsdb["last_seen"] == "2024-12-01"


# ---------------------------------------------------------------------------
# Registrable domains + RDAP
# ---------------------------------------------------------------------------

class TestPublicSuffix:
    @pytest.mark.parametrize("host,expected", [
        ("www.example.co.uk", "example.co.uk"),
        ("a.b.example.com", "example.com"),
        ("shop.acme.com.de", "acme.com.de"),       # CentralNic zone: registered at CentralNic
        ("acme.us.com", "acme.us.com"),
        ("someone.github.io", "github.io"),        # platform: only the platform is registered
    ])
    def test_registration_domain(self, host, expected) -> None:  # noqa: ANN001
        assert psl.registration_domain(host) == expected

    def test_zone_and_platform_flags(self) -> None:
        assert psl.analyze("acme.com.de").registry_zone == "com.de"
        assert psl.analyze("someone.github.io").platform_suffix == "github.io"
        assert psl.analyze("example.com").platform_suffix is None

    def test_bundled_list_present_with_private_section(self) -> None:
        text = psl._list_path().read_text(encoding="utf-8")
        assert "===BEGIN PRIVATE DOMAINS===" in text and "\ncom.de\n" in text


def _engine():
    from core_ops import QueryConfig, StealthQueryEngine
    return StealthQueryEngine(FakeTor(up=True), QueryConfig(route_mode="public"))


def _rdap(name: str) -> dict:
    return {"objectClassName": "domain", "ldhName": name, "status": ["active"],
            "events": [{"eventAction": "registration", "eventDate": "2025-04-30T05:18:24Z"}],
            "nameservers": [{"ldhName": "ns1.example.net"}],
            "entities": [{"roles": ["registrar"], "vcardArray": ["vcard", [["fn", {}, "text", "Some Registrar"]]]}]}


class TestRegistration:
    def test_zone_domain_goes_to_zone_registry(self, netjail) -> None:  # noqa: ANN001
        netjail.responder = lambda m, url, kw: (make_response(url, 200, _rdap("acme.com.de"))
                                                if "rdap.centralnic.com/com.de/domain/acme.com.de" in url else None)
        out = _engine().whois_lookup("www.acme.com.de")
        assert out["domain"] == "acme.com.de" and out["registrar"] == "Some Registrar"
        assert not any("denic" in c.host for c in netjail.calls)
        assert not any(c.kind == "socket" for c in netjail.calls)  # no port-43 to the TLD server

    def test_registry_answer_for_other_domain_discarded(self, netjail, monkeypatch) -> None:  # noqa: ANN001
        from core_ops import StealthQueryEngine
        monkeypatch.setattr(StealthQueryEngine, "_rdap_bootstrap", {"test": "https://rdap.registry.test/"})
        monkeypatch.setattr(StealthQueryEngine, "_port43_allowed", lambda self: False)
        netjail.responder = lambda m, url, kw: make_response(url, 200, _rdap("parent.test")) if "rdap" in url else None
        out = _engine().whois_lookup("child.test")
        assert out.get("registrar") is None
        assert "parent.test" in out.get("registration_scope_warning", "")

    def test_platform_subdomain_warned(self, netjail, monkeypatch) -> None:  # noqa: ANN001
        from core_ops import StealthQueryEngine
        monkeypatch.setattr(StealthQueryEngine, "_rdap_bootstrap", {"io": "https://rdap.registry.test/"})
        monkeypatch.setattr(StealthQueryEngine, "_port43_allowed", lambda self: False)
        netjail.responder = lambda m, url, kw: make_response(url, 200, _rdap("github.io")) if "rdap" in url else None
        out = _engine().whois_lookup("someone.github.io")
        assert out["domain"] == "github.io" and "shared platform suffix" in out["registration_scope_warning"]

    def test_normalized_schema(self) -> None:
        record = {
            "domain": "example.test", "domain_name": ["EXAMPLE.TEST", "example.test"],
            "registrar": "Reg Inc", "status": ["None", "server delete prohibited",
                                               "clientTransferProhibited https://icann.org/epp#clientTransferProhibited"],
            "creation_date": ["2024-01-02 03:04:05+00:00", "0001-01-01 00:00:00"],
            "updated_date": "2025-06-01T00:00:00Z", "expiration_date": None,
            "emails": "abc0123456789def0123.protect@withheldforprivacy.com",
            "name_servers": ["NS1.EXAMPLE.NET.", "ns1.example.net"],
            "raw_whois": "Domain: example.test\nSocket not responding: [Errno 11001] getaddrinfo failed",
            "whois_warning": "domain WHOIS fallback via RDAP (https://rdap.example/)",
        }
        out, warnings = normalize_registration(record)
        assert out["creation_date"] == "2024-01-02T03:04:05Z"
        assert out["updated_date"] == "2025-06-01T00:00:00Z" and out["expiration_date"] is None
        assert out["status"] == ["server delete prohibited", "clientTransferProhibited"]
        assert out["name_servers"] == ["ns1.example.net"]
        assert isinstance(out["emails"], list) and out["domain_name"] == "example.test"
        assert "Socket" not in (out["raw_whois"] or "")
        assert any("transport errors" in w for w in warnings)
        assert out["privacy_proxy"]["id"] == "abc0123456789def0123"

    def test_rdap_domain_emits_privacy_proxy_entity(self, svc, monkeypatch) -> None:  # noqa: ANN001
        from core_ops import StealthQueryEngine
        monkeypatch.setattr(StealthQueryEngine, "whois_lookup", lambda self, d, on_retry=None: {
            "domain": d, "registrar": "Reg", "emails": ["abc0123456789def0123.protect@withheldforprivacy.com"],
            "whois_warning": "via RDAP"})
        out = svc.rdap_domain("example.test")
        wfp = [e for e in out["entities"] if e["type"] == "email"]
        assert wfp and wfp[0]["privacy_proxy_id"] == "abc0123456789def0123"
        assert wfp[0]["privacy_service"] == "Withheld for Privacy (Namecheap)"
