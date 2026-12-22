"""Noise detection: wildcard DNS, shared infrastructure, benign scanners, known-noise list."""

from __future__ import annotations

import pytest

from conftest import FakeTor, make_response
from helpers import FAKE_KEYS, TARGET_DOMAIN, TARGET_IP
from stealthops import noise
from stealthops.service import StealthService


def _entry(data):  # noqa: ANN001
    return {"ok": True, "data": data}


def _wild_rows(n: int, ip: str = "198.51.100.7"):  # noqa: ANN001
    return [{"rrname": f"host{i}.{TARGET_DOMAIN}", "rrtype": "A", "rdata": [ip]} for i in range(n)]


class TestWildcard:
    def test_wildcard_record_alone_is_enough(self) -> None:
        results = {"dnsdb": _entry({"subdomain_rrsets": [{"rrname": f"*.{TARGET_DOMAIN}", "rrtype": "A", "rdata": ["1.2.3.4"]}]})}
        block = noise.assess(TARGET_DOMAIN, "domain", results)
        assert block["wildcard_dns_suspected"] and "wildcard record" in block["wildcard_evidence"][0]

    def test_cap_plus_random_labels(self) -> None:
        subs = [f"{lbl}.{TARGET_DOMAIN}" for lbl in ("notexists123", "x7f3kq9z2m1a", "qwxzrtplkmnb", "www")]
        results = {"securitytrails": _entry({"subdomain_count": 2000, "subdomains": subs})}
        block = noise.assess(TARGET_DOMAIN, "domain", results)
        assert block["wildcard_dns_suspected"] and len(block["wildcard_evidence"]) == 2

    def test_cap_alone_is_only_a_hint(self) -> None:
        subs = [f"{lbl}.{TARGET_DOMAIN}" for lbl in ("www", "mail", "vpn")]
        block = noise.assess(TARGET_DOMAIN, "domain", {"securitytrails": _entry({"subdomain_count": 2000, "subdomains": subs})})
        assert not block["wildcard_dns_suspected"] and len(block["wildcard_evidence"]) == 1

    def test_same_ip_set_across_subdomains(self) -> None:
        results = {"dnsdb": _entry({"subdomain_rrsets": _wild_rows(12)}),
                   "urlscan": _entry({"recent_scans": [{"domain": f"notexists{i}.{TARGET_DOMAIN}"} for i in range(3)]})}
        block = noise.assess(TARGET_DOMAIN, "domain", results)
        assert block["wildcard_dns_suspected"]
        assert any("same IP set" in e for e in block["wildcard_evidence"])

    def test_normal_domain_clean(self) -> None:
        rows = [{"rrname": f"{n}.{TARGET_DOMAIN}", "rrtype": "A", "rdata": [f"203.0.113.{i}"]}
                for i, n in enumerate(("www", "mail", "vpn", "api", "dev", "shop", "blog", "cdn", "auth", "portal"))]
        block = noise.assess(TARGET_DOMAIN, "domain", {"dnsdb": _entry({"subdomain_rrsets": rows})})
        assert not block["wildcard_dns_suspected"] and block["wildcard_evidence"] == []

    @pytest.mark.parametrize("label", ["www", "mail", "autodiscover", "customerportal", "documentation", "selector1",
                                       "kubernetes-dashboard", "staging2", "mta-sts"])
    def test_real_labels_not_random(self, label) -> None:  # noqa: ANN001
        assert not noise.looks_random(label)

    @pytest.mark.parametrize("label", ["notexists123", "x7f3kq9z2m1a", "qwxzrtplkmnb", "nonexistent-abc"])
    def test_random_labels(self, label) -> None:  # noqa: ANN001
        assert noise.looks_random(label)


class TestSharedInfrastructure:
    def test_cdn_by_asn_name_and_published_range(self) -> None:
        assert noise.cdn_for_ip("9.9.9.9", 13335) == "AS13335 Cloudflare"
        assert "CloudFront" in noise.cdn_for_ip("9.9.9.9", 16509, "AMAZON-02 CloudFront")
        assert noise.cdn_for_ip("104.16.1.1") == "Cloudflare (published ranges)"

    @pytest.mark.parametrize("asn,owner", [(24940, "Hetzner Online GmbH"), (16509, "AMAZON-02"), (14061, "DigitalOcean")])
    def test_cloud_vps_not_treated_as_cdn(self, asn, owner) -> None:  # noqa: ANN001
        assert noise.cdn_for_ip(TARGET_IP, asn, owner) is None

    def test_mass_shared_hosting_by_count(self) -> None:
        block = noise.assess(TARGET_IP, "ip", {"viewdns": _entry({"reverseip_domain_count": 850})})
        assert block["shared_infrastructure"] and "850" in block["shared_infrastructure_reason"]

    def test_dedicated_ip_clean(self) -> None:
        block = noise.assess(TARGET_IP, "ip", {"viewdns": _entry({"reverseip_domain_count": 3}),
                                               "ipinfo": _entry({"asn": "AS24940", "org": "AS24940 Hetzner"})})
        assert not block["shared_infrastructure"]


class TestServiceIntegration:
    @pytest.fixture
    def svc(self, isolated_env, monkeypatch):  # noqa: ANN001
        for k, v in FAKE_KEYS.items():
            monkeypatch.setenv(k, v)
        return StealthService(tor_engine=FakeTor(up=True), load_keystore=False)

    def test_wildcard_entities_tagged_and_last(self, svc, monkeypatch) -> None:  # noqa: ANN001
        rows = _wild_rows(12) + [{"rrname": f"*.{TARGET_DOMAIN}", "rrtype": "A", "rdata": ["198.51.100.7"]}]
        payload = {"domain": TARGET_DOMAIN, "rrsets": [{"rrname": TARGET_DOMAIN, "rrtype": "A", "rdata": ["203.0.113.5"]}],
                   "subdomain_rrsets": rows}
        monkeypatch.setattr(svc.manager, "run_one", lambda t, p, passive_only=False: payload)
        out = svc.lookup(TARGET_DOMAIN, ["dnsdb"], limit=500)
        assert out["noise"]["wildcard_dns_suspected"]
        tagged = [e for e in out["entities"] if e.get("noise") == "wildcard_dns_suspected"]
        assert tagged and out["entities"][-1].get("noise")
        apex_ip = next(e for e in out["entities"] if e["value"] == "203.0.113.5")
        assert "noise" not in apex_ip  # the apex's own A record is not wildcard noise
        assert any("wildcard DNS suspected" in w for w in out["warnings"])

    def test_cdn_ip_reverse_ip_tagged(self, svc, monkeypatch) -> None:  # noqa: ANN001
        payload = {"reverseip_domains": [f"site{i}.example.org" for i in range(5)], "reverseip_domain_count": 5000}
        monkeypatch.setattr(svc.manager, "run_one", lambda t, p, passive_only=False: payload)
        out = svc.lookup(TARGET_IP, ["viewdns"])
        assert out["noise"]["shared_infrastructure"]
        assert all(e.get("noise") == "shared_infrastructure" for e in out["entities"] if e["type"] == "domain")


class TestBenignScanners:
    def test_greynoise_benign_is_low(self, netjail) -> None:  # noqa: ANN001
        from stealthops.enrichment.providers import greynoise
        netjail.responder = lambda m, url, kw: make_response(url, 200, {"ip": TARGET_IP, "noise": True, "riot": False,
                                                                        "classification": "benign", "name": "Shodan.io"})
        from stealthops import flags
        assert flags.provider_flags("greynoise", greynoise.run(TARGET_IP, "k"))[0]["tone"] == "good"

    def test_known_benign_scanner_flag(self, svc_keyed, monkeypatch) -> None:  # noqa: ANN001
        payloads = {"greynoise": {"classification": "benign", "name": "Shodan.io", "noise": True},
                    "abuseipdb": {"abuse_confidence_score": 100, "risk_level": "high"}}
        monkeypatch.setattr(svc_keyed.manager, "run_one", lambda t, p, passive_only=False: payloads[p])
        out = svc_keyed.lookup(TARGET_IP, ["greynoise", "abuseipdb"])
        assert out["noise"]["known_benign_scanner"] and "Shodan.io" in out["noise"]["known_benign_scanner_reason"]
        assert any("known benign scanner" in w for w in out["warnings"])

    def test_unclassified_scanner_not_benign(self) -> None:
        block = noise.assess(TARGET_IP, "ip", {"greynoise": {"data": {"classification": "unknown", "noise": True}}})
        assert block["known_benign_scanner"] is False


class TestWildcardTriState:
    def test_unknown_without_evidence_providers(self) -> None:
        block = noise.assess(TARGET_DOMAIN, "domain", {"viewdns": {"data": {"domain_name": TARGET_DOMAIN}}})
        assert block["wildcard_dns_suspected"] is None
        assert block["wildcard_basis"] == "no passive-DNS/subdomain provider in this lookup"

    def test_false_with_basis(self) -> None:
        block = noise.assess(TARGET_DOMAIN, "domain", {"dnsdumpster": {"data": {"subdomains": [f"www.{TARGET_DOMAIN}"]}}})
        assert block["wildcard_dns_suspected"] is False and block["wildcard_basis"] == ["dnsdumpster"]

    def test_true_with_basis(self) -> None:
        rows = [{"rrname": f"*.{TARGET_DOMAIN}.", "rrtype": "A", "rdata": ["192.0.2.1"]}]
        block = noise.assess(TARGET_DOMAIN, "domain", {"dnsdb": {"data": {"rrsets": rows}}})
        assert block["wildcard_dns_suspected"] is True and block["wildcard_basis"] == ["dnsdb"]


class TestKnownNoise:
    @pytest.fixture(autouse=True)
    def fresh_list(self, isolated_env, monkeypatch, tmp_path):  # noqa: ANN001
        local = tmp_path / "my_noise.txt"
        local.write_text("domain junk-local.example  # my control-set result\n# comment\nbogus line\n", encoding="utf-8")
        monkeypatch.setenv("STEALTHOPS_KNOWN_NOISE", str(local))
        noise.load_known_noise(refresh=True)
        yield
        noise._KNOWN = None

    def test_bundled_and_local_entries(self) -> None:
        assert "bundled list" in noise.known_noise_reason("r4nd0m.traefik.me")
        assert "bundled list" in noise.known_noise_reason("app.10.1.2.3.nip.io")
        assert "local list" in noise.known_noise_reason("x.junk-local.example")
        assert noise.known_noise_reason(f"www.{TARGET_DOMAIN}") is None
        assert noise.known_noise_reason("nottraefik.me") is None

    def test_scanner_labels_only_on_subdomains(self) -> None:
        assert noise.known_noise_reason(f"notexist42.{TARGET_DOMAIN}")
        assert noise.known_noise_reason("notexist42.com") is None  # a registrable name, not a probe label

    def test_tagging_sorts_last_and_spares_the_target(self) -> None:
        items = [{"type": "domain", "value": "zz.localtest.me"}, {"type": "url", "value": "http://1.2.3.4.sslip.io/a"},
                 {"type": "domain", "value": f"mail.{TARGET_DOMAIN}"}]
        out = noise.tag_entities(items, TARGET_DOMAIN, {})
        assert out[0]["value"] == f"mail.{TARGET_DOMAIN}" and "noise" not in out[0]
        assert {e["noise"] for e in out[1:]} == {"known_junk_domain"} and all(e["noise_reason"] for e in out[1:])
        own = noise.tag_entities([{"type": "domain", "value": "traefik.me"}], "traefik.me", {})
        assert "noise" not in own[0]

    def test_lookup_warns(self, svc_keyed, monkeypatch) -> None:  # noqa: ANN001
        entry = {"ok": True, "class": "passive-third-party", "cached_at": None, "error": None,
                 "data": {"subdomains": ["abc.traefik.me", f"www.{TARGET_DOMAIN}"]}}
        monkeypatch.setattr(svc_keyed, "_run_provider", lambda *a, **k: (dict(entry), None))
        out = svc_keyed.lookup(TARGET_DOMAIN, ["dnsdumpster"])
        tagged = [e for e in out["entities"] if e.get("noise") == "known_junk_domain"]
        assert [e["value"] for e in tagged] == ["abc.traefik.me"]
        assert out["entities"][-1]["value"] == "abc.traefik.me"  # noise sorts last
        assert any("known-noise names" in w for w in out["warnings"])
