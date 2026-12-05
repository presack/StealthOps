"""Roadmap F: wildcard DNS and shared-infrastructure noise."""

from __future__ import annotations

import pytest

from conftest import FakeTor
from test_safety_phase1 import FAKE_KEYS, TARGET_DOMAIN, TARGET_IP

import noise
from service import StealthService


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
