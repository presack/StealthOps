"""v1.1.28: research-instance retest follow-ups."""

from __future__ import annotations

import pytest

import noise
from conftest import FakeTor, make_response
from enrichment.providers.abuseipdb import _digest_reports, comment_pattern
from service import StealthService, normalize_registration
from test_safety_phase1 import FAKE_KEYS, TARGET_DOMAIN


class TestAbuseComments:
    @pytest.mark.parametrize("text,expected", [
        ("2026-12-05 19:42:22 UTC Unauthorized activity to TCP port 9200.",
         "<time> Unauthorized activity to TCP port <n>."),
        ("[probe-smbits-44-56] 2026-12-05 21:53:42, Client: 192.0.2.139, x",
         "[probe-smbits-<n>-<n>] <time>, Client: <ip>, x"),
        ("2026-12-05T19:42:22.123Z SSH from 2001:db8::1", "<time> SSH from <ip>"),
        ("Dec 5 10:11:12 sshd fail from ::ffff:192.0.2.4", "Dec <n> <time> sshd fail from <ip>"),
        ("Reported by: github.com/sefinek/UFW-AbuseIPDB-Reporter", "Reported by: <reporter-tool>"),
        ("Reported by: https://github.com/sefinek/UFW-AbuseIPDB-Reporter", "Reported by: <reporter-tool>"),
        ("see github.com/someone/project", "see github.com/someone/project"),
    ])
    def test_patterns(self, text, expected) -> None:  # noqa: ANN001
        assert comment_pattern(text) == expected

    def test_ufw_host_variants_merge(self) -> None:
        reports = [{"reportedAt": f"2026-12-05T0{i}:00:00Z", "comment": f"Blocked by UFW on {host} [22/tcp] from 192.0.2.{i}:5{i}",
                    "categories": [18]} for i, host in enumerate(["hub", "edge-node02", "hub"])]
        out = _digest_reports(reports)
        assert len(out["report_comments"]) == 1
        top = out["report_comments"][0]
        assert top["pattern"] == "Blocked by UFW on <host> [<n>/tcp] from <ip>:<n>" and top["times_reported"] == 3


def _rdap(contacts, **extra):  # noqa: ANN001
    return {"domain": TARGET_DOMAIN, "domain_name": TARGET_DOMAIN, "registrar": "Example Registrar",
            "contacts": contacts, **extra}


class TestPrivacyServices:
    def test_porkbun(self) -> None:
        form = f"https://porkbun.com/whois/contact/registrant/{TARGET_DOMAIN}"
        reg, _ = normalize_registration(_rdap({"registrant": {
            "name": "Whois Privacy", "organization": "Private by Design, LLC", "city": "Sanford", "email": form}}))
        proxy = reg["privacy_proxy"]
        assert proxy["service"] == "Private by Design (Porkbun)" and proxy["contact_form"] == form
        assert proxy["id"] is None and "no clustering handle" in proxy["note"]
        assert form in reg["contact_forms"] and form not in reg["emails"]

    @pytest.mark.parametrize("org,service", [
        ("Domains By Proxy, LLC", "Domains By Proxy (GoDaddy)"),
        ("Super Privacy Service LTD c/o Dynadot", "Super Privacy Service (Dynadot)"),
        ("Domain Protection Services, Inc.", "Domain Protection Services (Name.com)"),
        ("PrivacyGuardian.org llc", "PrivacyGuardian.org (NameSilo)"),
    ])
    def test_known_services(self, org, service) -> None:  # noqa: ANN001
        reg, _ = normalize_registration(_rdap({"registrant": {"organization": org}}))
        assert reg["privacy_proxy"]["service"] == service

    def test_tucows_customer_handle_is_a_lead(self) -> None:
        reg, _ = normalize_registration(_rdap({"registrant": {
            "name": "Contact Privacy Inc. Customer 0123456789", "organization": "Contact Privacy Inc."}}))
        proxy = reg["privacy_proxy"]
        assert proxy["id"] == "0123456789" and proxy["id_scope"] == "unverified" and "lead" in proxy["note"]

    def test_gdpr_redaction_is_not_a_proxy(self) -> None:
        reg, _ = normalize_registration(_rdap({"registrant": {"name": "REDACTED FOR PRIVACY"}}))
        assert reg["redacted_for_privacy"] is True and reg["privacy_proxy"] is None

    def test_plain_registrant(self) -> None:
        reg, _ = normalize_registration(_rdap({"registrant": {"organization": "Example Corp"}}))
        assert reg["privacy_proxy"] is None and reg["redacted_for_privacy"] is False and reg["contact_forms"] == []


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


class TestUrlscanZeroHits:
    @pytest.fixture
    def svc(self, isolated_env, monkeypatch):  # noqa: ANN001
        for k, v in FAKE_KEYS.items():
            monkeypatch.setenv(k, v)
        return StealthService(tor_engine=FakeTor(up=True), load_keystore=False)

    def test_rewritten_zero_suggests_gtm_and_alternatives(self, netjail, svc) -> None:  # noqa: ANN001
        netjail.responder = lambda m, url, kw: make_response(url, 200, {"total": 0, "results": []})
        warnings = " ".join(svc.urlscan_search("G-TEST1234AB")["warnings"])
        assert "GTM container" in warnings and "hash:" in warnings and "page.title:" in warnings

    def test_meta_pixel_zero_warns(self, netjail, svc) -> None:  # noqa: ANN001
        netjail.responder = lambda m, url, kw: make_response(url, 200, {"total": 0, "results": []})
        warnings = " ".join(svc.urlscan_search("123456789012345")["warnings"])
        assert "Meta pixel" in warnings and "domain:" in warnings

    def test_count_ceiling(self, netjail, svc) -> None:  # noqa: ANN001
        netjail.responder = lambda m, url, kw: make_response(url, 200, {"total": 10000, "results": []})
        assert any("count ceiling" in w for w in svc.urlscan_search(f"domain:{TARGET_DOMAIN}")["warnings"])
