"""Registration data: Public Suffix List, RDAP/WHOIS normalisation, privacy services, registry route."""

from __future__ import annotations

import pytest

from conftest import FakeTor, make_response
from helpers import TARGET_DOMAIN
from stealthops import psl
from stealthops.service import normalize_registration, StealthService


def _engine():
    from stealthops.core_ops import QueryConfig, StealthQueryEngine
    return StealthQueryEngine(FakeTor(up=True), QueryConfig(route_mode="public"))


def _rdap(name: str) -> dict:
    return {"objectClassName": "domain", "ldhName": name, "status": ["active"],
            "events": [{"eventAction": "registration", "eventDate": "2025-04-30T05:18:24Z"}],
            "nameservers": [{"ldhName": "ns1.example.net"}],
            "entities": [{"roles": ["registrar"], "vcardArray": ["vcard", [["fn", {}, "text", "Some Registrar"]]]}]}


def _rdap_record(contacts, **extra):  # noqa: ANN001
    return {"domain": TARGET_DOMAIN, "domain_name": TARGET_DOMAIN, "registrar": "Example Registrar",
            "contacts": contacts, **extra}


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


class TestRegistration:
    def test_zone_domain_goes_to_zone_registry(self, netjail) -> None:  # noqa: ANN001
        netjail.responder = lambda m, url, kw: (make_response(url, 200, _rdap("acme.com.de"))
                                                if "rdap.centralnic.com/com.de/domain/acme.com.de" in url else None)
        out = _engine().whois_lookup("www.acme.com.de")
        assert out["domain"] == "acme.com.de" and out["registrar"] == "Some Registrar"
        assert not any("denic" in c.host for c in netjail.calls)
        assert not any(c.kind == "socket" for c in netjail.calls)  # no port-43 to the TLD server

    def test_registry_answer_for_other_domain_discarded(self, netjail, monkeypatch) -> None:  # noqa: ANN001
        from stealthops.core_ops import StealthQueryEngine
        monkeypatch.setattr(StealthQueryEngine, "_rdap_bootstrap", {"test": "https://rdap.registry.test/"})
        monkeypatch.setattr(StealthQueryEngine, "_port43_allowed", lambda self: False)
        netjail.responder = lambda m, url, kw: make_response(url, 200, _rdap("parent.test")) if "rdap" in url else None
        out = _engine().whois_lookup("child.test")
        assert out.get("registrar") is None
        assert "parent.test" in out.get("registration_scope_warning", "")

    def test_platform_subdomain_warned(self, netjail, monkeypatch) -> None:  # noqa: ANN001
        from stealthops.core_ops import StealthQueryEngine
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
        from stealthops.core_ops import StealthQueryEngine
        monkeypatch.setattr(StealthQueryEngine, "whois_lookup", lambda self, d, on_retry=None: {
            "domain": d, "registrar": "Reg", "emails": ["abc0123456789def0123.protect@withheldforprivacy.com"],
            "whois_warning": "via RDAP"})
        out = svc.rdap_domain("example.test")
        wfp = [e for e in out["entities"] if e["type"] == "email"]
        assert wfp and wfp[0]["privacy_proxy_id"] == "abc0123456789def0123"
        assert wfp[0]["privacy_service"] == "Withheld for Privacy (Namecheap)"


class TestPrivacyServices:
    def test_porkbun(self) -> None:
        form = f"https://porkbun.com/whois/contact/registrant/{TARGET_DOMAIN}"
        reg, _ = normalize_registration(_rdap_record({"registrant": {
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
        reg, _ = normalize_registration(_rdap_record({"registrant": {"organization": org}}))
        assert reg["privacy_proxy"]["service"] == service

    def test_tucows_customer_handle_is_a_lead(self) -> None:
        reg, _ = normalize_registration(_rdap_record({"registrant": {
            "name": "Contact Privacy Inc. Customer 0123456789", "organization": "Contact Privacy Inc."}}))
        proxy = reg["privacy_proxy"]
        assert proxy["id"] == "0123456789" and proxy["id_scope"] == "unverified" and "lead" in proxy["note"]

    def test_gdpr_redaction_is_not_a_proxy(self) -> None:
        reg, _ = normalize_registration(_rdap_record({"registrant": {"name": "REDACTED FOR PRIVACY"}}))
        assert reg["redacted_for_privacy"] is True and reg["privacy_proxy"] is None

    def test_plain_registrant(self) -> None:
        reg, _ = normalize_registration(_rdap_record({"registrant": {"organization": "Example Corp"}}))
        assert reg["privacy_proxy"] is None and reg["redacted_for_privacy"] is False and reg["contact_forms"] == []


class TestRegistryRoute:
    @pytest.mark.parametrize("mode,expected", [("public", False), ("stealth", False), ("strict", True)])
    def test_route_field(self, isolated_env, mode, expected) -> None:  # noqa: ANN001
        s = StealthService(tor_engine=FakeTor(up=True), load_keystore=False, route_mode=mode)
        assert s.list_providers()["route"]["registry_via_tor"] is expected

    def test_cached_result_reports_original_route(self, isolated_env, monkeypatch) -> None:  # noqa: ANN001
        from stealthops.core_ops import StealthQueryEngine
        monkeypatch.setattr(StealthQueryEngine, "whois_lookup", lambda self, d, on_retry=None: {
            "domain": d, "registrar": "Reg", "whois_warning": "via RDAP"})
        public = StealthService(tor_engine=FakeTor(up=True), load_keystore=False, route_mode="public")
        assert public.rdap_domain(TARGET_DOMAIN)["route"]["registry_via_tor"] is False
        strict = StealthService(tor_engine=FakeTor(up=True), load_keystore=False, route_mode="strict")
        route = strict.rdap_domain(TARGET_DOMAIN)["route"]
        assert route["registry_via_tor"] is False and route["cached_fetch_mode"] == "public"
        assert strict.rdap_domain(TARGET_DOMAIN, fresh=True)["route"]["registry_via_tor"] is True
