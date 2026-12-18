"""ViewDNS adapter: response shapes checked live 2026-12-17 (synthetic values here)."""

from __future__ import annotations

from conftest import make_response
from helpers import TARGET_DOMAIN
from stealthops import entities as ent
from stealthops.enrichment.providers import viewdns

EMPTY = {"name": "", "organization": "", "street1": "", "city": "", "state": "", "postalCode": "",
         "country": "", "telephone": "", "fax": "", "email": "", "rawText": ""}


def _responder(answers):  # noqa: ANN001, ANN202
    def responder(m, url, kw):  # noqa: ANN001
        for part, body in answers.items():
            if f"/{part}/" in url:
                return make_response(url, 200, {"response": body})
        return make_response(url, 200, {"response": {}})
    return responder


class TestDomain:
    def test_whois_contacts_ns_status(self, netjail):  # noqa: ANN001
        whois = {"domainName": TARGET_DOMAIN, "registrarName": "Example Registrar", "registrarIANAID": "9999",
                 "registryData": {
                     "standardCreatedDate": "2024-01-01T00:00:00Z", "abuseEmail": "abuse@registrar.example",
                     "registrant": dict(EMPTY, name="Jane Operator", organization="Evil Org", email="jane@relay.example.com",
                                        country="DM"),
                     "administrativeContact": EMPTY, "technicalContact": dict(EMPTY, email="tech@relay.example.com"),
                     "nameServers": {"rawText": "", "hostNames": [{"Address": "NS1.relay.example.com"},
                                                                  {"Address": "ns2.relay.example.com"}]},
                     "status": "clientTransferProhibited https://icann.org/epp#clientTransferProhibited\n"
                               "clientHold https://icann.org/epp#clientHold"}}
        netjail.responder = _responder({"whois/v2": whois})
        out = viewdns.run(TARGET_DOMAIN, "k")
        assert out["registrant_name"] == "Jane Operator" and out["registrant_organization"] == "Evil Org"
        assert out["registrant_email"] == "jane@relay.example.com"
        assert out["registrant_contact"]["country"] == "DM" and out["admin_contact"] is None
        assert out["tech_contact"] == {"email": "tech@relay.example.com"}
        assert out["registrar_iana_id"] == "9999"
        assert out["whois_name_servers"] == ["ns1.relay.example.com", "ns2.relay.example.com"]
        assert out["domain_status"] == ["clientTransferProhibited", "clientHold"]

    def test_whois_slow_endpoint_retried_once(self, netjail):  # noqa: ANN001
        import requests
        seen = []

        def responder(m, url, kw):  # noqa: ANN001
            if "/whois/v2/" in url:
                seen.append(kw.get("timeout"))
                if len(seen) == 1:
                    raise requests.ConnectionError("Read timed out. (read timeout=20)")
                return make_response(url, 200, {"response": {"domainName": TARGET_DOMAIN, "registrarName": "Example Registrar"}})
            return make_response(url, 200, {"response": {}})
        netjail.responder = responder
        out = viewdns.run(TARGET_DOMAIN, "k")
        assert seen == [viewdns.WHOIS_TIMEOUT, viewdns.WHOIS_TIMEOUT]
        assert out.get("registrar_name") == "Example Registrar" and not out.get("partial_whois_error")

    def test_whois_gives_up_after_one_retry(self, netjail):  # noqa: ANN001
        import requests
        calls = []

        def responder(m, url, kw):  # noqa: ANN001
            if "/whois/v2/" in url:
                calls.append(url)
                raise requests.ReadTimeout("read timeout")
            return make_response(url, 200, {"response": {}})
        netjail.responder = responder
        out = viewdns.run(TARGET_DOMAIN, "k")
        assert len(calls) == 2 and "whois" in str(out.get("partial_whois_error") or out.get("error") or "")

    def test_history_reverse_ip_subdomains(self, netjail):  # noqa: ANN001
        netjail.responder = _responder({
            "iphistory": {"records": [
                {"ip": "198.51.100.7", "owner": "Example Hosting", "location": "Unknown", "lastseen": "2026-05-01"},
                {"ip": "198.51.100.7", "owner": "Example Hosting", "location": "Unknown", "lastseen": "2026-01-01"},
                {"ip": "203.0.113.9", "owner": "Unknown", "location": "Unknown", "lastseen": "2025-01-01"}]},
            "reverseip": {"domain_count": "12000", "domains": [
                {"name": "old.example", "last_resolved": "2024-01-01"},
                {"name": "new.example", "last_resolved": "2026-01-01"}]},
            "subdomains": {"subdomain_count": 2500, "total_pages": 3, "subdomains": [
                {"name": f"www.{TARGET_DOMAIN}", "ips": ["198.51.100.7"], "last_resolved": "2026-02-02"},
                {"name": f"mail.{TARGET_DOMAIN}", "ips": [], "last_resolved": None}]},
        })
        out = viewdns.run(TARGET_DOMAIN, "k")
        assert out["ip_history"][0] == "198.51.100.7 (2026-01-01..2026-05-01, hits=2; Example Hosting)"
        assert out["ip_history"][1] == "203.0.113.9 (2025-01-01, hits=1)"
        assert out["reverseip_domains"][0] == {"domain": "new.example", "last_seen": "2026-01-01"}
        assert out["reverseip_domain_count"] == 12000 and "10,000" in out["reverseip_more"]
        assert f"www.{TARGET_DOMAIN} (198.51.100.7; 2026-02-02)" in out["subdomains"]
        assert out["subdomain_count"] == 2500 and out["subdomains_more"]
        found = {(e["type"], e["value"]): e for e in ent.extract("viewdns", out)}
        assert found[("domain", "new.example")]["last_seen"] == "2026-01-01"
        assert found[("ip", "198.51.100.7")]["first_seen"] == "2026-01-01"
        assert ("domain", f"www.{TARGET_DOMAIN}") in found


class TestIp:
    def test_spam_db_listing(self, netjail):  # noqa: ANN001
        netjail.responder = _responder({"spamdblookup": {"dbs": [
            {"name": "bl.example.org", "result": "ok"},
            {"name": "zen.example.net", "result": "127.0.0.2"}]}})
        out = viewdns.run("198.51.100.7", "k")
        assert out["spam_db_checked"] == 2 and out["spam_db_listed"] is True
        assert out["spam_db_hits"] == [{"name": "zen.example.net", "result": "127.0.0.2"}]

    def test_spam_db_clean(self, netjail):  # noqa: ANN001
        netjail.responder = _responder({"spamdblookup": {"dbs": [{"name": "bl.example.org", "result": "ok"}]}})
        out = viewdns.run("198.51.100.7", "k")
        assert out["spam_db_listed"] is False and "spam_db_hits" not in out
