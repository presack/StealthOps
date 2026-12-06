"""Pivots: reverse NS/MX/WHOIS, record search, pivot hygiene, busy NS pairs."""

from __future__ import annotations

import json

import pytest

from conftest import FakeTor, make_response
from helpers import _row, _saf, assert_no_secrets, FAKE_KEYS, TARGET_DOMAIN
from stealthops import budget, noise, pivots
from stealthops.service import StealthService


@pytest.fixture
def svc(isolated_env, monkeypatch):  # noqa: ANN001
    for k, v in FAKE_KEYS.items():
        monkeypatch.setenv(k, v)
    budget._reset_for_tests()
    return StealthService(tor_engine=FakeTor(up=False), load_keystore=False)  # passive: Tor state irrelevant


class TestPivotHygiene:
    @pytest.mark.parametrize("kind,host,needle", [
        ("ns", "dns1.registrar-servers.com", "Namecheap"), ("ns", "kim.ns.cloudflare.com", "Cloudflare"),
        ("ns", "ns-1234.awsdns-12.org", "Route 53"), ("mx", "aspmx.l.google.com", "Google"),
        ("mx", "example-com.mail.protection.outlook.com", "Microsoft 365")])
    def test_shared_hosts(self, kind, host, needle) -> None:  # noqa: ANN001
        assert needle in (pivots.shared_host_warning(kind, host) or "")

    def test_distinct_host_not_flagged(self) -> None:
        assert pivots.shared_host_warning("ns", f"ns1.{TARGET_DOMAIN}") is None

    @pytest.mark.parametrize("value", ["abc0123456789def0123.protect@withheldforprivacy.com",
                                       f"{TARGET_DOMAIN}@domainsbyproxy.com", "REDACTED FOR PRIVACY",
                                       "Domains By Proxy, LLC", "Private by Design, LLC",
                                       f"https://porkbun.com/whois/contact/registrant/{TARGET_DOMAIN}"])
    def test_whois_refusals(self, value) -> None:  # noqa: ANN001
        assert pivots.whois_refusal(value)

    def test_real_registrant_allowed(self) -> None:
        assert pivots.whois_refusal("ops@acme-holdings.example") is None
        assert pivots.split_hosts("NS1.X.EXAMPLE., ns2.x.example ns1.x.example") == ["ns1.x.example", "ns2.x.example"]


class TestReverseLookup:
    def test_ns_pair_intersection(self, netjail, svc) -> None:  # noqa: ANN001
        def responder(m, url, kw):  # noqa: ANN001
            if "/rdata/name/ns1.host.example/NS" in url:
                return make_response(url, 200, _saf([_row("a.example"), _row("both.example", last=1795000000)]))
            if "/rdata/name/ns2.host.example/NS" in url:
                return make_response(url, 200, _saf([_row("both.example", first=1690000000), _row("c.example")]))
            return make_response(url, 404, "")
        netjail.responder = responder
        out = svc.reverse_lookup("ns", "ns1.host.example, ns2.host.example")
        assert out["domain_count"] == 1 and out["intersection"] is True
        ents = [e for e in out["entities"] if e["value"] == "both.example"]
        assert ents and all(e["weak_alone"] for e in ents) and ents[0]["source"] == "dnsdb"
        assert "shares nameservers ns1.host.example, ns2.host.example" in ents[0]["relations"]
        assert {c.host for c in netjail.calls} == {"api.dnsdb.info"}  # DNSDB only by default
        assert any("weak alone" in w for w in out["warnings"])
        assert_no_secrets(json.dumps(out))

    def test_single_ns_dates_and_limit_warning(self, netjail, svc) -> None:  # noqa: ANN001
        netjail.responder = lambda m, url, kw: make_response(url, 200, _saf([_row("x.example"), _row("y.example")]))
        out = svc.reverse_lookup("ns", "ns1.host.example", max_results=2, seen_after="2026-11-01")
        assert "time_last_after=1793491200" in netjail.calls[0].url and "limit=2" in netjail.calls[0].url
        e = out["entities"][0]
        assert e["first_seen"] == "2023-11-14T22:13:20Z" and e["last_seen"] == "2026-09-21T14:13:20Z"
        assert any("stopped at 2 rows" in w for w in out["warnings"])

    def test_shared_ns_warns(self, netjail, svc) -> None:  # noqa: ANN001
        netjail.responder = lambda m, url, kw: make_response(url, 404, "")
        out = svc.reverse_lookup("ns", "dns1.registrar-servers.com")
        assert any("Namecheap" in w for w in out["warnings"]) and out["domain_count"] == 0

    def test_whois_refusal_spends_nothing(self, netjail, svc) -> None:  # noqa: ANN001
        out = svc.reverse_lookup("whois", "abc0123456789def0123.protect@withheldforprivacy.com")
        assert out["error"] == "pivot_refused" and out["sent"] is False and "per domain" in out["reason"]
        assert netjail.calls == []

    def test_whois_via_viewdns(self, netjail, svc) -> None:  # noqa: ANN001
        netjail.responder = lambda m, url, kw: make_response(url, 200, {"response": {
            "result_count": "2", "total_pages": "1", "current_page": "1",
            "matches": [{"domain": "one.example", "created_date": "2025-01-01", "registrar": "R"},
                        {"domain": "two.example"}]}})
        out = svc.reverse_lookup("whois", "ops@acme-holdings.example")
        assert "api.viewdns.info/reversewhois/" in netjail.calls[0].url
        assert {e["value"] for e in out["entities"]} == {"one.example", "two.example"}
        assert out["entities"][0]["relation"] == "same registrant value: ops@acme-holdings.example"
        assert any("SecurityTrails is configured but not used" in w for w in out["warnings"])

    def test_securitytrails_when_named(self, netjail, svc) -> None:  # noqa: ANN001
        netjail.responder = lambda m, url, kw: make_response(url, 200, {
            "records": [{"hostname": "st.example"}], "record_count": 1, "meta": {"total_pages": 1, "page": 1}})
        out = svc.reverse_lookup("mx", "mx.mail-host.example", sources=["securitytrails"])
        assert netjail.calls[0].method == "POST" and "/v1/domains/list" in netjail.calls[0].url
        assert out["entities"][0]["value"] == "st.example" and out["entities"][0]["source"] == "securitytrails"
        assert budget.usage("securitytrails")["month"] == 1

    def test_securitytrails_budget_exhausted(self, netjail, svc, monkeypatch) -> None:  # noqa: ANN001
        monkeypatch.setenv("STEALTHOPS_BUDGET_SECURITYTRAILS", "month=1")
        budget.record("securitytrails")
        out = svc.reverse_lookup("mx", "mx.mail-host.example", sources=["securitytrails"])
        assert "budget_exhausted" in out["results"]["securitytrails"]["error"] and netjail.calls == []

    def test_no_keys(self, netjail, isolated_env) -> None:  # noqa: ANN001
        s = StealthService(tor_engine=FakeTor(up=True), load_keystore=False)
        out = s.reverse_lookup("ns", "ns1.host.example")
        assert out["error"] == "no_source_available" and netjail.calls == []

    @pytest.mark.parametrize("kind,query,err", [("ptr", "x", "kind must be"), ("ns", "a.ex b.ex c.ex d.ex e.ex", "1-4"),
                                                ("ns", "ns1.host.example", "seen_after")])
    def test_validation(self, netjail, svc, kind, query, err) -> None:  # noqa: ANN001
        out = svc.reverse_lookup(kind, query, seen_after="last week" if err == "seen_after" else None)
        assert err in out["error"] and netjail.calls == []


class TestRecordSearch:
    TOKEN = "google-site-verification=AbC123xyz_TOKEN-value"

    def test_exact_is_case_sensitive_raw_lookup(self, netjail, svc) -> None:  # noqa: ANN001
        from stealthops.enrichment.providers.dnsdb import txt_raw_hex
        hexed = txt_raw_hex(self.TOKEN)

        def responder(m, url, kw):  # noqa: ANN001
            if f"/rdata/raw/{hexed}/TXT" in url:
                return make_response(url, 200, _saf([_row("owner.example", rrtype="TXT", rdata=f'"{self.TOKEN}"')]))
            return make_response(url, 404, "")
        netjail.responder = responder
        out = svc.record_search("txt", self.TOKEN, variants=False)
        assert [(e["value"], e["match"]) for e in out["entities"]] == [("owner.example", "exact")]
        lower = svc.record_search("txt", self.TOKEN.lower(), variants=False)  # different token: not served from cache
        assert lower["entities"] == []

    def test_variants(self, netjail, svc) -> None:  # noqa: ANN001
        upper = self.TOKEN.upper()

        def responder(m, url, kw):  # noqa: ANN001
            if "/glob/rdata/" in url:
                return make_response(url, 200, _saf([{"rdata": f'"{upper}"', "raw_rdata": "AA11", "rrtype": "TXT"}]))
            if "/rdata/raw/AA11/TXT" in url:
                return make_response(url, 200, _saf([_row("variant.example", rrtype="TXT", rdata=upper)]))
            return make_response(url, 404, "")
        netjail.responder = responder
        out = svc.record_search("txt", self.TOKEN)
        assert out["variants"] == [upper]
        e = out["entities"][0]
        assert e["value"] == "variant.example" and e["match"] == "variant" and e["matched"] == upper
        assert any("case-sensitive" in w for w in out["warnings"])

    def test_ns_delegates_to_reverse_lookup(self, netjail, svc) -> None:  # noqa: ANN001
        netjail.responder = lambda m, url, kw: make_response(url, 200, _saf([_row("a.example")]))
        out = svc.record_search("ns", "ns1.host.example")
        assert out["tool"] == "record_search" and out["entities"][0]["value"] == "a.example"

    def test_spf_is_weak_and_short_values_refused(self, netjail, svc) -> None:  # noqa: ANN001
        netjail.responder = lambda m, url, kw: make_response(url, 404, "")
        assert any("boilerplate" in w for w in svc.record_search("txt", "v=spf1 include:_spf.example ~all",
                                                                variants=False)["warnings"])
        assert "too short" in svc.record_search("txt", "MS=ms1")["error"]

    def test_known_noise_tagged(self, netjail, svc) -> None:  # noqa: ANN001
        netjail.responder = lambda m, url, kw: make_response(url, 200, _saf([_row("abc.traefik.me"), _row("real.example")]))
        out = svc.reverse_lookup("ns", "ns1.host.example")
        assert out["entities"][-1]["value"] == "abc.traefik.me" and out["entities"][-1]["noise"] == "known_junk_domain"


class TestReverseNoiseAndBusyPairs:
    def test_single_cloudflare_name_tags_noise(self, netjail, svc_keyed) -> None:  # noqa: ANN001
        netjail.responder = lambda m, url, kw: make_response(url, 200, _saf([_row("a.example"), _row("b.example")]))
        out = svc_keyed.reverse_lookup("ns", "amy.ns.cloudflare.com")
        assert out["target"] == "amy.ns.cloudflare.com" and out["target_type"] == "ns"
        assert {e["noise"] for e in out["entities"]} == {"shared_host"}
        assert {e["tier"] for e in out["entities"]} == {"context"}

    def test_distinct_pair_not_noise(self, netjail, svc_keyed) -> None:  # noqa: ANN001
        netjail.responder = lambda m, url, kw: make_response(url, 200, _saf([_row("both.example")]))
        out = svc_keyed.reverse_lookup("ns", "ns1.host.example, ns2.host.example")
        assert out["complete"] is True and not any(e.get("noise") for e in out["entities"])

    def test_overflowing_pair_switches_to_first_seen(self, netjail, svc_keyed) -> None:  # noqa: ANN001
        def responder(m, url, kw):  # noqa: ANN001
            if "time_first_after" in url:
                return make_response(url, 200, _saf([_row("new.example", first=1795000000)]))
            return make_response(url, 200, _saf([_row(f"old{i}.example") for i in range(3)]))
        netjail.responder = responder
        out = svc_keyed.reverse_lookup("ns", "ns1.host.example, ns2.host.example", seen_after="2026-11-01", max_results=3)
        assert out["strategy"].startswith("first_seen_after (auto")
        assert [e["value"] for e in out["entities"]] == ["new.example"] and out["complete"] is True
        assert any("time_first_after=1793491200" in c.url for c in netjail.calls)

    def test_incomplete_flag(self, netjail, svc_keyed) -> None:  # noqa: ANN001
        netjail.responder = lambda m, url, kw: make_response(url, 200, _saf([_row("x.example"), _row("y.example")]))
        out = svc_keyed.reverse_lookup("ns", "ns1.host.example, ns2.host.example", max_results=2)
        assert out["complete"] is False and out["warnings"][0].startswith("INCOMPLETE")
