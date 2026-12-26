"""Censys Platform adapter: org ID handling, IP/domain/ASN lookups, timeline history, search tools."""

from __future__ import annotations

import json
from urllib.parse import parse_qs, urlparse

import pytest

from conftest import make_response
from helpers import FAKE_KEYS, TARGET_DOMAIN, TARGET_IP, assert_no_secrets
from stealthops import budget, keystore
from stealthops.enrichment.providers import censys

ORG = "00000000-0000-4000-8000-0000000000aa"
CRED = "pat:" + FAKE_KEYS["CENSYS_API_KEY"]


def _qs(url: str) -> dict[str, list[str]]:
    return parse_qs(urlparse(url).query)


def _host_resource() -> dict:
    return {"result": {"resource": {
        "ip": TARGET_IP,
        "autonomous_system": {"asn": 64500, "name": "EXAMPLE-NET", "bgp_prefix": "149.112.0.0/16"},
        "location": {"city": "Example City", "country": "Exampleland"},
        "whois": {"organization": {"name": "Example Hosting"}, "network": {"name": "EXNET"}},
        "dns": {"reverse_dns": {"names": [f"rdns.{TARGET_DOMAIN}"]},
                "forward_dns": {f"panel.{TARGET_DOMAIN}": {"resolve_time": "2026-12-01T10:00:00.123456789Z",
                                                           "record_type": "a"}}},
        "network": [{"source": "IPINFO", "hosting": True}],
        "service_count": 2,
        "services": [
            {"port": 443, "protocol": "HTTP", "transport_protocol": "tcp", "scan_time": "2026-12-01T00:00:00Z",
             "software": [{"vendor": "nginx", "product": "nginx", "version": "1.18.0"}],
             "labels": [{"value": "LOGIN_PAGE"}],
             "cert": {"fingerprint_sha256": "ab" * 32},
             "endpoints": [{"http": {"html_title": "Sign in", "status_code": 200,
                                     "headers": {"Server": {"headers": ["nginx"]}},
                                     "favicons": [{"hash_shodan": -123}]}}],
             "vulns": [{"id": "CVE-2000-0001", "severity": "high", "metrics": {"epss": {"score": 0.1}}},
                       {"id": "CVE-2000-0002", "severity": "critical", "kev": [{"date_added": "x"}],
                        "metrics": {"epss": {"score": 0.9}, "cvss_v31": {"score": 9.8}}}]},
            {"port": 22, "protocol": "SSH", "transport_protocol": "tcp"},
        ]}}}


def _event(when: str, kind: str, body: dict) -> dict:
    return {"resource": {"event_time": when, kind: body}, "extensions": {}}


def _endpoint(when: str, title: str, port: int = 443) -> dict:
    return _event(when, "endpoint_scanned", {"scan": {"port": port, "transport_protocol": "tcp", "http": {
        "status_code": 200, "html_tags": [f"<title>{title}</title>"], "headers": {"Server": {"headers": ["nginx"]}}}}})


@pytest.fixture
def org(monkeypatch):  # noqa: ANN001, ANN201
    monkeypatch.setenv("CENSYS_ORGANIZATION_ID", ORG)
    return ORG


class TestOrgConfig:
    def test_config_entry_validates_uuid(self, isolated_env) -> None:  # noqa: ANN001
        assert keystore.set_config("censys_org", "not-a-uuid") is False
        assert keystore.get_config("censys_org")["value"] == ""
        assert keystore.set_config("censys_org", ORG) is True
        assert keystore.get_config("censys_org")["value"] == ORG and censys.org_configured()
        assert keystore.delete_config("censys_org") and not censys.org_configured()

    def test_cli_set_key_accepts_config_names(self, isolated_env, monkeypatch, capsys) -> None:  # noqa: ANN001
        from stealthops import cli
        monkeypatch.delenv("SERVER_MODE", raising=False)
        monkeypatch.setattr("sys.argv", ["stealthops", "--set-key", "censys_org", ORG])
        assert cli.main() == 0
        assert keystore.get_config("censys_org")["value"] == ORG
        monkeypatch.setattr("sys.argv", ["stealthops", "--set-key", "censys_org", "bogus"])
        assert cli.main() == 1
        assert "invalid value" in capsys.readouterr().out

    def test_domain_without_org_makes_no_call(self, netjail, monkeypatch) -> None:  # noqa: ANN001
        monkeypatch.delenv("CENSYS_ORGANIZATION_ID", raising=False)
        out = censys.run(TARGET_DOMAIN, CRED)
        assert out["error"] == "organization_id_required" and "set-key censys_org" in out["hint"]
        assert not netjail.calls


class TestIpLookup:
    def test_rich_host(self, netjail, org) -> None:  # noqa: ANN001
        netjail.responder = lambda m, url, kw: make_response(url, 200, _host_resource())
        out = censys.run(TARGET_IP, CRED)
        call = netjail.calls[0]
        assert f"/v3/global/asset/host/{TARGET_IP}" in call.url and _qs(call.url)["organization_id"] == [ORG]
        assert out["organization"] == "Example Hosting" and out["hosting"] is True
        web = out["services"][0]
        assert web["title"] == "Sign in" and web["server"] == "nginx" and web["software"] == "nginx nginx 1.18.0"
        assert web["cert_sha256"] == "ab" * 32 and web["favicon_hash"] == -123 and web["kev"] == 1
        assert out["top_services"][0] == "443/tcp nginx nginx" and "22/tcp SSH" in out["top_services"]
        assert out["forward_dns_names"] == [{"name": f"panel.{TARGET_DOMAIN}", "record_type": "a",
                                             "last_seen": "2026-12-01T10:00:00Z"}]
        assert out["vulnerabilities"]["top"][0]["id"] == "CVE-2000-0002"  # KEV first
        assert "vulns=2 kev=1" in censys.summary(out)
        assert_no_secrets(json.dumps(out))

    def test_entities_include_forward_dns(self, netjail, org) -> None:  # noqa: ANN001
        from stealthops import entities as ent
        netjail.responder = lambda m, url, kw: make_response(url, 200, _host_resource())
        found = {(e["type"], e["value"], e["relation"]) for e in ent.extract("censys", censys.run(TARGET_IP, CRED))}
        assert ("domain", f"panel.{TARGET_DOMAIN}", "resolves to this IP (Censys forward DNS)") in found
        assert ("domain", f"rdns.{TARGET_DOMAIN}", "reverse DNS") in found

    def test_retries_too_many_active_requests(self, netjail, org, monkeypatch) -> None:  # noqa: ANN001
        monkeypatch.setattr(censys.time, "sleep", lambda s: None)
        replies = [make_response("x", 429, {"detail": "too many active requests"})]
        netjail.responder = lambda m, url, kw: replies.pop(0) if replies else make_response(url, 200, _host_resource())
        assert censys.run(TARGET_IP, CRED)["service_count"] == 2 and len(netjail.calls) == 2

    def test_403_without_org_explains(self, netjail, monkeypatch) -> None:  # noqa: ANN001
        monkeypatch.delenv("CENSYS_ORGANIZATION_ID", raising=False)
        netjail.responder = lambda m, url, kw: make_response(url, 403, {"detail": "requires an organization ID"})
        out = censys.run("AS64500", CRED)
        assert out["error"] == "organization_id_required" and not netjail.calls


class TestDomainAndAsn:
    def test_domain_overview(self, netjail, org) -> None:  # noqa: ANN001
        bodies = {
            "web.hostname": {"total_hits": 3, "hits": [{"webproperty_v1": {"resource": {
                "hostname": f"login.{TARGET_DOMAIN}", "port": 443, "endpoints": [{"http": {"html_title": "Login"}}]}}}]},
            "cert.names": {"total_hits": 1, "hits": [{"certificate_v1": {"resource": {
                "fingerprint_sha256": "cd" * 32, "names": [f"*.{TARGET_DOMAIN}", "unrelated.example"],
                "parsed": {"validity_period": {"not_before": "2026-01-01T00:00:00Z"}}}}}]},
            "host.dns.names": {"total_hits": 1, "hits": [{"host_v1": {"resource": {
                "ip": TARGET_IP, "services": [{"port": 443}], "dns": {"names": [f"mail.{TARGET_DOMAIN}", "other.example"]}}}}]},
        }

        def responder(method, url, kw):  # noqa: ANN001, ANN202
            query = kw["json"]["query"]
            assert kw["json"]["fields"] and kw["json"]["page_size"] == censys.SAMPLE_SIZE
            return make_response(url, 200, {"result": next(v for k, v in bodies.items() if query.startswith(k))})
        netjail.responder = responder
        out = censys.run(TARGET_DOMAIN, CRED)
        assert out["calls_made"] == 3 and len(netjail.calls) == 3
        assert out["web_properties"]["total"] == 3 and out["certificates"]["total"] == 1
        assert out["subdomains"] == [f"login.{TARGET_DOMAIN}", f"mail.{TARGET_DOMAIN}"]  # wildcard + foreign names dropped
        assert out["censys_hosts"][0]["ip"] == TARGET_IP
        assert "censys web_properties=3 certificates=1 hosts=1" in censys.summary(out)

    def test_domain_partial(self, netjail, org, monkeypatch) -> None:  # noqa: ANN001
        monkeypatch.setattr(censys.time, "sleep", lambda s: None)

        def responder(method, url, kw):  # noqa: ANN001, ANN202
            if kw["json"]["query"].startswith("web."):
                return make_response(url, 504, {"detail": "query timed out"})
            return make_response(url, 200, {"result": {"total_hits": 0, "hits": []}})
        netjail.responder = responder
        out = censys.run(TARGET_DOMAIN, CRED)
        assert out["partial"] and "504" in out["web_properties_error"] and "error" not in out
        assert len(netjail.calls) == 4  # the timed-out query is retried once, not three times

    def test_asn(self, netjail, org) -> None:  # noqa: ANN001
        bodies: list[dict] = []
        netjail.responder = lambda m, url, kw: bodies.append(kw["json"]) or make_response(url, 200, {"result": {"total_hits": 1234, "hits": [
            {"host_v1": {"resource": {"ip": TARGET_IP, "services": [{"port": 80}, {"port": 443}],
                                      "location": {"country_code": "NL"}, "autonomous_system": {"name": "EX"}}}}]}})
        out = censys.run("AS64500", CRED)
        assert bodies[0]["query"] == "host.autonomous_system.asn=64500"
        assert out["match_count"] == 1234 and out["sample_hosts"] == [{"ip": TARGET_IP, "ports": "80,443", "country": "NL"}]


class TestTimeline:
    def test_spans_changes_and_dns(self) -> None:
        events = [
            _endpoint("2026-11-03T00:00:00.5Z", "Sign in"),
            _endpoint("2026-11-01T00:00:00Z", "Welcome"),
            _endpoint("2026-11-02T00:00:00Z", "Welcome"),
            _event("2026-11-01T05:00:00Z", "forward_dns_resolved", {"name": f"A.{TARGET_DOMAIN}."}),
            _event("2026-11-04T05:00:00Z", "forward_dns_resolved", {"name": f"a.{TARGET_DOMAIN}"}),
            _event("2026-11-02T05:00:00Z", "jarm_scanned", {"scan": {"port": 443, "fingerprint": "0" * 62}}),
            _event("2026-11-02T06:00:00Z", "route_updated", {"route": {"asn": 64501}}),
        ]
        out = censys.summarize_timeline(events)
        spans = out["ports"]["443/tcp"]
        assert [(s["title"], s["observations"]) for s in spans] == [("Welcome", 2), ("Sign in", 1)]
        assert spans[1]["server"] == "nginx" and "jarm" not in spans[0]  # all-zero JARM = no TLS
        change = next(c for c in out["changes"] if c["type"] == "service_changed")
        assert change["before"] == {"title": "Welcome"} and change["after"] == {"title": "Sign in"}
        assert out["forward_dns"] == [{"name": f"a.{TARGET_DOMAIN}", "first_seen": "2026-11-01T05:00:00Z",
                                       "last_seen": "2026-11-04T05:00:00Z", "resolutions": 2}]
        assert any(c["type"] == "route_updated" for c in out["changes"])

    def test_pages_walk_back_with_scanned_to(self, netjail, org) -> None:  # noqa: ANN001
        full = [_endpoint(f"2026-11-20T00:00:{i:02d}Z", "X") for i in range(50)] * 2

        def responder(method, url, kw):  # noqa: ANN001, ANN202
            q = _qs(url)
            if q["start_time"] == ["2026-12-01T00:00:00Z"]:
                return make_response(url, 200, {"result": {"events": full, "scanned_to": "2026-11-20T00:00:00.9Z"}})
            assert q["start_time"] == ["2026-11-20T00:00:00Z"] and q["end_time"] == ["2026-09-01T00:00:00Z"]
            return make_response(url, 200, {"result": {"events": full[:3], "scanned_to": "2026-09-01T00:00:00Z"}})
        netjail.responder = responder
        out = censys.timeline(TARGET_IP, CRED, "2026-12-01T00:00:00Z", "2026-09-01T00:00:00Z", max_pages=5)
        assert out["pages"] == 2 and out["calls_made"] == 2 and out["complete"] and out["events"] == 103
        assert out["covered_back_to"] == "2026-09-01T00:00:00Z"

    def test_max_pages_stops_early(self, netjail, org) -> None:  # noqa: ANN001
        page = [_endpoint("2026-11-20T00:00:00Z", "X")] * 100
        netjail.responder = lambda m, url, kw: make_response(url, 200, {"result": {
            "events": page, "scanned_to": "2026-11-2%dT00:00:00Z" % (9 - len(netjail.calls))}})
        out = censys.timeline(TARGET_IP, CRED, "2026-12-01T00:00:00Z", "2026-01-01T00:00:00Z", max_pages=2)
        assert out["pages"] == 2 and not out["complete"] and out["covered_back_to"] == "2026-11-27T00:00:00Z"


def _credits(url: str):  # noqa: ANN202
    return make_response(url, 200, {"result": {"balance": 500, "credit_expirations": [
        {"balance": 500, "expires_at": "2027-01-01T00:00:00Z"}]}})


class TestServiceTools:
    def test_history_entities_budget_and_cache(self, netjail, svc_keyed, org) -> None:  # noqa: ANN001
        def responder(method, url, kw):  # noqa: ANN001, ANN202
            if "/credits" in url:
                return _credits(url)
            return make_response(url, 200, {"result": {"scanned_to": "2026-01-01T00:00:00Z", "events": [
                _event("2026-11-01T00:00:00Z", "forward_dns_resolved", {"name": f"old.{TARGET_DOMAIN}"}),
                _endpoint("2026-11-02T00:00:00Z", "Sign in")]}})
        netjail.responder = responder
        out = svc_keyed.censys_history(TARGET_IP, days=30)
        assert out["results"]["censys"]["ok"] and out["credit_cost"] == 1
        ent = next(e for e in out["entities"] if e["value"] == f"old.{TARGET_DOMAIN}")
        assert ent["first_seen"] == "2026-11-01T00:00:00Z"
        assert budget.usage("censys")["month"] == 1
        assert budget.limits_for("censys") == {"month": 501} and out["quota"]["censys_account"]["credits_left"] == 500
        assert "Censys organization has 500 credits left" in out["warnings"]
        n = len([c for c in netjail.calls if "/timeline" in c.url])
        again = svc_keyed.censys_history(TARGET_IP, days=30)
        assert again["credit_cost"] == 0 and len([c for c in netjail.calls if "/timeline" in c.url]) == n
        assert_no_secrets(json.dumps(out))

    def test_history_needs_org(self, netjail, svc_keyed, monkeypatch) -> None:  # noqa: ANN001
        monkeypatch.delenv("CENSYS_ORGANIZATION_ID", raising=False)
        out = svc_keyed.censys_history(TARGET_IP)
        assert out["error"] == "organization_id_required" and not netjail.calls

    def test_history_rejects_private_ip(self, svc_keyed, org) -> None:  # noqa: ANN001
        assert svc_keyed.censys_history("10.0.0.1")["error"] == "not a public IP address"

    def test_search_entities_and_cursor(self, netjail, svc_keyed, org) -> None:  # noqa: ANN001
        bodies: list[dict] = []

        def responder(method, url, kw):  # noqa: ANN001, ANN202
            if "/credits" in url:
                return _credits(url)
            bodies.append(kw["json"])
            return make_response(url, 200, {"result": {"total_hits": 250, "next_page_token": "tok2", "hits": [
                {"host_v1": {"resource": {"ip": TARGET_IP}}},
                {"certificate_v1": {"resource": {"fingerprint_sha256": "ef" * 32, "names": [f"*.{TARGET_DOMAIN}"]}}}]}})
        netjail.responder = responder
        out = svc_keyed.censys_search('cert.names:"x"')
        assert out["total"] == 250 and out["next_cursor"] == "tok2" and out["credit_cost"] == 1
        assert {("ip", TARGET_IP), ("domain", TARGET_DOMAIN)} <= {(e["type"], e["value"]) for e in out["entities"]}
        svc_keyed.censys_search('cert.names:"x"', cursor="tok2")
        assert bodies[-1]["page_token"] == "tok2"

    def test_aggregate_and_count(self, netjail, svc_keyed, org) -> None:  # noqa: ANN001
        def responder(method, url, kw):  # noqa: ANN001, ANN202
            if "/credits" in url:
                return _credits(url)
            if "/aggregate" in url:
                assert kw["json"] == {"query": "host.services.port=8443", "field": "host.services.port",
                                      "number_of_buckets": 5}
                return make_response(url, 200, {"result": {"total_count": 9, "buckets": [{"key": "8443", "count": 9}]}})
            assert kw["json"]["page_size"] == 1
            return make_response(url, 200, {"result": {"total_hits": 9, "hits": [{"host_v1": {"resource": {"ip": TARGET_IP}}}]}})
        netjail.responder = responder
        agg = svc_keyed.censys_search("host.services.port=8443", by="host.services.port", buckets=5)
        assert agg["results"]["censys"]["data"]["buckets"] == [{"value": "8443", "count": 9}]
        count = svc_keyed.censys_search("host.services.port=8443", count_only=True)
        assert count["total"] == 9 and "hits" not in count["results"]["censys"]["data"]
        assert svc_keyed.censys_search("x", by="bad field!")["error"].startswith("by must be")

    def test_provider_listing_shows_account(self, netjail, svc_keyed, org) -> None:  # noqa: ANN001
        netjail.responder = lambda m, url, kw: _credits(url) if "/credits" in url else None
        acct = svc_keyed.list_providers()["results"]["providers"]["censys"]["account"]
        assert acct["organization_id_configured"] and acct["balance"] == 500
        assert "domain" in svc_keyed.list_providers()["results"]["providers"]["censys"]["target_types"]


class TestConsole:
    @pytest.mark.parametrize("line,expected", [
        (f"censys history {TARGET_IP} days=30 pages=2", ("censys_history", {"ip": TARGET_IP, "days": 30, "max_pages": 2})),
        ("cs history", ("censys_history", {"ip": "last.example"})),
        ('censys search web.hostname:"a.example" size=50', ("censys_search", {"query": 'web.hostname:"a.example"', "page_size": 50})),
        ("censys count host.services.port=22", ("censys_search", {"query": "host.services.port=22", "count_only": True})),
        ("censys count host.services.port=22 by=host.autonomous_system.asn n=5",
         ("censys_search", {"query": "host.services.port=22", "by": "host.autonomous_system.asn", "buckets": 5})),
    ])
    def test_parse(self, line, expected) -> None:  # noqa: ANN001
        from stealthops.console_parse import parse_pivot_command
        assert parse_pivot_command(line.split(), "last.example") == expected

    def test_more_pages_censys(self) -> None:
        from stealthops.console_parse import next_page
        last = {"method": "censys_search", "kwargs": {"query": "q"}, "result": {"next_cursor": "tok"}}
        assert next_page(last) == ("censys_search", {"query": "q", "cursor": "tok"})


class TestPlanningAndRendering:
    def test_bulk_plan_counts_three_calls_per_domain(self, netjail, svc_keyed, org) -> None:  # noqa: ANN001
        netjail.responder = lambda m, url, kw: _credits(url) if "/credits" in url else None
        _, plan, _ = svc_keyed._bulk_plan([TARGET_DOMAIN, f"b.{TARGET_DOMAIN}", TARGET_IP], "censys", False, [])
        assert plan["censys"]["calls_needed"] == 7 and plan["censys"]["budget_left"] == 500

    def test_history_spans_render(self) -> None:
        from stealthops.formatter import format_envelope
        out = format_envelope({"tool": "censys_history", "target": TARGET_IP, "results": {"censys": {"ok": True, "data": {
            "ports": {"443/tcp": [{"first_seen": "2026-11-01", "last_seen": "2026-11-02", "title": "Sign in"}]}}}}})
        assert "443/tcp" in out and "Title: Sign in" in out and "First seen: 2026-" in out


class TestResearchFeedback:
    def test_search_hit_carries_matched_service_detail(self) -> None:
        body = ("<html><script src='/static/app.js?v=1733000000'></script>"
                "<link href='/static/site.css?v=1733000000' rel='stylesheet'></html>")
        hit = {"host_v1": {"matched_services": [{"port": 8443, "transport_protocol": "tcp"}], "resource": {
            "ip": TARGET_IP, "services": [
                {"port": 22, "protocol": "SSH"},
                {"port": 8443, "protocol": "HTTP", "transport_protocol": "tcp", "endpoints": [{"http": {
                    "html_title": "Panel", "status_code": 200, "body": body, "body_hash_sha256": "cd" * 32,
                    "network_log": {"resources": [{"url": "/static/app.js?v=1733000000", "sha256": "ef" * 32,
                                                   "mime_type": "application/javascript"}]}}}]}]}}}
        out = censys.normalize_hit(hit)
        [svc] = out["matched_services"]
        assert svc["port"] == 8443 and svc["title"] == "Panel" and svc["body_sha256"] == "cd" * 32
        assert "/static/app.js?v=1733000000" in svc["html_assets"]
        assert svc["resources"][0]["sha256"] == "ef" * 32

    def test_fields_passthrough_and_validation(self, netjail, svc_keyed, org) -> None:  # noqa: ANN001
        bodies: list[dict] = []

        def responder(method, url, kw):  # noqa: ANN001, ANN202
            if "/credits" in url:
                return _credits(url)
            bodies.append(kw["json"])
            return make_response(url, 200, {"result": {"total_hits": 0, "hits": []}})
        netjail.responder = responder
        svc_keyed.censys_search("host.services.port=8443", fields=["host.ip", "host.services.endpoints.http.body"])
        sent = bodies[-1]["fields"]   # the basic fields always ride along (Censys returns only what is asked)
        assert sent[:len(censys.BASE_FIELDS)] == list(censys.BASE_FIELDS)
        assert sent[len(censys.BASE_FIELDS):] == ["host.services.endpoints.http.body"]   # host.ip not repeated
        assert "fields" in svc_keyed.censys_search("x", fields=["bad field!"])["error"]

    def test_history_spans_split_on_assets_not_body(self) -> None:
        def ep(when: str, body_hash: str, stamp: str) -> dict:
            return _event(when, "endpoint_scanned", {"scan": {"port": 443, "transport_protocol": "tcp", "http": {
                "status_code": 200, "html_tags": ["<title>Panel</title>"], "body_hash_sha256": body_hash,
                "body": f"<script src='/static/app.js?v={stamp}'></script>"}}})
        out = censys.summarize_timeline([
            ep("2026-11-01T00:00:00Z", "a" * 64, "100"),
            ep("2026-11-02T00:00:00Z", "b" * 64, "100"),   # nonce changes the hash only: same span
            ep("2026-11-03T00:00:00Z", "c" * 64, "200"),   # new install stamp: new span
        ])
        spans = out["ports"]["443/tcp"]
        assert [s["observations"] for s in spans] == [2, 1]
        assert spans[0]["distinct_bodies"] == 2 and spans[0]["html_assets"] == ["/static/app.js?v=100"]

    def test_credits_accessor(self, netjail, svc_keyed, org) -> None:  # noqa: ANN001
        netjail.responder = lambda m, url, kw: _credits(url)
        out = svc_keyed.censys_credits()
        assert out["credits_left"] == 500 and not out.get("credit_cost")
        assert budget.limits_for("censys") == {"month": 500}
        from stealthops.service import STABLE_METHODS
        assert "censys_credits" in STABLE_METHODS


class TestFieldsAndSshKeys:
    HIT = {"host_v1": {"matched_services": [{"port": 22, "transport_protocol": "tcp"}], "resource": {
        "ip": TARGET_IP, "services": [
            {"port": 22, "protocol": "SSH", "transport_protocol": "tcp",
             "ssh": {"endpoint_id": {"raw": "SSH-2.0-OpenSSH_9.6"}, "hassh_fingerprint": "aa" * 16,
                     "server_host_key": {"fingerprint_sha256": "11" * 32}}},
            {"port": 2222, "protocol": "SSH", "ssh": {"server_host_key": {"fingerprint_sha256": "22" * 32}}},
            {"port": 443, "protocol": "HTTP"}]}}}

    def test_requested_fields_are_returned(self, netjail, org) -> None:  # noqa: ANN001
        netjail.responder = lambda m, url, kw: make_response(url, 200, {"result": {"total_hits": 1, "hits": [self.HIT]}})
        f = ["host.ip", "host.services.ssh.server_host_key.fingerprint_sha256", "host.services.nope", "web.hostname"]
        out = censys.search("x", CRED, fields=f)
        got = out["hits"][0]["fields"]
        assert got["host.ip"] == [TARGET_IP]
        assert got[f[1]] == [{"port": 22, "value": "11" * 32}, {"port": 2222, "value": "22" * 32}]
        assert got["host.services.nope"] == [] and got["web.hostname"] == []
        assert out["hits"][0]["matched_services"][0]["ssh_host_key_sha256"] == "11" * 32

    def test_no_fields_key_without_request(self, netjail, org) -> None:  # noqa: ANN001
        netjail.responder = lambda m, url, kw: make_response(url, 200, {"result": {"total_hits": 1, "hits": [self.HIT]}})
        assert "fields" not in censys.search("x", CRED)["hits"][0]

    def test_ip_service_rows_carry_ssh_key(self) -> None:
        row = censys._service_row(self.HIT["host_v1"]["resource"]["services"][0])
        assert row["ssh_host_key_sha256"] == "11" * 32 and row["ssh_hassh"] == "aa" * 16

    def test_host_key_change_splits_history(self) -> None:
        def ssh(when: str, key: str) -> dict:
            return _event(when, "service_scanned", {"scan": {"port": 22, "transport_protocol": "tcp", "protocol": "SSH",
                          "ssh": {"endpoint_id": {"raw": "SSH-2.0-OpenSSH_9.6"}, "server_host_key": {"fingerprint_sha256": key}}}})
        out = censys.summarize_timeline([ssh("2026-11-01T00:00:00Z", "11" * 32), ssh("2026-11-02T00:00:00Z", "11" * 32),
                                         ssh("2026-11-05T00:00:00Z", "33" * 32)])
        spans = out["ports"]["22/tcp"]
        assert [(s["ssh_host_key"][:2], s["observations"]) for s in spans] == [("11", 2), ("33", 1)]
        change = next(c for c in out["changes"] if c["type"] == "service_changed")
        assert change["after"] == {"ssh_host_key": "33" * 32}
