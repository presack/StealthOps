"""MXToolbox adapter: plan-aware blocklist check, errors never read as clean, one human view for web + console."""
from __future__ import annotations

import re

import pytest

from conftest import make_response
from stealthops.enrichment.providers import mxtoolbox

KEY = "FAKEmxtoolboxKEY000"
DOMAIN = "evil-target.example"
MAIL_IP = "198.51.100.25"


def _lookup_body(command: str, argument: str, **extra) -> dict:  # noqa: ANN003
    body = {"Command": command, "CommandArgument": argument, "Failed": [], "Warnings": [], "Passed": [],
            "Timeouts": [], "Errors": [], "IsError": False, "Information": [], "MxRep": 0,
            "EmailServiceProvider": None, "DnsServiceProvider": None, "ReportingNameServer": "ns1.dns-host.example.net"}
    body.update(extra)
    return body


def _passed(n: int) -> list[dict]:
    return [{"ID": i, "Name": f"Test {i}", "Info": "ok", "Url": None} for i in range(n)]


def _server(netjail, network_max: int = 100, overrides: dict | None = None):  # noqa: ANN001, ANN202
    overrides = overrides or {}

    def responder(m, url, kw):  # noqa: ANN001, ANN202
        if url.endswith("/Usage/"):
            return make_response(url, 200, {"DnsRequests": 3, "DnsMax": 64, "NetworkRequests": 0, "NetworkMax": network_max})
        match = re.search(r"/Lookup/([^/]+)/([^/]+)/", url)
        command, argument = match.group(1), match.group(2)
        if command in overrides:
            status, body = overrides[command]
            return make_response(url, status, body)
        if command == "mx":
            return make_response(url, 200, _lookup_body(command, argument, Passed=_passed(1), Information=[
                {"Pref": "10", "Hostname": "mx1.mail-host.example.net", "IP Address": MAIL_IP, "TTL": "5 min",
                 "Asn": '[{"asname":"Example Hosting", "asn":"64500"}]'},
                {"Pref": "10", "Hostname": "mx1.mail-host.example.net", "IP Address": "2001:db8::25", "IsIpV6": "True",
                 "Asn": '[{"asname":"Wrong Network", "asn":"64999"}]'}], EmailServiceProvider="Example Mail"))
        if command == "dns":
            return make_response(url, 200, _lookup_body(command, argument, Passed=_passed(14), Warnings=[
                {"Name": "DNS SOA Serial Number Format", "Info": "SOA Serial Number Format is Invalid",
                 "Url": "https://mxtoolbox.com/Problem/dns/soa"}]))
        if command == "blacklist":
            return make_response(url, 200, _lookup_body(command, argument, Passed=_passed(90), Failed=[
                {"Name": "Example DNSBL", "Info": "Listed for spam", "Url": "https://mxtoolbox.com/Problem/blacklist/x"}]))
        if command == "ptr":
            return make_response(url, 200, _lookup_body(command, argument, Passed=_passed(1),
                                                        Information=[{"Domain Name": "host.mail-host.example.net"}]))
        return make_response(url, 404, {})
    netjail.responder = responder


@pytest.fixture(autouse=True)
def _fresh_usage(monkeypatch):  # noqa: ANN001
    mxtoolbox._usage_cache.clear()
    monkeypatch.delenv("MXTOOLBOX_DOMAIN_COMMANDS", raising=False)
    monkeypatch.delenv("MXTOOLBOX_IP_COMMANDS", raising=False)


class TestAdapter:
    def test_domain_checks_mail_server_blocklists(self, netjail) -> None:  # noqa: ANN001
        _server(netjail)
        out = mxtoolbox.run(DOMAIN, KEY)
        assert out["mail_servers"] == [{"preference": "10", "host": "mx1.mail-host.example.net", "ip": MAIL_IP,
                                        "asn": "AS64500", "as_name": "Example Hosting"},
                                       {"preference": "10", "host": "mx1.mail-host.example.net", "ip": "2001:db8::25"}]
        assert out["blocklists"]["ips_checked"] == [MAIL_IP] and out["blocklists"]["lists_checked"] == 91
        assert out["blocklists"]["listed"][0]["name"] == "Example DNSBL"
        assert out["verdict"].startswith("listed on 1 of 91 blocklists") and "risk_level" not in out
        from stealthops import flags
        assert flags.provider_flags("mxtoolbox", out)[0]["tone"] == "bad"
        assert out["warnings"][0]["check"] == "dns" and out["email_service_provider"] == "Example Mail"
        assert any(f"/Lookup/blacklist/{MAIL_IP}/" in c.url for c in netjail.calls)

    def test_free_plan_skips_network_lookups(self, netjail) -> None:  # noqa: ANN001
        _server(netjail, network_max=0)
        out = mxtoolbox.run(DOMAIN, KEY)
        assert "blacklist" not in out["commands_run"] and "free plan" in out["skipped_checks"]["blacklist"]
        assert not any("/Lookup/blacklist/" in c.url for c in netjail.calls)
        assert out["verdict"] == "0 problems, 1 warning"

    def test_errors_are_never_clean(self, netjail) -> None:  # noqa: ANN001
        _server(netjail, overrides={"dns": (200, _lookup_body("dns", DOMAIN, Errors=["Lookup timed out"], IsError=True))})
        out = mxtoolbox.run(DOMAIN, KEY)
        assert out["partial"] is True and "Lookup timed out" in out["errors"][f"dns {DOMAIN}"]
        assert "check(s) failed" in out["verdict"]

    def test_429_is_explained(self, netjail) -> None:  # noqa: ANN001
        body = '"This request is not authorized. API limit exceeded.."'
        _server(netjail, overrides={c: (429, body) for c in ("mx", "dns")})
        out = mxtoolbox.run(DOMAIN, KEY)
        assert "lookup limit reached" in out["error"]

    def test_ip_target_and_no_target_contact(self, netjail, monkeypatch) -> None:  # noqa: ANN001
        _server(netjail)
        monkeypatch.setenv("MXTOOLBOX_IP_COMMANDS", "blacklist,ptr,smtp")
        out = mxtoolbox.run(MAIL_IP, KEY)
        assert out["ptr"] == ["host.mail-host.example.net"] and out["blocklists"]["listed"]
        assert "connect to the target" in out["skipped_checks"]["smtp"]
        assert not any("/Lookup/smtp/" in c.url for c in netjail.calls)


class TestView:
    def test_view_order_and_both_renderers(self, netjail) -> None:  # noqa: ANN001
        _server(netjail)
        payload = mxtoolbox.run(DOMAIN, KEY)
        from stealthops import views, web_render
        items = views.build("mxtoolbox", payload)
        assert items[0]["headline"] and items[0]["tone"] == "bad"
        assert [i["label"] for i in items[1:4]] == ["Listed on", "Warnings", "Mail servers"]
        html_panel = web_render.render_view(web_render.provider_view("mxtoolbox", payload))
        assert "Example DNSBL" in html_panel and "failed_count" not in html_panel and "delisting" in html_panel
        from stealthops.enrichment_render import EnrichmentRenderer
        lines: list[str] = []
        EnrichmentRenderer().view_render("mxtoolbox", payload, lines, False)
        text = "\n".join(lines)
        assert "[MXToolbox] listed on 1 of 91 blocklists" in text and "Example DNSBL" in text
        assert "failed_count" not in text

    def test_error_payload_is_one_line(self) -> None:
        from stealthops import views
        items = views.build("mxtoolbox", {"error": "http 401"})
        assert items[0]["text"] == "http 401" and items[0]["tone"] == "bad" and len(items) == 1

    def test_bulk_column(self, netjail) -> None:  # noqa: ANN001
        _server(netjail)
        from stealthops.bulk import flatten_result
        row = flatten_result(DOMAIN, {"enrichment": {"providers": {"mxtoolbox": mxtoolbox.run(DOMAIN, KEY)}}})
        assert row["MXToolbox"].startswith("listed on 1 of 91")
