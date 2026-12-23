"""Mail authentication records as leads (email_auth), DNSSEC flag, report/web rendering, case entities."""

from __future__ import annotations

from conftest import FakeTor

from stealthops import email_auth
from stealthops.core_ops import DnsNameError, QueryConfig, StealthQueryEngine


def make_engine(mode: str, passive: bool = False) -> StealthQueryEngine:
    return StealthQueryEngine(FakeTor(up=True), QueryConfig(route_mode=mode, block_non_tor=True, passive_only=passive))

DOMAIN = "evil-target.example"
DMARC = 'v=DMARC1; p=none; rua=mailto:reports@ops-mail.example,mailto:x@rua.agari.com; ruf=mailto:f@ops-mail.example'
SPF = '"v=spf1 include:_spf.google.com include:send.ops-mail.example ip4:198.51.100.0/24 ip4:203.0.113.5 " "~all"'
RECORDS = {
    f"_dmarc.{DOMAIN}": [f'"{DMARC}"'],
    f"_smtp._tls.{DOMAIN}": ['"v=TLSRPTv1; rua=mailto:tls@ops-mail.example"'],
    f"_mta-sts.{DOMAIN}": ['"v=STSv1; id=20261201T000000"'],
    f"default._bimi.{DOMAIN}": ['"v=BIMI1; l=https://cdn.ops-mail.example/logo.svg"'],
    f"s1._domainkey.{DOMAIN}": ['"v=DKIM1; k=rsa; p="'],
    DOMAIN: [SPF, '"google-site-verification=abc"'],
}


def _fake_dns(self, name, rtype):  # noqa: ANN001, ANN202
    if name in RECORDS and rtype == "TXT":
        return list(RECORDS[name]), None
    raise DnsNameError(f"NXDOMAIN: {name}")


class TestParsing:
    def test_spf_terms(self) -> None:
        spf = email_auth.parse_spf([SPF, "other"])
        assert spf["all"] == "~all" and spf["includes"] == ["_spf.google.com", "send.ops-mail.example"]
        assert spf["ip4"] == ["198.51.100.0/24", "203.0.113.5"] and spf["lookup_terms"] == 2
        assert email_auth.parse_spf(['"v=spf1 -all"', '"v=spf1 +all"'])["multiple_records"] == 2
        assert email_auth.parse_spf(["no spf here"]) is None

    def test_dmarc_and_uris(self) -> None:
        d = email_auth.parse_dmarc(DMARC)
        assert d["p"] == "none" and [u["address"] for u in d["rua"]] == ["reports@ops-mail.example", "x@rua.agari.com"]
        assert d["ruf"][0]["domain"] == "ops-mail.example"
        assert email_auth.parse_dmarc("v=DMARC1; p=reject; rua=mailto:a@b.example!10m")["rua"][0]["address"] == "a@b.example"

    def test_posture(self) -> None:
        assert "no DMARC" in email_auth.posture(None, None)
        assert "monitoring only" in email_auth.posture({"all": "-all"}, {"p": "none"})
        assert "+all" in email_auth.posture({"all": "+all"}, {"p": "reject"})
        assert "for 50%" in email_auth.posture({"all": "-all"}, {"p": "quarantine", "pct": "50"})

    def test_dkim_key(self) -> None:
        from cryptography.hazmat.primitives.asymmetric import rsa
        from cryptography.hazmat.primitives import serialization
        import base64
        der = rsa.generate_private_key(public_exponent=65537, key_size=1024).public_key().public_bytes(
            serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
        item = email_auth.parse_dkim("s2", "v=DKIM1; k=rsa; t=y; p=" + base64.b64encode(der).decode())
        assert item["key_bits"] == 1024 and item["testing"] and len(item["key_sha256"]) == 64
        assert email_auth.parse_dkim("s1", "v=DKIM1; p=")["revoked"]


class TestBuildAndLeads:
    def _build(self):  # noqa: ANN202
        raw = {"dmarc": {"name": f"_dmarc.{DOMAIN}", "txt": RECORDS[f"_dmarc.{DOMAIN}"]},
               "tls_rpt": {"txt": RECORDS[f"_smtp._tls.{DOMAIN}"]}, "mta_sts": {"txt": RECORDS[f"_mta-sts.{DOMAIN}"]},
               "bimi": {"txt": RECORDS[f"default._bimi.{DOMAIN}"]}, "dkim": [{"selector": "s1", "txt": ['"v=DKIM1; p="']}]}
        return email_auth.build(DOMAIN, RECORDS[DOMAIN], raw)

    def test_leads_services_and_searches(self) -> None:
        ea = self._build()
        by_value = {(i["kind"], i["value"]): i for i in ea["leads"]}
        assert "service" not in by_value[("email", "reports@ops-mail.example")]
        assert by_value[("email", "x@rua.agari.com")]["service"] == "Agari"
        assert by_value[("domain", "_spf.google.com")]["service"] == "Google Workspace"
        assert "service" not in by_value[("domain", "send.ops-mail.example")]
        assert by_value[("network", "198.51.100.0/24")] and by_value[("ip", "203.0.113.5")]
        assert ("url", "https://cdn.ops-mail.example/logo.svg") in by_value
        assert [q["value"] for q in ea["record_searches"]] == [DMARC, email_auth.unquote_txt(SPF)]
        assert ea["mta_sts"]["id"] == "20261201T000000" and ea["dkim"][0]["revoked"]

    def test_entities_mark_shared_services(self) -> None:
        ents = {(e["type"], e["value"]): e for e in email_auth.entities(self._build(), DOMAIN)}
        assert ents[("email", "x@rua.agari.com")]["noise"] == "mail_service"
        assert "noise" not in ents[("domain", "ops-mail.example")]
        assert ents[("domain", "ops-mail.example")]["relation"].endswith(f"for {DOMAIN}")
        assert ("network", "198.51.100.0/24") not in ents and ("ip", "203.0.113.5") in ents

    def test_service_only_records_offer_no_search(self) -> None:
        ea = email_auth.build(DOMAIN, ['"v=spf1 include:_spf.google.com -all"'],
                              {"dmarc": {"txt": ['"v=DMARC1; p=reject; rua=mailto:d@rua.agari.com"']}})
        assert ea["record_searches"] == [] and ea["posture"] == "DMARC p=reject"
        assert not [i for i in ea["leads"] if not i.get("service")]


class TestEngine:
    def test_probe_inherits_parent_dmarc(self, netjail, monkeypatch) -> None:  # noqa: ANN001
        monkeypatch.setattr(StealthQueryEngine, "_dns", _fake_dns)
        engine = make_engine("public")
        raw = engine.email_auth_probe(f"mail.{DOMAIN}", ["s1", "bad selector!"])
        assert raw["dmarc"]["via_parent"] and raw["dmarc"]["name"] == f"_dmarc.{DOMAIN}"
        assert [d["selector"] for d in raw.get("dkim", [])] == ["s1"] and not netjail.calls  # "bad selector!" dropped
        ea = email_auth.build(f"mail.{DOMAIN}", [], raw)
        assert ea["dmarc"]["via_parent"] and "inherited from" in "\n".join(email_auth.format_lines(ea))

    def test_dnssec_states(self, netjail, monkeypatch) -> None:  # noqa: ANN001
        answers = {"DS": {"Status": 0, "AD": True, "Answer": [{"type": 43, "data": "1 13 2 ab"}]},
                   "SOA": {"Status": 0, "AD": True}}
        monkeypatch.setattr(StealthQueryEngine, "_doh_payload", lambda self, n, t, p: answers[t])
        engine = make_engine("public")
        assert engine.dnssec_status(f"www.{DOMAIN}")["status"] == "signed and validated"
        answers["SOA"] = {"Status": 2}
        assert engine.dnssec_status(DOMAIN)["status"].startswith("validation failed")
        answers.update(DS={"Status": 0, "AD": True}, SOA={"Status": 0, "AD": True})
        assert engine.dnssec_status(DOMAIN)["signed"] is False

    def test_passive_only_skips_live_dns(self, netjail, monkeypatch) -> None:  # noqa: ANN001
        import pytest
        from stealthops.core_ops import PassiveOnlySkip
        engine = make_engine("public", passive=True)
        with pytest.raises(PassiveOnlySkip):
            engine.dnssec_status(DOMAIN)
        assert not netjail.calls


class TestServiceAndRendering:
    def test_service_tool_and_console_render(self, svc, netjail, monkeypatch) -> None:  # noqa: ANN001
        monkeypatch.setattr(StealthQueryEngine, "_dns", _fake_dns)
        monkeypatch.setattr(StealthQueryEngine, "_doh_payload", lambda self, n, t, p: {"Status": 0})
        env = svc.email_auth(DOMAIN, "s1", mode="public")
        data = env["results"]["email_auth"]["data"]
        assert data["dmarc"]["p"] == "none" and data["dnssec"]["signed"] is False
        assert any(e["value"] == "reports@ops-mail.example" for e in env["entities"])
        assert any("record_search" in w for w in env["warnings"])
        from stealthops.formatter import format_envelope
        text = format_envelope(env, use_color=False)
        assert "DMARC: p=none" in text and 'try: record txt "v=DMARC1' in text and "DKIM s1: key revoked" in text

    def test_passive_service_refuses(self, svc, netjail) -> None:  # noqa: ANN001
        svc.passive_only = True
        assert svc.email_auth(DOMAIN)["error"] == "passive_only" and not netjail.calls

    def test_report_and_web_sections(self) -> None:
        from stealthops.formatter import format_cli_report
        from stealthops.web_render import render_results
        raw = {"dmarc": {"txt": [f'"{DMARC}"']}}
        result = {"address": {"query": DOMAIN, "addresses": []}, "dns": {"domain": DOMAIN, "txt": []},
                  "mx": {"domain": DOMAIN, "mx": []}, "whois": {}, "network_whois": {}, "headers": {"skipped": True},
                  "email_auth": email_auth.build(DOMAIN, [SPF], raw),
                  "dnssec": {"zone": DOMAIN, "status": "not signed (no DS record at the parent)"}}
        text = format_cli_report(result)
        assert "=== MAIL AUTHENTICATION ===" in text and "DNSSEC: not signed" in text
        assert "Leads (not a shared mail service): reports@ops-mail.example" in text
        page = render_results(result, False)
        assert "Mail authentication &amp; DNSSEC" in page and "reports@ops-mail.example" in page
        skipped = dict(result, email_auth={"domain": DOMAIN, "skipped": "skipped (passive-only)"})
        assert "skipped: skipped (passive-only)" in format_cli_report(skipped)

    def test_console_command(self) -> None:
        from stealthops.console_parse import parse_pivot_command
        assert parse_pivot_command(["mailauth", "evil-target[.]example", "dkim=s1,s2"], None) == (
            "email_auth", {"domain": DOMAIN, "dkim_selectors": ["s1", "s2"]})
        assert parse_pivot_command(["mailauth"], DOMAIN) == ("email_auth", {"domain": DOMAIN})
        assert parse_pivot_command(["mailauth"], None).startswith("usage")


class TestNullMx:
    def test_null_mx_is_not_a_host(self, netjail, monkeypatch) -> None:  # noqa: ANN001
        monkeypatch.setattr(StealthQueryEngine, "_dns", lambda self, n, t: (["0 ."], None))
        mx = make_engine("public").mx_lookup(DOMAIN)
        assert mx["null_mx"] and mx["mx"] == []
        from stealthops.formatter import format_cli_report
        text = format_cli_report({"address": {}, "dns": {"domain": DOMAIN}, "mx": mx, "whois": {},
                                  "network_whois": {}, "headers": {"skipped": True}})
        assert "null MX (RFC 7505)" in text and "None: 0" not in text
        from stealthops.bulk import flatten_result
        assert flatten_result(DOMAIN, {"mx": mx})["MX Hosts"] == "null MX (no mail)"


class TestNoPtrRecord:
    """An IP without a PTR record is a normal answer: no error lines in the report."""

    def _nx(self, monkeypatch) -> None:  # noqa: ANN001
        def fake_dns(self, name, rtype):  # noqa: ANN001, ANN202
            if rtype == "PTR":
                raise DnsNameError(f"NXDOMAIN: {name} does not exist")
            return [], None
        monkeypatch.setattr(StealthQueryEngine, "_dns", fake_dns)

    def test_address_lookup_reports_no_ptr_without_error(self, netjail, monkeypatch) -> None:  # noqa: ANN001
        self._nx(monkeypatch)
        address = make_engine("public").address_lookup("1.0.0.1", {})
        assert "address_lookup_error" not in address
        assert address["reverse_dns"].startswith("none")

    def test_report_has_no_ptr_error(self, netjail, monkeypatch) -> None:  # noqa: ANN001
        self._nx(monkeypatch)
        from stealthops.formatter import format_cli_report
        engine = make_engine("public")
        address = engine.address_lookup("1.0.0.1", {})
        dns = {"domain": "1.0.0.1", "ptr": []}
        text = format_cli_report({"address": address, "dns": dns, "mx": {"domain": "1.0.0.1", "mx": []},
                                  "whois": {}, "network_whois": {}, "headers": {"skipped": True}})
        assert "Reverse DNS: none" in text
        assert "ptr_error" not in text and "Address Lookup Error" not in text

    def test_ip_report_hides_empty_domain_sections(self) -> None:
        from stealthops.formatter import format_cli_report
        base = {"address": {"query": "1.0.0.1", "addresses": ["1.0.0.1"], "reverse_dns": "none"},
                "dns": {"domain": "1.0.0.1", "ptr": []}, "mx": {"domain": "1.0.0.1", "mx": []},
                "whois": {"whois_error": "unable to derive domain for whois from IP target"},
                "network_whois": {"asn": 64500}, "headers": {"skipped": True}}
        text = format_cli_report(base)
        for gone in ("=== WHOIS", "=== DNS SUMMARY", "=== MX RECORDS", "=== NS RECORDS", "=== TXT RECORDS",
                     "unable to derive domain"):
            assert gone not in text, gone
        assert "=== NETWORK WHOIS" in text

    def test_ip_with_derived_domain_keeps_its_sections(self) -> None:
        from stealthops.formatter import format_cli_report
        text = format_cli_report({
            "address": {"query": "1.0.0.1", "canonical_name": "host.evil-target.example",
                        "derived_domain": "evil-target.example"},
            "dns": {"domain": "1.0.0.1", "ns": ["ns1.evil-target.example"], "txt": []},
            "mx": {"domain": "1.0.0.1", "mx": []},
            "whois": {"domain_whois_record": "Domain Name: EVIL-TARGET.EXAMPLE"},
            "network_whois": {}, "headers": {"skipped": True}})
        assert "=== WHOIS" in text and "=== NS RECORDS" in text and "ns1.evil-target.example" in text
        assert "=== TXT RECORDS" not in text and "=== DNS SUMMARY" not in text


class TestMeaningsAndHostedSpf:
    """Plain-language meanings (console hints, web tooltips + glossary, MCP) and hosted-SPF macro includes."""
    HOSTED = '"v=spf1 include:%{i}._ip.%{h}._ehlo.%{d}._spf.vali.email include:spf.mailjet.com ~all"'
    QUARANTINE = "v=DMARC1; p=quarantine; sp=none; pct=100; adkim=r; aspf=r; rua=mailto:agg@reports.vali.email"

    def _ea(self):  # noqa: ANN202
        return email_auth.build(DOMAIN, [self.HOSTED], {"dmarc": {"txt": [f'"{self.QUARANTINE}"']}})

    def test_hosted_spf_macro_is_a_service_not_a_lead(self) -> None:
        ea = self._ea()
        include = next(i for i in ea["leads"] if i["value"].startswith("%{i}"))
        assert include["service"] == "Valimail (hosted SPF)" and "macro" in include["why"]
        assert not ea["record_searches"]                       # every include is a shared service
        assert not any(line.startswith("Leads") for line in email_auth.format_lines(ea))

    def test_posture_flags_subdomains_without_policy(self) -> None:
        assert "subdomains sp=none" in self._ea()["posture"]

    def test_meanings_only_for_present_terms(self) -> None:
        m = self._ea()["meanings"]
        assert {"~all", "p=quarantine", "sp", "macro", "rua", "lookup terms"} <= set(m)
        assert "-all" not in m and "BIMI" not in m

    def test_console_hints_and_full_glossary(self) -> None:
        lines = email_auth.format_lines(self._ea())
        assert any("p=quarantine (failing mail to spam)" in line for line in lines)
        assert any("~all (softfail: unlisted senders accepted, marked)" in line for line in lines)
        assert not any(line == "What these mean:" for line in lines)
        assert "What these mean:" in email_auth.format_lines(self._ea(), full=True)

    def test_web_tooltips_and_glossary(self) -> None:
        from stealthops.web_render import render_results
        result = {"address": {"query": DOMAIN, "addresses": []}, "dns": {"domain": DOMAIN, "txt": []},
                  "mx": {"domain": DOMAIN, "mx": []}, "whois": {}, "network_whois": {}, "headers": {"skipped": True},
                  "email_auth": self._ea(), "dnssec": {"zone": DOMAIN, "status": "signed and validated"}}
        page = render_results(result, False)
        assert "cursor-help" in page and "title='SPF softfail" in page
        assert "What do these mean?" in page and "Signed = the zone publishes" in page


class TestCloudSignalsWebLayout:
    def test_providers_are_headings_with_indented_details(self) -> None:
        from stealthops.web_render import render_results
        tenant = {
            "microsoft": {"found": True, "tenant_id": "00000000-0000-0000-0000-000000000001", "brand_name": "Example Org",
                          "onmicrosoft_domain": "exampleorg.onmicrosoft.com", "auth_type": "Managed",
                          "dns_signals": ["MX *.mail.protection.outlook.com"]},
            "google": {"workspace": None, "site_verification": ["google-site-verification=abc"]},
            "aws": {"found": True, "regions": ["us-east-1"], "services": [{"service": "CloudFront", "host": "d1.cloudfront.net"}]},
            "verification_tokens": [{"service": "Atlassian", "record": "atlassian-domain-verification=xyz"}],
        }
        result = {"address": {"query": DOMAIN, "addresses": []}, "dns": {"domain": DOMAIN, "txt": []},
                  "mx": {"domain": DOMAIN, "mx": []}, "whois": {}, "network_whois": {}, "headers": {"skipped": True},
                  "tenant": tenant}
        page = render_results(result, False)
        section = page[page.index(">Cloud tenant<"):]
        section = section[:section.index("</section>")]
        for heading in ("Microsoft 365 / Entra", "Google", "AWS", "Other verification tokens"):
            assert f"font-semibold text-slate-200'>{heading}</td>" in section
        for detail in ("Tenant ID", "Org name", "DNS signal", "Site verification", "CloudFront", "Atlassian"):
            assert f"pl-6 align-top whitespace-nowrap text-xs text-slate-400'>{detail}</td>" in section
        assert "Site verification only (not proof of Workspace)" in section
        assert section.count("border-t border-slate-700/60") == 3   # a divider before each group after the first


class TestLocalPtrName:
    """A PTR pointing at a private name (fileserver.local, router.lan) is reported, never looked up."""

    def test_public_host(self) -> None:
        assert StealthQueryEngine._public_host("mail.evil-target.com")
        assert not StealthQueryEngine._public_host("fileserver.local")
        assert not StealthQueryEngine._public_host("router.lan")
        assert not StealthQueryEngine._public_host("nas")

    def test_ip_with_local_ptr_skips_dns_on_it(self, netjail, monkeypatch) -> None:  # noqa: ANN001
        asked = []

        def fake_dns(self, name, rtype):  # noqa: ANN001, ANN202
            asked.append((name, rtype))
            if rtype == "PTR":
                return ["fileserver.local."], None
            raise DnsNameError(f"NXDOMAIN: {name} does not exist")
        monkeypatch.setattr(StealthQueryEngine, "_dns", fake_dns)
        out = make_engine("public").run_all_staged("1.0.0.1")
        assert not [n for n, _ in asked if "fileserver" in str(n).lower()]
        assert "not a public DNS name" in out["address"]["ptr_note"]
        assert not any(k.endswith("_error") and "fileserver" in str(v) for k, v in out["dns"].items())
