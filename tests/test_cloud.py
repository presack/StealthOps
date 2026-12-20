"""Cloud attribution: published IP ranges (cloud_ranges) and AWS / verification-token DNS signals."""
import json

import pytest

from stealthops import cloud_ranges as cr
from stealthops import cloud_tenant as ct

SYNTH = {
    "aws": [("203.0.113.0/24", "us-east-1", "AMAZON"), ("203.0.113.0/26", "us-east-1", "AMAZON"),
            ("203.0.113.0/26", "us-east-1", "EC2"), ("203.0.113.128/25", "GLOBAL", "CLOUDFRONT"),
            ("2001:db8:aa::/48", "eu-west-1", "EC2")],
    "gcp": [("198.51.100.0/25", "europe-west1", "Google Cloud")],
    "oracle": [("198.51.100.128/25", "us-phoenix-1", "OCI")],
    "fastly": [("192.0.2.0/24", "", "")],
}


@pytest.fixture
def ranges():
    cr.reset()
    cr.load_entries(SYNTH)
    yield
    cr.reset()
    cr.load_entries({})


class TestParsers:
    def test_aws(self):
        data = {"prefixes": [{"ip_prefix": "203.0.113.0/24", "region": "us-east-1", "service": "EC2"}],
                "ipv6_prefixes": [{"ipv6_prefix": "2001:db8::/32", "region": "eu-west-1", "service": "S3"}]}
        assert cr._parse_aws(data) == [("203.0.113.0/24", "us-east-1", "EC2"), ("2001:db8::/32", "eu-west-1", "S3")]

    def test_gcp_oracle_fastly_lines(self):
        assert cr._parse_gcp({"prefixes": [{"ipv4Prefix": "198.51.100.0/24", "service": "Google Cloud",
                                            "scope": "us-central1"}]}) == [("198.51.100.0/24", "us-central1", "Google Cloud")]
        assert cr._parse_oracle({"regions": [{"region": "eu-frankfurt-1", "cidrs": [
            {"cidr": "192.0.2.0/24", "tags": ["OCI", "OSN"]}]}]}) == [("192.0.2.0/24", "eu-frankfurt-1", "OCI,OSN")]
        assert cr._parse_fastly({"addresses": ["192.0.2.0/24"], "ipv6_addresses": ["2001:db8::/32"]}) == [
            ("192.0.2.0/24", "", ""), ("2001:db8::/32", "", "")]
        assert cr._parse_lines("# c\n192.0.2.0/24\n\n") == [("192.0.2.0/24", "", "")]


class TestLookup:
    def test_longest_prefix_and_general_block_dropped(self, ranges):
        hit = cr.lookup("203.0.113.10")
        assert hit["provider"] == "AWS" and hit["service"] == "EC2" and hit["region"] == "us-east-1"
        assert hit["prefix"] == "203.0.113.0/26" and "cdn" not in hit
        general = cr.lookup("203.0.113.70")
        assert general["service"] == "Amazon (general)" and general["prefix"] == "203.0.113.0/24"

    def test_cdn_and_global_region(self, ranges):
        hit = cr.lookup("203.0.113.200")
        assert hit["service"] == "CloudFront" and hit["cdn"] is True and "region" not in hit
        assert cr.lookup("192.0.2.5") == {"ip": "192.0.2.5", "provider": "Fastly", "prefix": "192.0.2.0/24", "cdn": True,
                                              "basis": "published list"}

    def test_other_providers_and_ipv6(self, ranges):
        assert cr.lookup("198.51.100.1")["provider"] == "Google Cloud"
        oracle = cr.lookup("198.51.100.200")
        assert oracle["provider"] == "Oracle Cloud" and oracle["service"] == "OCI" and oracle["region"] == "us-phoenix-1"
        assert cr.lookup("2001:db8:aa::5")["region"] == "eu-west-1"
        assert cr.lookup("1.0.0.1") is None and cr.lookup("not-an-ip") is None

    def test_describe_skips_private_and_lists_unmatched(self, ranges, monkeypatch):
        # documentation ranges are not "global"; pretend they are for the synthetic data
        monkeypatch.setattr(cr.ipaddress.IPv4Address, "is_global", property(lambda self: not self.is_private
                                                                             or str(self).startswith(("203.", "198.", "192.0.2."))))
        out = cr.describe(["203.0.113.10", "10.0.0.1", "1.0.0.1", "203.0.113.10", "junk"])
        assert out["checked"] == 2 and [m["ip"] for m in out["matches"]] == ["203.0.113.10"]
        assert out["unmatched"] == ["1.0.0.1"] and out["status"] == "ready"
        lines = cr.format_lines(out)
        assert lines[0].startswith("- 203.0.113.10: AWS EC2 us-east-1 (203.0.113.0/26)")
        assert "not in AWS" in lines[1]


class TestRefreshAndDisk:
    def test_refresh_stores_and_keeps_old_entries_on_failure(self, tmp_path, monkeypatch):
        path = tmp_path / "cloud_ranges.json"
        monkeypatch.setenv("STEALTHOPS_CLOUD_RANGES", str(path))
        calls = {"n": 0}

        def ok():
            calls["n"] += 1
            return [("203.0.113.0/24", "us-east-1", "EC2")]

        def boom():
            raise RuntimeError("HTTP 503")
        monkeypatch.setattr(cr, "SOURCES", {"aws": ok, "gcp": boom})
        cr.reset()
        report = cr.refresh(force=True)
        assert report == {"aws": None, "gcp": "HTTP 503"}
        assert cr.lookup("203.0.113.1")["provider"] == "AWS"
        stored = json.loads(path.read_text(encoding="utf-8"))
        assert stored["sources"]["gcp"]["error"] == "HTTP 503"
        # AWS now fails: its previous entries stay usable
        monkeypatch.setattr(cr, "SOURCES", {"aws": boom, "gcp": boom})
        cr.refresh(force=True)
        assert cr.lookup("203.0.113.1")["provider"] == "AWS"
        # A new process loads the file without downloading
        cr.reset()
        assert cr._load_disk() is True and cr.lookup("203.0.113.1")["service"] == "EC2"
        cr.reset()
        cr.load_entries({})

    def test_unavailable_sources_reported(self, ranges, monkeypatch):
        cr._state["sources"]["gcp"] = {"fetched_at": 0, "entries": [], "error": "timeout"}
        monkeypatch.setattr(cr.ipaddress.IPv4Address, "is_global", property(lambda self: True))
        assert cr.describe(["203.0.113.10"])["sources_unavailable"] == ["Google Cloud"]


class TestAwsSignals:
    @pytest.mark.parametrize("host,service,region,resource", [
        ("dualstack.my-lb-123.us-east-1.elb.amazonaws.com", "Elastic Load Balancing", "us-east-1", "my-lb-123"),
        ("d111abcdef8.cloudfront.net", "CloudFront", None, "d111abcdef8"),
        ("files.example-bucket.s3-website-eu-west-1.amazonaws.com", "S3 website", "eu-west-1", "files.example-bucket"),
        ("example-bucket.s3.amazonaws.com", "S3", None, "example-bucket"),
        ("abc123.execute-api.ap-south-1.amazonaws.com", "API Gateway", "ap-south-1", "abc123"),
        ("main.d2abc.amplifyapp.com", "Amplify", None, "main.d2abc"),
        ("myenv.us-west-2.elasticbeanstalk.com", "Elastic Beanstalk", "us-west-2", "myenv"),
        ("login.auth.us-gov-west-1.amazoncognito.com", "Cognito hosted UI", "us-gov-west-1", "login"),
        ("abcdef.lambda-url.eu-central-1.on.aws", "Lambda function URL", "eu-central-1", "abcdef"),
        ("ec2-203-0-113-10.compute-1.amazonaws.com", "EC2 public hostname", "us-east-1", "ec2-203-0-113-10"),
    ])
    def test_service_patterns(self, host, service, region, resource):
        hit = ct.aws_service_for_host(host + ".")
        assert hit["service"] == service and hit.get("region") == region and hit["resource"] == resource

    def test_not_aws(self):
        assert ct.aws_service_for_host("relay.example.com") is None

    def test_signals(self):
        aws = ct.aws_signals(["shop.evil-target.example", "abc123.execute-api.us-east-1.amazonaws.com"],
                             ["inbound-smtp.eu-west-1.amazonaws.com"], "v=spf1 include:amazonses.com -all",
                             ["ns-12.awsdns-01.com.", "ns-900.awsdns-40.net"], ['"pmBGN/7MjnfhTKUZ06Enqq1PeGUaOkw8lGhcfwefcHU="'])
        assert aws["found"] and aws["ses_sending"] and aws["regions"] == ["eu-west-1", "us-east-1"]
        assert aws["ses_verification"] == ["pmBGN/7MjnfhTKUZ06Enqq1PeGUaOkw8lGhcfwefcHU="]
        assert aws["mail_receiving"]["region"] == "eu-west-1"
        assert aws["route53"] == ["ns-12.awsdns-01.com", "ns-900.awsdns-40.net"]
        assert ct.aws_signals([], [], "", [], []) == {"found": False}


class TestVerificationTokens:
    def test_known_generic_and_skipped(self):
        txt = ['"v=spf1 include:_spf.google.com ~all"', '"google-site-verification=AbC123_xyz-987"',
               '"facebook-domain-verification=abcdef1234567890"', '"MS=ms12345678"',
               '"ZOOM_verify_AbCdEf123456"', '"docusign=11111111-2222-3333-4444-555555555555"',
               '"acme-saas-verification=tok_9f8e7d6c"', '"some-random=value123456"',
               '"atlassian-domain-verification=Xy" "Z12345678"', '"MS=notatoken"']
        tokens = ct.verification_tokens(txt)
        services = [t["service"] for t in tokens]
        assert services == ["Google", "Meta", "Microsoft 365", "Zoom", "DocuSign", "acme-saas-verification",
                            "Atlassian"]
        assert tokens[0]["token"] == "AbC123_xyz-987"  # case kept
        assert tokens[-1]["record"] == "atlassian-domain-verification=XyZ12345678"  # split strings joined

    def test_build_and_format(self):
        raw = {"domain": "evil-target.example", "openid": {"found": False}, "realm": {},
               "amazonses_txt": ['"tokenvalue123="']}
        section = ct.build(raw, ['"apple-domain-verification=Ab12Cd34Ef"'], [{"host": "mx.relay.example.com"}],
                           cnames=["d111abcdef8.cloudfront.net"], ns=["ns1.relay.example.com"])
        assert section["aws"]["found"] and section["aws"]["services"][0]["service"] == "CloudFront"
        assert section["verification_tokens"][0]["service"] == "Apple"
        lines = ct.format_lines(section)
        assert any(line.startswith("AWS: ") for line in lines)
        assert "  SES Verification: tokenvalue123=" in lines
        assert "  Apple: apple-domain-verification=Ab12Cd34Ef" in lines
        empty = ct.build({"domain": "evil-target.example", "openid": {}, "realm": {}}, [], [])
        assert "AWS: no DNS signals" in ct.format_lines(empty)

    def test_probe_asks_amazonses(self, monkeypatch):
        asked = []

        def dns(name, rtype):
            asked.append((name, rtype))
            return ['"tok123456"'] if name.startswith("_amazonses.") else []
        monkeypatch.setattr(ct, "_openid", lambda d, p: {"found": False})
        monkeypatch.setattr(ct, "_realm", lambda d, p: {})
        raw = ct.probe("evil-target.example", None, dns)
        assert ("_amazonses.evil-target.example", "TXT") in asked
        assert raw["amazonses_txt"] == ['"tok123456"']


def test_noise_cdn_uses_ranges(ranges):
    from stealthops import noise
    assert noise.cdn_for_ip("203.0.113.200") == "AWS CloudFront (published ranges)"
    assert noise.cdn_for_ip("203.0.113.10") is None  # EC2 is a cloud host, not shared CDN space


def test_formatter_section(ranges):
    from stealthops.formatter import format_cli_report
    result = {"address": {"query": "203.0.113.10", "addresses": []}, "dns": {}, "mx": {"mx": []}, "whois": {},
              "network_whois": {}, "headers": {"skipped": True},
              "cloud_hosting": {"checked": 1, "matches": [cr.lookup("203.0.113.10")], "unmatched": [], "status": "ready"}}
    text = format_cli_report(result)
    assert "=== CLOUD HOSTING ===" in text and "AWS EC2 us-east-1 (203.0.113.0/26)" in text


AZURE_TAGS = {"changeNumber": 1, "cloud": "Public", "values": [
    {"name": "AzureCloud", "properties": {"region": "", "addressPrefixes": ["198.51.100.0/24"]}},
    {"name": "AzureCloud.eastus", "properties": {"region": "eastus", "addressPrefixes": ["198.51.100.0/24"]}},
    {"name": "Storage.EastUS", "properties": {"region": "eastus", "systemService": "AzureStorage",
                                               "addressPrefixes": ["198.51.100.128/25", "2001:db8:1::/48"]}},
    {"name": "AzureFrontDoor.Frontend", "properties": {"region": "", "addressPrefixes": ["192.0.2.0/24"]}},
]}


class TestAzure:
    def test_parse_and_labels(self, monkeypatch):
        rows = cr._parse_azure(AZURE_TAGS)
        assert ("198.51.100.128/25", "eastus", "Storage") in rows and ("192.0.2.0/24", "", "AzureFrontDoor.Frontend") in rows
        cr.reset()
        cr.load_entries({"azure": rows})
        storage = cr.lookup("198.51.100.200")
        assert storage["provider"] == "Azure" and storage["service"] == "Storage" and storage["region"] == "eastus"
        plain = cr.lookup("198.51.100.7")
        assert plain["provider"] == "Azure" and "service" not in plain and plain["region"] == "eastus"
        afd = cr.lookup("192.0.2.9")
        assert afd["cdn"] is True and afd["service"] == "AzureFrontDoor.Frontend"

    def test_candidates_newest_monday_first(self):
        import datetime
        dates = cr._azure_candidates(datetime.date(2026, 12, 19))   # a Saturday
        assert dates[:3] == ["20261214", "20261207", "20261130"] and len(dates) == len(set(dates))
        assert "20261218" in dates                                     # other weekdays are tried too

    def test_newest_url_found_by_head(self, netjail):  # noqa: ANN001
        from conftest import make_response
        netjail.responder = lambda m, url, kw: make_response(url, 200 if "20261207" in url else 404, "")
        import datetime
        real = cr._azure_candidates
        cr_dates = real(datetime.date(2026, 12, 19))
        try:
            cr._azure_candidates = lambda today=None: cr_dates
            assert cr._azure_newest_url().endswith("ServiceTags_Public_20261207.json")
        finally:
            cr._azure_candidates = real
        assert [c.method for c in netjail.calls][:2] == ["HEAD", "HEAD"]


class TestAsnFallback:
    def test_published_list_wins_and_asn_fallback(self):
        cr.reset()
        cr.load_entries({"gcp": [("198.51.100.0/25", "us-east1", "Google Cloud")],
                         "asn": [("198.51.100.0/24", "", "AS132203"), ("203.0.113.0/24", "", "AS14061")]})
        assert cr.lookup("198.51.100.10")["provider"] == "Google Cloud"            # published, more specific
        hit = cr.lookup("198.51.100.200")                                          # only the AS list
        assert hit["provider"] == "Tencent Cloud" and hit["basis"] == "asn" and hit["asn"] == 132203
        assert hit["kind"] == "cloud" and "leases" in hit["note"]
        label = cr.match_label(hit)
        assert "AS132203" in label and "[by AS number]" in label
        lines = cr.format_lines({"matches": [hit], "unmatched": []})
        assert any("weaker than a published list" in line for line in lines)

    def test_same_prefix_in_both_keeps_published(self):
        cr.reset()
        cr.load_entries({"aws": [("203.0.113.0/24", "us-east-1", "EC2")], "asn": [("203.0.113.0/24", "", "AS14061")]})
        assert cr.lookup("203.0.113.9")["provider"] == "AWS"

    def test_table_and_fetch(self, netjail):  # noqa: ANN001
        from conftest import make_response
        table = cr.cloud_asns()
        assert table[132203]["provider"] == "Tencent Cloud" and table[14061]["provider"] == "DigitalOcean"
        assert 16509 not in table and 15169 not in table and 8075 not in table   # published lists cover these
        netjail.responder = lambda m, url, kw: make_response(url, 200, {"data": {"prefixes": [
            {"prefix": "203.0.113.0/24"}, {"prefix": "2001:db8::/32"}]}})
        rows = cr._fetch_asn()
        assert ("203.0.113.0/24", "", "AS132203") in rows and len(rows) == 2 * len(table)
        assert all("sourceapp=stealthops" in c.url for c in netjail.calls)

    def test_fetch_fails_when_most_networks_fail(self, netjail):  # noqa: ANN001
        from conftest import make_response
        netjail.responder = lambda m, url, kw: make_response(url, 503, "down", content_type="text/plain")
        with pytest.raises(ValueError):
            cr._fetch_asn()


GEOLITE = {"data": {"located_resources": [{"resource": "203.0.113.0/24", "locations": [
    {"country": "US", "city": "Santa Clara", "resources": ["203.0.113.0/25"]},
    {"country": "DE", "city": "Frankfurt am Main", "resources": ["203.0.113.128/26"]},
    {"country": "SG", "city": "", "resources": ["203.0.113.192/26"]}]}]}}


class TestGeoliteRegion:
    def _engine(self, mode="stealth", up=True):  # noqa: ANN001, ANN202
        from conftest import FakeTor
        from stealthops.core_ops import QueryConfig, StealthQueryEngine
        return StealthQueryEngine(FakeTor(up=up), QueryConfig(route_mode=mode, block_non_tor=True))

    def test_region_per_sub_prefix_and_cached(self, netjail, isolated_env):  # noqa: ANN001
        from conftest import make_response
        netjail.responder = lambda m, url, kw: make_response(url, 200, GEOLITE)
        eng = self._engine()
        section = {"matches": [{"ip": "203.0.113.10", "prefix": "203.0.113.0/24", "basis": "asn", "provider": "X"},
                               {"ip": "203.0.113.150", "prefix": "203.0.113.0/24", "basis": "asn", "provider": "X"},
                               {"ip": "203.0.113.200", "prefix": "203.0.113.0/24", "basis": "published list"}]}
        eng.add_cloud_regions(section)
        m = section["matches"]
        assert m[0]["region"] == "US Santa Clara" and m[0]["region_basis"] == "geolite"
        assert m[1]["region"] == "DE Frankfurt am Main" and "region" not in m[2]   # published lists keep their own
        # Only this test's GeoLite calls: a range-list refresh thread left by another test may also land here.
        def geo_calls() -> list:
            return [c for c in netjail.calls if "maxmind-geo-lite" in c.url]
        assert "sourceapp=stealthops" in geo_calls()[0].url and geo_calls()[0].proxies is None  # stealth: direct
        before = len(geo_calls())
        assert eng.geolite_location("203.0.113.0/24", "203.0.113.200") == {"country": "SG", "city": None}
        assert len(geo_calls()) == before                                            # cached per prefix

    def test_strict_without_tor_sends_nothing(self, netjail, isolated_env):  # noqa: ANN001
        eng = self._engine(mode="strict", up=False)
        assert eng.geolite_location("198.51.100.0/24", "198.51.100.10") is None and not netjail.calls


class TestCdnAndPlatformKinds:
    def test_kinds_and_labels(self):
        cr.reset()
        cr.load_entries({"asn": [("198.51.100.0/24", "", "AS20940"), ("203.0.113.0/24", "", "AS2635"),
                                 ("192.0.2.0/24", "", "AS200350")]})
        akamai = cr.lookup("198.51.100.5")
        assert akamai["provider"] == "Akamai" and akamai["cdn"] is True and "shared_platform" not in akamai
        assert cr.match_label(akamai).endswith("[CDN] [by AS number]")
        wp = cr.lookup("203.0.113.5")
        assert wp["shared_platform"] is True and "cdn" not in wp and "unrelated" in wp["platform_note"]
        assert "[shared platform]" in cr.match_label(wp)
        lines = cr.format_lines({"matches": [wp], "unmatched": []})
        assert any("co-hosted names are not related" in line for line in lines)
        yc = cr.lookup("192.0.2.5")
        assert yc["provider"] == "Yandex Cloud" and yc["kind"] == "cloud" and "cdn" not in yc

    def test_noise_treats_cdn_and_platform_as_shared(self):
        from stealthops import noise
        cr.reset()
        cr.load_entries({"asn": [("198.51.100.0/24", "", "AS20940"), ("203.0.113.0/24", "", "AS2635"),
                                 ("192.0.2.0/24", "", "AS14061")]})
        assert noise.cdn_for_ip("198.51.100.5", None, None) == "Akamai (by AS number)"
        assert noise.cdn_for_ip("203.0.113.5", None, None) == \
            "Automattic (WordPress.com / VIP) (shared website platform, by AS number)"
        assert noise.cdn_for_ip("192.0.2.5", None, None) is None        # a rentable cloud is not shared edge

    def test_table_has_new_rows_only_once(self):
        import collections
        text = cr._resource("cloud_asns.csv").read_text(encoding="utf-8")
        asns = [line.split(",")[0] for line in text.splitlines() if line and not line.startswith("#")]
        assert [a for a, n in collections.Counter(asns).items() if n > 1] == []
        kinds = {v["kind"] for v in cr.cloud_asns().values()}
        assert kinds == {"cloud", "hosting", "vps", "cdn", "platform"}
