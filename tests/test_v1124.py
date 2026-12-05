"""v1.1.24: AbuseIPDB report comments, tracker/contact extraction, urlscan_search."""

from __future__ import annotations

import pytest

from conftest import FakeTor, make_response
from test_safety_phase1 import FAKE_KEYS, TARGET_DOMAIN, TARGET_IP, assert_no_secrets

import entities as ent
import extract
from service import StealthService


@pytest.fixture
def svc(isolated_env):  # noqa: ANN001
    return StealthService(tor_engine=FakeTor(up=True), load_keystore=False)


@pytest.fixture
def keyed(monkeypatch, isolated_env):  # noqa: ANN001
    for name, value in FAKE_KEYS.items():
        monkeypatch.setenv(name, value)


ABUSE_BODY = {"data": {
    "ipAddress": TARGET_IP, "abuseConfidenceScore": 100, "totalReports": 4, "numDistinctUsers": 3,
    "hostnames": ["scanner.bad.example"], "isTor": False,
    "reports": [
        {"reportedAt": "2026-11-01T00:00:00+00:00", "categories": [18, 22], "reporterCountryCode": "DE",
         "comment": "SSH brute force, user root"},
        {"reportedAt": "2026-12-01T00:00:00+00:00", "categories": [21], "reporterCountryCode": "US",
         "comment": "GET /wp-login.php payload from hxxp://drop[.]bad.example/x.sh  149.112.112.11"},
        {"reportedAt": "2026-11-15T00:00:00+00:00", "categories": [18, 22], "reporterCountryCode": "DE",
         "comment": "SSH brute force, user root"},
        {"reportedAt": "2026-10-01T00:00:00+00:00", "categories": [14], "reporterCountryCode": "FR", "comment": ""},
    ]}}


class TestAbuseIPDB:
    def test_reports_digested(self, netjail) -> None:  # noqa: ANN001
        from enrichment.providers import abuseipdb
        netjail.responder = lambda m, url, kw: make_response(url, 200, ABUSE_BODY)
        out = abuseipdb.run(TARGET_IP, "k")
        assert out["reports_returned"] == 4 and out["reports"][0]["reported_at"].startswith("2026-12-01")
        assert out["category_counts"] == {"Brute-Force": 2, "SSH": 2, "Port Scan": 1, "Web App Attack": 1}
        assert out["distinct_reporters"] == 3 and out["hostnames"] == ["scanner.bad.example"]
        ssh = next(c for c in out["report_comments"] if c["comment"].startswith("SSH"))
        assert ssh["times_reported"] == 2 and ssh["first_reported_at"].startswith("2026-11-01")
        assert len(out["report_comments"]) == 2  # empty comment skipped, duplicate merged
        assert "top=" in abuseipdb.summary(out)

    def test_comment_indicators_become_entities(self, netjail) -> None:  # noqa: ANN001
        from enrichment.providers import abuseipdb
        netjail.responder = lambda m, url, kw: make_response(url, 200, ABUSE_BODY)
        found = ent.extract("abuseipdb", abuseipdb.run(TARGET_IP, "k"), exclude=[TARGET_IP])
        values = {(e["type"], e["value"]) for e in found}
        assert ("url", "http://drop.bad.example/x.sh") in values
        assert ("ip", "149.112.112.11") in values
        assert ("domain", "scanner.bad.example") in values

    def test_console_shows_comments(self, netjail) -> None:  # noqa: ANN001
        from enrichment.providers import abuseipdb
        from formatter import format_enrichment_report
        netjail.responder = lambda m, url, kw: make_response(url, 200, ABUSE_BODY)
        payload = abuseipdb.run(TARGET_IP, "k")
        text = format_enrichment_report({"target": TARGET_IP, "providers": {"abuseipdb": payload}})
        assert "SSH brute force" in text and "Brute-Force x2" in text

    def test_bulk_column(self) -> None:
        from bulk import TRIAGE_COLUMNS, flatten_result
        assert "AbuseIPDB Categories" in TRIAGE_COLUMNS
        row = flatten_result(TARGET_IP, {"enrichment": {"providers": {"abuseipdb": {
            "abuse_confidence_score": 90, "risk_level": "high", "category_counts": {"SSH": 3}}}}})
        assert row["AbuseIPDB Categories"] == "SSH x3"


class TestExtraction:
    PAGE = """<script src="https://www.googletagmanager.com/gtag/js?id=G-AB12CD34EF"></script>
    <script>gtag('config','G-AB12CD34EF'); fbq('init', '123456789012345');</script>
    <!-- GTM-5XYZ12 --> <ins data-ad-client="ca-pub-1234567890123456"></ins> UA-12345678-1
    <a href="https://t.me/shopowner">tg</a> <a href="https://t.me/share/url?u=x">share</a>
    https://discord.gg/abcDEF https://wa.me/15551234567 https://github.com/features
    https://github.com/badguy/kit mailto:sales@evil-shop.example logo@2x.png user@example.com"""

    def test_trackers(self) -> None:
        got = {(t["kind"], t["value"]) for t in extract.find_trackers(self.PAGE)}
        assert got >= {("google_analytics_ga4", "G-AB12CD34EF"), ("google_tag_manager", "GTM-5XYZ12"),
                       ("google_adsense", "ca-pub-1234567890123456"), ("facebook_pixel", "123456789012345"),
                       ("google_analytics_ua", "UA-12345678-1")}

    def test_contacts(self) -> None:
        got = {c["value"] for c in extract.find_contacts(self.PAGE)}
        assert {"t.me/shopowner", "discord.gg/abcDEF", "wa.me/15551234567", "github.com/badguy/kit",
                "sales@evil-shop.example"} <= got
        assert not any(v in got for v in ("t.me/share", "github.com/features", "user@example.com", "logo@2x.png"))

    def test_indicators_public_only_and_refanged(self) -> None:
        got = extract.find_indicators("from 10.0.0.1 and 149.112.112.112 via hxxps://bad[.]example/a")
        assert got["ips"] == ["149.112.112.112"] and got["urls"] == ["https://bad.example/a"]

    def test_active_fetch_reports_trackers(self, netjail, svc, monkeypatch) -> None:  # noqa: ANN001
        body = self.PAGE.encode()
        resp = make_response(f"https://{TARGET_DOMAIN}/", 200, body, content_type="text/html")
        monkeypatch.setattr(svc, "_tor_fetch", lambda url, cap: {
            "response": resp, "body": body, "sha256": "0" * 64, "size": len(body), "truncated": False})
        out = svc.active_fetch(f"https://{TARGET_DOMAIN}/")
        data = out["results"]["fetch"]["data"]
        assert any(t["value"] == "G-AB12CD34EF" for t in data["trackers"])
        types = {(e["type"], e["value"]) for e in out["entities"]}
        assert ("tracker", "G-AB12CD34EF") in types and ("contact", "t.me/shopowner") in types


SEARCH_BODY = {"total": 3, "has_more": True, "results": [
    {"_id": "uuid-1", "sort": [1700000000000, "uuid-1"],
     "task": {"time": "2026-12-01T00:00:00Z", "url": f"https://{TARGET_DOMAIN}/"},
     "page": {"url": f"https://{TARGET_DOMAIN}/login", "domain": TARGET_DOMAIN, "ip": TARGET_IP,
              "asn": "AS64500", "title": "Sign in", "status": "200"}},
]}


class TestUrlscanSearch:
    def test_search_and_cursor(self, netjail, svc, keyed) -> None:  # noqa: ANN001
        netjail.responder = lambda m, url, kw: make_response(url, 200, SEARCH_BODY)
        out = svc.urlscan_search(f"domain:{TARGET_DOMAIN}", limit=10)
        assert "error" not in out
        data = out["results"]["urlscan"]["data"]
        assert data["scans"][0]["title"] == "Sign in"
        assert out["next_cursor"] == "1700000000000,uuid-1"
        assert ("ip", TARGET_IP) in {(e["type"], e["value"]) for e in out["entities"]}
        # only urlscan's search API was contacted, never the target, never a submission
        assert {c.host for c in netjail.calls} == {"urlscan.io"}
        assert all("/search/" in c.url and c.method == "GET" for c in netjail.calls)
        assert_no_secrets(str(out))
        netjail.calls.clear()
        svc.urlscan_search(f"domain:{TARGET_DOMAIN}", limit=10, cursor="1700000000000,uuid-1")
        assert "search_after=1700000000000" in netjail.calls[0].url

    def test_cached(self, netjail, svc, keyed) -> None:  # noqa: ANN001
        netjail.responder = lambda m, url, kw: make_response(url, 200, SEARCH_BODY)
        svc.urlscan_search("page.title:x")
        n = len(netjail.calls)
        assert svc.urlscan_search("page.title:x")["results"]["urlscan"]["cached_at"]
        assert len(netjail.calls) == n

    def test_missing_key(self, netjail, svc) -> None:  # noqa: ANN001
        out = svc.urlscan_search("domain:x.example")
        assert out["error"] == "missing_api_key" and netjail.calls == []
