"""Shodan: fingerprint hashes, history, search, fingerprint search, favicon handling."""

from __future__ import annotations

import base64
import hashlib
import json

import pytest

from conftest import FakeTor, make_response
from helpers import _banner, assert_no_secrets, TARGET_DOMAIN, TARGET_IP
from stealthops import budget, evidence, fingerprints as fp
from stealthops.service import StealthService


class TestHashes:
    def test_mmh3_vectors(self) -> None:
        assert fp.mmh3_32("foo") == -156908512 and fp.mmh3_32("hello") == 613153351 and fp.mmh3_32("") == 0

    def test_favicon_uses_wrapped_base64(self) -> None:
        icon = bytes(range(256)) * 3  # > 57 bytes: base64 is wrapped every 76 chars
        assert fp.favicon_hash(icon) == fp.mmh3_32(base64.encodebytes(icon))
        assert b"\n" in base64.encodebytes(icon)

    def test_page_fingerprints(self) -> None:
        body = b"<html><head><title>Sign in</title></head><body>x</body></html>"
        out = fp.page_fingerprints(body)
        assert out["title"] == "Sign in" and out["title_hash"] == fp.mmh3_32("Sign in") and out["html_hash"] == fp.mmh3_32(body)

    @pytest.mark.parametrize("kind,value,query", [("favicon", -123, "http.favicon.hash:-123"),
                                                  ("cert_sha256", "AB:" * 31 + "AB", "ssl.cert.fingerprint:" + "ab" * 32)])
    def test_queries(self, kind, value, query) -> None:  # noqa: ANN001
        assert fp.shodan_query(kind, value) == query

    @pytest.mark.parametrize("kind,value", [("favicon", "abc"), ("jarm", "xyz"), ("nope", 1), ("title_hash", "1 OR 2")])
    def test_bad_queries(self, kind, value) -> None:  # noqa: ANN001
        with pytest.raises(ValueError):
            fp.shodan_query(kind, value)


class TestHistory:
    def test_spans_and_pivots(self, netjail, svc_keyed) -> None:  # noqa: ANN001
        data = [_banner(ts="2026-09-01T00:00:00"), _banner(ts="2026-10-01T00:00:00"),
                _banner(ts="2026-11-01T00:00:00", title="Login", title_hash=444), _banner(port=22, ts="2026-10-05T00:00:00")]
        data[3].pop("http"); data[3].pop("ssl")
        netjail.responder = lambda m, url, kw: make_response(url, 200, {"data": data, "hostnames": [f"x.{TARGET_DOMAIN}"]})
        out = svc_keyed.shodan_history(TARGET_IP)
        assert "history=true" in netjail.calls[0].url
        d = out["results"]["shodan"]["data"]
        spans = d["ports"]["443/tcp"]
        assert len(spans) == 2 and spans[0]["observations"] == 2 and spans[0]["first_seen"] == "2026-09-01T00:00:00"
        assert spans[0]["last_seen"] == "2026-10-01T00:00:00" and spans[1]["title"] == "Login"
        queries = [q["query"] for q in d["pivot_queries"]]
        assert "http.title_hash:222" in queries and "http.title_hash:444" in queries and "http.favicon.hash:333" in queries
        assert any(q.startswith("ssl.jarm:") for q in queries)
        assert (("domain", f"panel.{TARGET_DOMAIN}") in {(e["type"], e["value"]) for e in out["entities"]})
        assert budget.usage("shodan_search")["month"] == 0  # history spends no search credits
        assert_no_secrets(json.dumps(out))

    def test_unknown_ip_and_private_ip(self, netjail, svc_keyed) -> None:  # noqa: ANN001
        netjail.responder = lambda m, url, kw: make_response(url, 404, {"error": "No information available for that IP."})
        out = svc_keyed.shodan_history(TARGET_IP)
        assert any("no data" in w for w in out["warnings"]) and not out.get("error")
        assert "not a public IP" in svc_keyed.shodan_history("10.1.2.3")["error"]

    def test_key_not_leaked_on_transport_error(self, netjail, svc_keyed) -> None:  # noqa: ANN001
        import requests
        netjail.responder = lambda m, url, kw: requests.ConnectionError(f"failed: {url}")
        out = svc_keyed.shodan_history(TARGET_IP)
        assert_no_secrets(json.dumps(out)) and "ConnectionError" in out["results"]["shodan"]["error"]


class TestSearch:
    def _responder(self, total=150, matches=None):  # noqa: ANN001
        def responder(m, url, kw):  # noqa: ANN001
            if "/shodan/host/count" in url:
                return make_response(url, 200, {"total": total, "facets": {"country": [{"value": "NL", "count": 3}]}})
            if "/shodan/host/search" in url:
                return make_response(url, 200, {"total": total, "matches": matches if matches is not None else [_banner()]})
            if "/api-info" in url:
                return make_response(url, 200, {"plan": "dev", "query_credits": 99})
            return make_response(url, 404, {})
        return responder

    def test_search_spends_one_credit_and_reports(self, netjail, svc_keyed) -> None:  # noqa: ANN001
        netjail.responder = self._responder()
        out = svc_keyed.shodan_search("http.title_hash:222")
        assert out["total"] == 150 and out["credit_cost"] == 1 and out["next_page"] == 2 and out["distinct_ips"] == 1
        assert budget.usage("shodan_search")["month"] == 1
        assert out["quota"]["shodan_account"]["query_credits_left"] == 99
        assert ("ip", TARGET_IP) in {(e["type"], e["value"]) for e in out["entities"]}
        assert out["results"]["shodan"]["data"]["matches"][0]["jarm"].startswith("2ad")
        again = svc_keyed.shodan_search("http.title_hash:222")  # cached page: free
        assert again["credit_cost"] == 0 and budget.usage("shodan_search")["month"] == 1

    def test_count_only_and_zero_total_are_free(self, netjail, svc_keyed) -> None:  # noqa: ANN001
        netjail.responder = self._responder()
        out = svc_keyed.shodan_search('http.title:"Panel"', count_only=True, facets="country:3")
        assert out["credit_cost"] == 0 and out["facets"]["country"][0]["value"] == "NL"
        assert not any("/host/search" in c.url for c in netjail.calls)
        netjail.responder = self._responder(total=0)
        empty = svc_keyed.shodan_search("http.title_hash:1")
        assert empty["credit_cost"] == 0 and not any("/host/search" in c.url for c in netjail.calls)
        assert budget.usage("shodan_search")["month"] == 0

    def test_count_only_mirrored_under_results(self, netjail, svc_keyed) -> None:  # noqa: ANN001
        netjail.responder = self._responder()
        out = svc_keyed.shodan_search('http.title:"Panel"', count_only=True, facets="country:3")
        data = out["results"]["shodan"]["data"]
        assert data["count_only"] is True and data["total"] == out["total"]
        assert data["facets"]["country"][0]["value"] == "NL" and out["results"]["shodan"]["ok"] is True
        netjail.responder = self._responder(total=0)
        empty = svc_keyed.shodan_search("http.title_hash:1")
        assert empty["results"]["shodan"]["data"]["count_only"] is True and empty["results"]["shodan"]["data"]["total"] == 0

    def test_budget_exhausted_spends_nothing(self, netjail, svc_keyed, monkeypatch) -> None:  # noqa: ANN001
        monkeypatch.setenv("STEALTHOPS_BUDGET_SHODAN_SEARCH", "month=1")
        budget.record("shodan_search")
        netjail.responder = self._responder()
        out = svc_keyed.shodan_search("http.title_hash:222")
        assert out["error"] == "budget_exhausted" and any("STEALTHOPS_BUDGET_SHODAN_SEARCH" in w for w in out["warnings"])
        assert not any("/host/search" in c.url for c in netjail.calls)

    def test_html_hash_caveat(self, netjail, svc_keyed) -> None:  # noqa: ANN001
        netjail.responder = self._responder(total=0)
        assert any("per-install" in w for w in svc_keyed.shodan_search("http.html_hash:111")["warnings"])

    def test_no_key(self, netjail, isolated_env) -> None:  # noqa: ANN001
        s = StealthService(tor_engine=FakeTor(up=True), load_keystore=False, allow_active=True)
        assert s.shodan_search("port:443")["error"] == "missing_api_key" and netjail.calls == []


class TestFingerprintSearch:
    def test_favicon_from_evidence(self, netjail, svc_keyed) -> None:  # noqa: ANN001
        icon = b"\x00\x00\x01\x00fake-icon-bytes" * 10
        sha = hashlib.sha256(icon).hexdigest()
        evidence.save("asset_hash", f"https://{TARGET_DOMAIN}/favicon.ico", icon, sha, False, {})
        netjail.responder = lambda m, url, kw: make_response(url, 200, {"total": 0})
        out = svc_keyed.fingerprint_search("favicon", evidence_sha256=sha)
        want = fp.favicon_hash(icon)
        assert out["tool"] == "fingerprint_search" and out["target"] == f"http.favicon.hash:{want}"
        assert out["fingerprint"] == {"kind": "favicon", "value": want, "from_evidence": sha}

    def test_title_from_saved_page(self, netjail, svc_keyed) -> None:  # noqa: ANN001
        page = b"<html><title>Admin Login</title></html>"
        sha = hashlib.sha256(page).hexdigest()
        evidence.save("active_fetch", f"https://{TARGET_DOMAIN}/", page, sha, False, {})
        netjail.responder = lambda m, url, kw: make_response(url, 200, {"total": 0})
        out = svc_keyed.fingerprint_search("title_hash", evidence_sha256=sha, count_only=True)
        assert out["fingerprint"]["title"] == "Admin Login" and out["target"] == f"http.title_hash:{fp.mmh3_32('Admin Login')}"

    def test_errors(self, netjail, svc_keyed) -> None:  # noqa: ANN001
        assert "kind must be" in svc_keyed.fingerprint_search("md5", "x")["error"]
        assert "evidence store" in svc_keyed.fingerprint_search("favicon", evidence_sha256="0" * 64)["error"]
        assert "can't be computed" in svc_keyed.fingerprint_search("jarm", evidence_sha256="0" * 64)["error"]
        assert "32-bit" in svc_keyed.fingerprint_search("favicon", "not-a-number")["error"]
        assert netjail.calls == []


class TestActiveFingerprints:
    def test_active_fetch_and_asset_hash_add_hashes(self, netjail, svc_keyed, monkeypatch) -> None:  # noqa: ANN001
        page = b"<html><title>Kit</title><body>x</body></html>"
        resp = make_response(f"https://{TARGET_DOMAIN}/", 200, page, content_type="text/html")
        monkeypatch.setattr(svc_keyed, "_tor_fetch", lambda url, cap, **kw: {
            "response": resp, "body": page, "sha256": hashlib.sha256(page).hexdigest(), "size": len(page), "truncated": False})
        data = svc_keyed.active_fetch(f"https://{TARGET_DOMAIN}/", save_evidence=False)["results"]["fetch"]["data"]
        assert data["fingerprints"]["title_hash"] == fp.mmh3_32("Kit")
        assert data["fingerprints"]["shodan_queries"][0] == f"http.title_hash:{fp.mmh3_32('Kit')}"
        icon = b"\x00\x00\x01\x00" + b"ICONDATA" * 20  # ICO magic: only real images get a favicon hash
        resp2 = make_response(f"https://{TARGET_DOMAIN}/favicon.ico", 200, icon, content_type="image/x-icon")
        monkeypatch.setattr(svc_keyed, "_tor_fetch", lambda url, cap, **kw: {
            "response": resp2, "body": icon, "sha256": hashlib.sha256(icon).hexdigest(), "size": len(icon), "truncated": False})
        data2 = svc_keyed.asset_hash(f"https://{TARGET_DOMAIN}/favicon.ico")["results"]["asset"]["data"]
        assert data2["favicon_hash"] == fp.favicon_hash(icon) and data2["shodan_query"].startswith("http.favicon.hash:")


class TestFavicon:
    @pytest.mark.parametrize("data,ok", [
        (b"\x00\x00\x01\x00icon", True), (b"\x89PNG\r\n\x1a\nxx", True), (b"GIF89a..", True),
        (b"RIFF\x00\x00\x00\x00WEBPVP8", True), (b"<svg xmlns='http://www.w3.org/2000/svg'/>", True),
        (b"<html><title>404 Not Found</title></html>", False), (b"", False), (b"{\"error\":1}", False),
    ])
    def test_is_image(self, data, ok) -> None:  # noqa: ANN001
        assert fp.is_image(data) is ok

    def test_evidence_error_page_refused(self, netjail, svc_keyed) -> None:  # noqa: ANN001
        page = b"<html><title>404 Not Found</title></html>"
        sha = hashlib.sha256(page).hexdigest()
        evidence.save("asset_hash", f"https://{TARGET_DOMAIN}/favicon.ico", page, sha, False, {})
        out = svc_keyed.fingerprint_search("favicon", evidence_sha256=sha)
        assert "not an image" in out["error"] and netjail.calls == []


class TestShodanHistory:
    def test_whitespace_error_pages_and_strength(self, netjail, svc_keyed) -> None:  # noqa: ANN001
        a = _banner(port=22, ts="2026-09-01T00:00:00")
        b = _banner(port=22, ts="2026-10-01T00:00:00")
        for x, v in ((a, "8.9p1"), (b, "8.9p1\r\n")):
            x.pop("http"); x.pop("ssl"); x["product"] = "OpenSSH"; x["version"] = v
        err = _banner(ts="2026-10-02T00:00:00", title="404 Not Found", title_hash=555, html_hash=666)
        err["http"]["status"] = 404
        ok = _banner(ts="2026-10-03T00:00:00", title="Panel", title_hash=777, html_hash=888)
        netjail.responder = lambda m, url, kw: make_response(url, 200, {"data": [a, b, err, ok]})
        d = svc_keyed.shodan_history(TARGET_IP)["results"]["shodan"]["data"]
        assert len(d["ports"]["22/tcp"]) == 1
        qs = {q["query"]: q for q in d["pivot_queries"]}
        assert "http.title_hash:555" not in qs and "http.html:666" not in json.dumps(qs)
        assert qs["http.title_hash:777"]["strength"].startswith("weak: generic title")
        assert d["pivot_queries"][0]["strength"].startswith("strong")

    def test_generic_title_search_warns(self, netjail, svc_keyed) -> None:  # noqa: ANN001
        netjail.responder = lambda m, url, kw: make_response(url, 200, {"total": 0})
        out = svc_keyed.shodan_search(f"http.title_hash:{fp.mmh3_32('Welcome to nginx!')}", count_only=True)
        assert any("generic title" in w for w in out["warnings"])


class TestDomainOverview:
    CDN_IP, ORIGIN_IP, CERT_IP, EDGE_IP = "198.51.100.20", TARGET_IP, "198.51.100.9", "198.51.100.30"

    def _matches(self) -> list[dict]:
        cdn = _banner(ip=self.CDN_IP, title="Home")
        cdn.update(org="Akamai Technologies", asn="AS20940", hostnames=[f"www.{TARGET_DOMAIN}"])
        ssh = _banner(port=22)
        ssh.pop("http"); ssh.pop("ssl"); ssh.update(product="OpenSSH", version="9.6")
        ftp = _banner(port=21)
        ftp.pop("http"); ftp.pop("ssl"); ftp.pop("product"); ftp["data"] = "220 FTP ready\r\n230 ok"
        edge = _banner(ip=self.EDGE_IP, title="Invalid URL")
        edge["product"] = "AkamaiGHost"; edge["org"] = "Some Mobile ISP"; edge["asn"] = "AS64501"
        origin = _banner()
        origin["vulns"] = {"CVE-2024-0001": {}, "CVE-2023-0002": {}}
        return [cdn, origin, ssh, ftp, edge]

    def _responder(self, m, url, kw):  # noqa: ANN001
        if "ssl.cert.subject.cn" in url:
            return make_response(url, 200, {"total": 2, "facets": {"ip": [
                {"value": self.ORIGIN_IP, "count": 1}, {"value": self.CERT_IP, "count": 1}]}})
        facets = {"port": [{"value": 443, "count": 2}], "org": [{"value": "Example Hosting", "count": 2}],
                  "country": [{"value": "NL", "count": 3}], "ip": [{"value": self.ORIGIN_IP, "count": 2}]}
        if "/shodan/host/search" in url:
            return make_response(url, 200, {"total": 150, "matches": self._matches(), "facets": facets})
        return make_response(url, 200, {"total": 150, "facets": facets})

    def test_domain_search_summarizes_hosts(self, netjail, svc_keyed) -> None:  # noqa: ANN001
        netjail.responder = self._responder
        out = svc_keyed.lookup(TARGET_DOMAIN, ["shodan"])
        searches = [c.url for c in netjail.calls if "/shodan/host/search" in c.url]
        assert len(searches) == 1 and "hostname%3A" in searches[0]  # one credit, cert CN stays a free count
        d = out["results"]["shodan"]["data"]
        assert d["hostname_matches"] == 150 and d["unique_hosts"] == 3 and d["non_cdn_hosts"] == 1
        hosts = d["shodan_hosts"]
        assert hosts[0]["ip"] == self.ORIGIN_IP and hosts[0]["ports"] == [21, 22, 443]  # origin first
        assert hosts[0]["vulns"] == ["CVE-2023-0002", "CVE-2024-0001"] and d["vulnerable_hosts"] == 1
        assert {h["ip"] for h in hosts[1:]} == {self.CDN_IP, self.EDGE_IP} and all("Akamai" in h["cdn"] for h in hosts[1:])
        assert d["notable_services"] == [f"{self.ORIGIN_IP}:22/tcp OpenSSH 9.6", f"{self.ORIGIN_IP}:21/tcp 220 FTP ready"]
        assert f"www.{TARGET_DOMAIN}" in d["subdomains"] and f"panel.{TARGET_DOMAIN}" in d["subdomains"]
        assert [h["ip"] for h in d["cert_hosts"]] == [self.CERT_IP]
        assert any("page=2" in q for q in d["pivot_queries"])
        ents = {(e["type"], e["value"]) for e in out["entities"]}
        assert ("ip", self.CERT_IP) in ents and ("domain", f"www.{TARGET_DOMAIN}") in ents
        assert budget.usage("shodan_search")["month"] == 1
        assert_no_secrets(json.dumps(out))

    def test_report_renders(self, netjail, svc_keyed) -> None:  # noqa: ANN001
        from stealthops.formatter import format_enrichment_report
        from stealthops.enrichment.providers import shodan
        netjail.responder = self._responder
        payload = shodan.run(TARGET_DOMAIN, "k")
        text = format_enrichment_report({"target": TARGET_DOMAIN, "providers": {"shodan": payload}})
        assert "CDN" in text and "2: CVE-" in text and "Non-web services" in text
        assert self.ORIGIN_IP in format_enrichment_report({"target": TARGET_DOMAIN, "providers": {"shodan": payload}},
                                                          full=True)

    def test_budget_spent_falls_back_to_count(self, netjail, svc_keyed, monkeypatch) -> None:  # noqa: ANN001
        monkeypatch.setenv("STEALTHOPS_BUDGET_SHODAN_SEARCH", "month=0")
        netjail.responder = self._responder
        d = svc_keyed.lookup(TARGET_DOMAIN, ["shodan"])["results"]["shodan"]["data"]
        assert not any("/shodan/host/search" in c.url for c in netjail.calls)
        assert "budget exhausted" in d["search_skipped"] and d["shodan_hosts"] == [{"ip": self.ORIGIN_IP, "banners": 2}]

    def test_one_query_failing_is_partial(self, netjail, svc_keyed) -> None:  # noqa: ANN001
        def responder(m, url, kw):  # noqa: ANN001
            if "ssl.cert.subject.cn" in url:
                return make_response(url, 500, {"error": "boom"})
            return self._responder(m, url, kw)
        netjail.responder = responder
        entry = svc_keyed.lookup(TARGET_DOMAIN, ["shodan"])["results"]["shodan"]
        assert entry["ok"] is True and entry["data"]["unique_hosts"] == 3
        assert "cert_cn_search_error" in entry["partial_errors"]
