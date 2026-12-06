"""v1.1.32: Shodan search / history, fingerprint hashes."""

from __future__ import annotations

import base64
import hashlib
import json

import pytest

import budget
import evidence
import fingerprints as fp
from conftest import FakeTor, make_response
from service import StealthService
from test_safety_phase1 import FAKE_KEYS, TARGET_DOMAIN, TARGET_IP, assert_no_secrets


@pytest.fixture
def svc(isolated_env, monkeypatch):  # noqa: ANN001
    for k, v in FAKE_KEYS.items():
        monkeypatch.setenv(k, v)
    budget._reset_for_tests()
    return StealthService(tor_engine=FakeTor(up=True), load_keystore=False)


def _banner(ip=TARGET_IP, port=443, ts="2026-11-01T00:00:00.000000", title="Panel", html_hash=111, title_hash=222,
            fav=333, jarm="2ad2ad0002ad2ad0002ad2ad2ad2ad" + "e" * 32, server="nginx"):  # noqa: ANN001
    return {"ip_str": ip, "port": port, "transport": "tcp", "timestamp": ts, "hostnames": [f"panel.{TARGET_DOMAIN}"],
            "domains": [TARGET_DOMAIN], "org": "Example Hosting", "asn": "AS64500", "location": {"country_code": "NL"},
            "product": "nginx", "http": {"title": title, "status": 200, "server": server, "html_hash": html_hash,
                                         "title_hash": title_hash, "headers_hash": 9, "favicon": {"hash": fav}},
            "ssl": {"jarm": jarm, "cert": {"fingerprint": {"sha256": "ab" * 32}, "subject": {"CN": f"panel.{TARGET_DOMAIN}"}}}}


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
    def test_spans_and_pivots(self, netjail, svc) -> None:  # noqa: ANN001
        data = [_banner(ts="2026-09-01T00:00:00"), _banner(ts="2026-10-01T00:00:00"),
                _banner(ts="2026-11-01T00:00:00", title="Login", title_hash=444), _banner(port=22, ts="2026-10-05T00:00:00")]
        data[3].pop("http"); data[3].pop("ssl")
        netjail.responder = lambda m, url, kw: make_response(url, 200, {"data": data, "hostnames": [f"x.{TARGET_DOMAIN}"]})
        out = svc.shodan_history(TARGET_IP)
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

    def test_unknown_ip_and_private_ip(self, netjail, svc) -> None:  # noqa: ANN001
        netjail.responder = lambda m, url, kw: make_response(url, 404, {"error": "No information available for that IP."})
        out = svc.shodan_history(TARGET_IP)
        assert any("no data" in w for w in out["warnings"]) and not out.get("error")
        assert "not a public IP" in svc.shodan_history("10.1.2.3")["error"]

    def test_key_not_leaked_on_transport_error(self, netjail, svc) -> None:  # noqa: ANN001
        import requests
        netjail.responder = lambda m, url, kw: requests.ConnectionError(f"failed: {url}")
        out = svc.shodan_history(TARGET_IP)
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

    def test_search_spends_one_credit_and_reports(self, netjail, svc) -> None:  # noqa: ANN001
        netjail.responder = self._responder()
        out = svc.shodan_search("http.title_hash:222")
        assert out["total"] == 150 and out["credit_cost"] == 1 and out["next_page"] == 2 and out["distinct_ips"] == 1
        assert budget.usage("shodan_search")["month"] == 1
        assert out["quota"]["shodan_account"]["query_credits_left"] == 99
        assert ("ip", TARGET_IP) in {(e["type"], e["value"]) for e in out["entities"]}
        assert out["results"]["shodan"]["data"]["matches"][0]["jarm"].startswith("2ad")
        again = svc.shodan_search("http.title_hash:222")  # cached page: free
        assert again["credit_cost"] == 0 and budget.usage("shodan_search")["month"] == 1

    def test_count_only_and_zero_total_are_free(self, netjail, svc) -> None:  # noqa: ANN001
        netjail.responder = self._responder()
        out = svc.shodan_search('http.title:"Panel"', count_only=True, facets="country:3")
        assert out["credit_cost"] == 0 and out["facets"]["country"][0]["value"] == "NL"
        assert not any("/host/search" in c.url for c in netjail.calls)
        netjail.responder = self._responder(total=0)
        empty = svc.shodan_search("http.title_hash:1")
        assert empty["credit_cost"] == 0 and not any("/host/search" in c.url for c in netjail.calls)
        assert budget.usage("shodan_search")["month"] == 0

    def test_budget_exhausted_spends_nothing(self, netjail, svc, monkeypatch) -> None:  # noqa: ANN001
        monkeypatch.setenv("STEALTHOPS_BUDGET_SHODAN_SEARCH", "month=1")
        budget.record("shodan_search")
        netjail.responder = self._responder()
        out = svc.shodan_search("http.title_hash:222")
        assert out["error"] == "budget_exhausted" and any("STEALTHOPS_BUDGET_SHODAN_SEARCH" in w for w in out["warnings"])
        assert not any("/host/search" in c.url for c in netjail.calls)

    def test_html_hash_caveat(self, netjail, svc) -> None:  # noqa: ANN001
        netjail.responder = self._responder(total=0)
        assert any("per-install" in w for w in svc.shodan_search("http.html_hash:111")["warnings"])

    def test_no_key(self, netjail, isolated_env) -> None:  # noqa: ANN001
        s = StealthService(tor_engine=FakeTor(up=True), load_keystore=False)
        assert s.shodan_search("port:443")["error"] == "missing_api_key" and netjail.calls == []


class TestFingerprintSearch:
    def test_favicon_from_evidence(self, netjail, svc) -> None:  # noqa: ANN001
        icon = b"\x00\x00\x01\x00fake-icon-bytes" * 10
        sha = hashlib.sha256(icon).hexdigest()
        evidence.save("asset_hash", f"https://{TARGET_DOMAIN}/favicon.ico", icon, sha, False, {})
        netjail.responder = lambda m, url, kw: make_response(url, 200, {"total": 0})
        out = svc.fingerprint_search("favicon", evidence_sha256=sha)
        want = fp.favicon_hash(icon)
        assert out["tool"] == "fingerprint_search" and out["target"] == f"http.favicon.hash:{want}"
        assert out["fingerprint"] == {"kind": "favicon", "value": want, "from_evidence": sha}

    def test_title_from_saved_page(self, netjail, svc) -> None:  # noqa: ANN001
        page = b"<html><title>Admin Login</title></html>"
        sha = hashlib.sha256(page).hexdigest()
        evidence.save("active_fetch", f"https://{TARGET_DOMAIN}/", page, sha, False, {})
        netjail.responder = lambda m, url, kw: make_response(url, 200, {"total": 0})
        out = svc.fingerprint_search("title_hash", evidence_sha256=sha, count_only=True)
        assert out["fingerprint"]["title"] == "Admin Login" and out["target"] == f"http.title_hash:{fp.mmh3_32('Admin Login')}"

    def test_errors(self, netjail, svc) -> None:  # noqa: ANN001
        assert "kind must be" in svc.fingerprint_search("md5", "x")["error"]
        assert "evidence store" in svc.fingerprint_search("favicon", evidence_sha256="0" * 64)["error"]
        assert "can't be computed" in svc.fingerprint_search("jarm", evidence_sha256="0" * 64)["error"]
        assert "32-bit" in svc.fingerprint_search("favicon", "not-a-number")["error"]
        assert netjail.calls == []


class TestActiveFingerprints:
    def test_active_fetch_and_asset_hash_add_hashes(self, netjail, svc, monkeypatch) -> None:  # noqa: ANN001
        page = b"<html><title>Kit</title><body>x</body></html>"
        resp = make_response(f"https://{TARGET_DOMAIN}/", 200, page, content_type="text/html")
        monkeypatch.setattr(svc, "_tor_fetch", lambda url, cap: {
            "response": resp, "body": page, "sha256": hashlib.sha256(page).hexdigest(), "size": len(page), "truncated": False})
        data = svc.active_fetch(f"https://{TARGET_DOMAIN}/", save_evidence=False)["results"]["fetch"]["data"]
        assert data["fingerprints"]["title_hash"] == fp.mmh3_32("Kit")
        assert data["fingerprints"]["shodan_queries"][0] == f"http.title_hash:{fp.mmh3_32('Kit')}"
        icon = b"\x00\x00\x01\x00" + b"ICONDATA" * 20  # ICO magic: only real images get a favicon hash
        resp2 = make_response(f"https://{TARGET_DOMAIN}/favicon.ico", 200, icon, content_type="image/x-icon")
        monkeypatch.setattr(svc, "_tor_fetch", lambda url, cap: {
            "response": resp2, "body": icon, "sha256": hashlib.sha256(icon).hexdigest(), "size": len(icon), "truncated": False})
        data2 = svc.asset_hash(f"https://{TARGET_DOMAIN}/favicon.ico")["results"]["asset"]["data"]
        assert data2["favicon_hash"] == fp.favicon_hash(icon) and data2["shodan_query"].startswith("http.favicon.hash:")
