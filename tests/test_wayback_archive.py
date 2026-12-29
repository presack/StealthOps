"""wayback_versions / wayback_snapshot: per-URL archive history and captures (archive.org only)."""

from __future__ import annotations

import json
from urllib.parse import unquote

import pytest
import requests

from conftest import FakeTor, make_response
from stealthops.enrichment.providers import wayback

URL = "https://evil-target.example/Policy/Notice.txt"
PAGE = "https://evil-target.example/about"


@pytest.fixture(autouse=True)
def _no_retry_wait(monkeypatch):  # noqa: ANN001
    monkeypatch.setattr(wayback, "_RETRY_DELAYS", (0.0, 0.0))


def _cdx_lines(rows, resume=None) -> str:  # noqa: ANN001
    text = "".join(f"{ts} {st} {mime} {dg} {ln} {orig}\n" for ts, st, mime, dg, ln, orig in rows)
    if resume:
        text += f"\n{resume}\n"
    return text


ROWS = [
    ("20200101000000", "200", "text/plain", "AAAA1111", "512", URL),
    ("20210301120000", "200", "text/plain", "BBBB2222", "530", URL),
    ("20220405000000", "200", "text/plain", "AAAA1111", "512", URL),
]


def _replay(url, status=200, body=b"", ctype="text/html", memento=True, location=None, headers=None):  # noqa: ANN001
    resp = make_response(url, status, body, content_type=ctype)
    if memento:
        resp.headers["memento-datetime"] = "Mon, 01 Jan 2020 00:00:00 GMT"
    if location:
        resp.headers["location"] = location
    for k, v in (headers or {}).items():
        resp.headers[k] = v
    return resp


class _Archive:
    """Responder: CDX rows plus replay bodies keyed by (timestamp, url)."""

    def __init__(self, netjail, cdx="", bodies=None, cdx_status=200, cdx_ctype="text/plain"):  # noqa: ANN001
        self.cdx = cdx
        self.bodies = bodies or {}
        self.cdx_status = cdx_status
        self.cdx_ctype = cdx_ctype
        self.failures: list = []  # responses/exceptions served before the real answer
        netjail.responder = self

    def __call__(self, method, url, kw):  # noqa: ANN001
        if self.failures:
            out = self.failures.pop(0)
            return out(url) if callable(out) else out
        if "/cdx/search/cdx" in url:
            return make_response(url, self.cdx_status, self.cdx, content_type=self.cdx_ctype)
        if "web.archive.org/web/" in url:
            path = url.split("web.archive.org/web/", 1)[1]
            ts, _, original = path.partition("/")
            ts = ts.replace("id_", "")
            got = self.bodies.get((ts, original))
            if got is None:
                return _replay(url, 404, b"<html>not in archive</html>", memento=False)
            return got(url) if callable(got) else _replay(url, 200, got[0], ctype=got[1],
                                                           headers={"x-archive-orig-server": "nginx",
                                                                    "x-archive-orig-set-cookie": "sid=secret"})
        raise AssertionError(f"unexpected host: {url}")


# --------------------------------------------------------------------- provider

class TestProvider:
    def test_versions_parse_and_resume_key(self, netjail):  # noqa: ANN001
        _Archive(netjail, cdx=_cdx_lines(ROWS, resume="resume-abc"))
        out = wayback.versions(URL)
        assert [c["timestamp"] for c in out["captures"]] == [r[0] for r in ROWS]
        first = out["captures"][0]
        assert first["archived_at"] == "2020-01-01T00:00:00Z" and first["record_length"] == 512
        assert first["digest"] == "AAAA1111" and out["resume_key"] == "resume-abc"
        call = netjail.calls[0].url
        assert "collapse=digest" in call and "showResumeKey=true" in call and "output=json" not in call
        assert "matchType" not in call  # exact URL only

    def test_versions_params(self, netjail):  # noqa: ANN001
        _Archive(netjail, cdx="")
        wayback.versions(URL, "2020", "20221231", "none", 50, "key1")
        call = unquote(netjail.calls[0].url)
        assert "from=2020" in call and "to=20221231" in call and "limit=50" in call
        assert "collapse" not in call and "resumeKey=key1" in call

    def test_versions_retry_on_html_outage(self, netjail):  # noqa: ANN001
        arch = _Archive(netjail, cdx=_cdx_lines(ROWS))
        arch.failures = [lambda u: make_response(u, 503, "<html>Temporarily Offline</html>", content_type="text/html"),
                         requests.ConnectionError("Connection reset by peer")]
        out = wayback.versions(URL)
        assert len(out["captures"]) == 3 and out["calls_made"] == 3

    def test_versions_gives_up_after_two_retries(self, netjail):  # noqa: ANN001
        arch = _Archive(netjail, cdx="<html>Temporarily Offline</html>", cdx_status=503, cdx_ctype="text/html")
        arch.failures = []
        out = wayback.versions(URL)
        assert out["error"].startswith("http 503: Wayback CDX answered with an HTML page")
        assert out["transient"] is True and len(netjail.calls) == 3

    def test_timeout_not_retried(self, netjail):  # noqa: ANN001
        arch = _Archive(netjail, cdx=_cdx_lines(ROWS))
        arch.failures = [requests.ReadTimeout("Read timed out. (read timeout=30)")]
        out = wayback.versions(URL)
        assert "timed out after 30s" in out["error"] and len(netjail.calls) == 1

    def test_summarize_changes(self):  # noqa: ANN001
        caps = [{"timestamp": r[0], "status": r[1], "digest": r[3], "mimetype": r[2]} for r in ROWS]
        out = wayback.summarize_versions(caps, collapsed=True)
        assert out["distinct_digests"] == 2
        assert [c["changed_by"] for c in out["changes"]] == ["20210301120000", "20220405000000"]
        assert "changed_after" not in out["changes"][0]
        assert out["returned_to_earlier_content"] == ["20220405000000"]
        aaaa = next(d for d in out["digests"] if d["digest"] == "AAAA1111")
        assert aaaa["captures"] == 2 and aaaa["last_archived_at"].startswith("2022-04-05")
        exact = wayback.summarize_versions(caps, collapsed=False)
        assert exact["changes"][0]["changed_after"] == "20200101000000"

    def test_snapshot_raw_replay_and_headers(self, netjail):  # noqa: ANN001
        _Archive(netjail, bodies={("20200101000000", URL): (b"notice v1\n", "text/plain")})
        out = wayback.snapshot(URL, "20200101000000", 1024)
        assert netjail.calls[0].url == f"https://web.archive.org/web/20200101000000id_/{URL}"
        assert out["body"] == b"notice v1\n" and out["archived_at"] == "2020-01-01T00:00:00Z"
        assert out["original_headers"] == {"server": "nginx", "set-cookie": "[cookie value omitted]"}
        assert out["view_url"] == f"https://web.archive.org/web/20200101000000/{URL}"
        assert not out["truncated"] and len(out["sha256"]) == 64

    def test_snapshot_nearest_capture_redirect(self, netjail):  # noqa: ANN001
        _Archive(netjail, bodies={
            ("2020", URL): lambda u: _replay(u, 302, memento=False,
                                             location=f"/web/20200101000000id_/{URL}"),
            ("20200101000000", URL): (b"v1", "text/plain")})
        out = wayback.snapshot(URL, "2020", 1024)
        assert out["archived_timestamp"] == "20200101000000" and out["requested_timestamp"] == "2020"
        assert out["redirects"][0]["to_timestamp"] == "20200101000000"

    def test_snapshot_refuses_redirect_out_of_archive(self, netjail):  # noqa: ANN001
        _Archive(netjail, bodies={("20200101000000", URL): lambda u: _replay(
            u, 302, location="https://evil-target.example/elsewhere")})
        out = wayback.snapshot(URL, "20200101000000", 1024)
        assert out["error"] == "redirect_outside_archive"
        assert {c.host for c in netjail.calls} == {"web.archive.org"}

    def test_snapshot_not_archived(self, netjail):  # noqa: ANN001
        _Archive(netjail)
        out = wayback.snapshot(URL, "20200101000000", 1024)
        assert out["error"] == "not_archived" and len(netjail.calls) == 1  # a 404 is not retried

    def test_archived_error_status_is_content(self, netjail):  # noqa: ANN001
        _Archive(netjail, bodies={("20200101000000", URL): lambda u: _replay(u, 503, b"down for maintenance",
                                                                             ctype="text/plain")})
        out = wayback.snapshot(URL, "20200101000000", 1024)
        assert out["status_code"] == 503 and out["body"] == b"down for maintenance"
        assert len(netjail.calls) == 1  # memento header: a captured 503, not an outage

    def test_snapshot_outage_retried(self, netjail):  # noqa: ANN001
        arch = _Archive(netjail, bodies={("20200101000000", URL): (b"v1", "text/plain")})
        arch.failures = [lambda u: _replay(u, 503, b"<html>offline</html>", memento=False)]
        out = wayback.snapshot(URL, "20200101000000", 1024)
        assert out["body"] == b"v1" and out["calls_made"] == 2

    def test_snapshot_byte_cap(self, netjail):  # noqa: ANN001
        _Archive(netjail, bodies={("20200101000000", URL): (b"x" * 5000, "text/plain")})
        out = wayback.snapshot(URL, "20200101000000", 1000)
        assert out["size"] == 1000 and out["truncated"] is True

    def test_proxies_passed_and_env_ignored(self, netjail):  # noqa: ANN001
        _Archive(netjail, cdx=_cdx_lines(ROWS))
        proxies = {"http": "socks5h://127.0.0.1:9150", "https": "socks5h://127.0.0.1:9150"}
        wayback.versions(URL, proxies=proxies)
        assert netjail.calls[0].proxies == proxies

    def test_clean_timestamp(self):  # noqa: ANN001
        assert wayback.clean_timestamp("2024-03-01") == "20240301"
        assert wayback.clean_timestamp("20240301120000") == "20240301120000"
        assert wayback.clean_timestamp("2024-03-01T12:00:00Z") == "20240301120000"
        assert wayback.clean_timestamp("yesterday") is None and wayback.clean_timestamp("123") is None


class TestDomainRetry:
    def test_timeline_retried_after_html_outage(self, netjail):  # noqa: ANN001
        served = []

        def responder(method, url, kw):  # noqa: ANN001, ANN202
            if "matchType=domain" in url:
                return make_response(url, 200, "", content_type="text/plain")
            served.append(url)
            if len(served) == 1:
                return make_response(url, 503, "<html>Temporarily Offline</html>", content_type="text/html")
            return make_response(url, 200, [["timestamp", "statuscode"], ["20190105120000", "200"]])
        netjail.responder = responder
        out = wayback.run("evil-target.example", "")
        assert out["first_seen"] == "2019-01-05" and len(served) == 2


# --------------------------------------------------------------------- service

class TestService:
    def test_versions_envelope(self, svc, netjail):  # noqa: ANN001
        _Archive(netjail, cdx=_cdx_lines(ROWS, resume="next-1"))
        out = svc.wayback_versions(URL)
        assert out["route"]["touches_target"] is False and out["route"]["via"] == "archive.org"
        assert out["route"]["tor_routed"] is False  # stealth: third-party lookups go direct
        data = out["results"]["wayback"]["data"]
        assert data["capture_count"] == 3 and data["distinct_digests"] == 2 and len(data["changes"]) == 2
        assert "original" not in data["captures"][0]  # same as the target: dropped
        assert out["next_cursor"] == "next-1"
        url_ent = out["entities"][0]
        assert url_ent["value"] == URL and url_ent["first_seen"].startswith("2020-01-01")
        assert {c.host for c in netjail.calls} == {"web.archive.org"}
        json.dumps(out)

    def test_versions_cached_case_sensitive(self, svc, netjail):  # noqa: ANN001
        _Archive(netjail, cdx=_cdx_lines(ROWS))
        svc.wayback_versions(URL)
        again = svc.wayback_versions(URL)
        assert again["results"]["wayback"]["cached_at"] and len(netjail.calls) == 1
        svc.wayback_versions(URL.lower())  # another path on a case-sensitive server: not the cache entry
        assert len(netjail.calls) == 2

    def test_versions_errors_not_cached(self, svc, netjail):  # noqa: ANN001
        arch = _Archive(netjail, cdx="<html>x</html>", cdx_status=503, cdx_ctype="text/html")
        out = svc.wayback_versions(URL)
        assert out["error"].startswith("http 503")
        arch.cdx, arch.cdx_status, arch.cdx_ctype = _cdx_lines(ROWS), 200, "text/plain"
        assert svc.wayback_versions(URL)["results"]["wayback"]["data"]["capture_count"] == 3

    def test_versions_no_captures(self, svc, netjail):  # noqa: ANN001
        _Archive(netjail, cdx="")
        out = svc.wayback_versions(URL)
        assert not out.get("error") and out["entities"] == []
        assert any("no captures" in w for w in out["warnings"])

    def test_bad_inputs_send_nothing(self, svc, netjail):  # noqa: ANN001
        assert svc.wayback_versions("not a url")["error"]
        assert svc.wayback_versions(URL, collapse="urlkey")["error"]
        assert svc.wayback_versions(URL, from_date="last year")["error"]
        assert svc.wayback_snapshot(URL, "soon")["error"]
        assert svc.wayback_snapshot("ftp://evil-target.example/x", "2020")["error"]
        assert netjail.calls == []

    def test_strict_mode_uses_tor(self, isolated_env, netjail):  # noqa: ANN001
        from stealthops.service import StealthService
        svc = StealthService(tor_engine=FakeTor(up=True), load_keystore=False, route_mode="strict")
        _Archive(netjail, cdx=_cdx_lines(ROWS))
        out = svc.wayback_versions(URL)
        assert out["route"]["tor_routed"] is True and out["route"]["tor_verified"] is True
        assert netjail.direct_http() == []

    def test_strict_mode_tor_down_sends_nothing(self, isolated_env, netjail):  # noqa: ANN001
        from stealthops.service import StealthService
        svc = StealthService(tor_engine=FakeTor(up=False), load_keystore=False, route_mode="strict")
        _Archive(netjail, cdx=_cdx_lines(ROWS))
        out = svc.wayback_versions(URL)
        assert out["error"] == "tor_unavailable" and out["sent"] is False
        assert netjail.calls == []

    def test_passive_only_allowed(self, isolated_env, netjail):  # noqa: ANN001
        from stealthops.service import StealthService
        svc = StealthService(tor_engine=FakeTor(up=True), load_keystore=False, passive_only=True)
        _Archive(netjail, bodies={("20200101000000", URL): (b"v1", "text/plain")})
        assert not svc.wayback_snapshot(URL, "20200101000000").get("error")

    def test_budget_counts_every_attempt(self, svc, netjail):  # noqa: ANN001
        from stealthops import budget
        arch = _Archive(netjail, cdx=_cdx_lines(ROWS))
        arch.failures = [requests.ConnectionError("reset")]
        svc.wayback_versions(URL)
        assert budget.usage("wayback_archive")["minute"] == 2

    def test_budget_exhausted(self, svc, netjail, monkeypatch):  # noqa: ANN001
        monkeypatch.setenv("STEALTHOPS_BUDGET_WAYBACK_ARCHIVE", "day=1")
        from stealthops import budget
        budget.record("wayback_archive", 1)
        _Archive(netjail, cdx=_cdx_lines(ROWS))
        out = svc.wayback_versions(URL)
        assert out["error"] == "budget_exhausted" and netjail.calls == []


HTML_V1 = (b"<html><head><title>About us</title></head><body><p>We keep no logs.</p>"
           b"<p>Contact: ops@evil-target.example</p><script src='/static/app.js'></script>"
           b"<script>gtag('config','G-ABCDEF1234')</script></body></html>")
HTML_V2 = (b"<html><head><title>About us</title></head><body><p>We keep minimal logs.</p>"
           b"<p>Contact: ops@evil-target.example</p><script src='/static/app.js'></script></body></html>")


class TestSnapshotService:
    def _archive(self, netjail):  # noqa: ANN001
        return _Archive(netjail, bodies={("20200101000000", PAGE): (HTML_V1, "text/html; charset=utf-8"),
                                         ("20230101000000", PAGE): (HTML_V2, "text/html; charset=utf-8")})

    def test_snapshot_saved_and_analysed(self, svc, netjail):  # noqa: ANN001
        from stealthops import evidence
        self._archive(netjail)
        out = svc.wayback_snapshot(PAGE, "20200101000000", evidence_tag="case-x")
        data = out["results"]["wayback"]["data"]
        assert data["title"] == "About us" and data["status_code"] == 200
        assert data["asset_urls"] == ["https://evil-target.example/static/app.js"]  # resolved on the original URL
        assert any(t["value"] == "G-ABCDEF1234" for t in data["trackers"])
        assert data["fingerprints"]["html_hash"] is not None
        assert data["evidence"]["saved"] is True
        assert out["route"]["touches_target"] is False
        rec = evidence.list_records(tag="case-x")
        assert len(rec) == 1 and rec[0]["tool"] == "wayback_snapshot" and rec[0]["url"] == PAGE
        doc = json.loads(open(data["evidence"]["record_path"], encoding="utf-8").read())
        assert doc["archived_timestamp"] == "20200101000000" and doc["route"]["touches_target"] is False
        assert evidence.read_blob(data["body_sha256"]) == HTML_V1
        types = {(e["type"], e["value"]) for e in out["entities"]}
        assert ("tracker", "G-ABCDEF1234") in types and ("email", "ops@evil-target.example") in types
        tracker = next(e for e in out["entities"] if e["type"] == "tracker")
        assert tracker["first_seen"].startswith("2020-01-01")
        assert {c.host for c in netjail.calls} == {"web.archive.org"}

    def test_cached_capture_not_saved_twice(self, svc, netjail):  # noqa: ANN001
        from stealthops import evidence
        self._archive(netjail)
        svc.wayback_snapshot(PAGE, "20200101000000")
        again = svc.wayback_snapshot(PAGE, "20200101000000", include_body=True)
        assert again["results"]["wayback"]["cached_at"] and len(netjail.calls) == 1
        assert "We keep no logs." in again["results"]["wayback"]["data"]["body"]
        assert len(evidence.list_records(query="evil-target.example")) == 1

    def test_compare_to(self, svc, netjail):  # noqa: ANN001
        self._archive(netjail)
        out = svc.wayback_snapshot(PAGE, "20230101000000", compare_to="20200101000000")
        cmp_ = out["results"]["wayback"]["data"]["comparison"]
        assert cmp_["same_body"] is False and cmp_["compared"] == "visible text"
        assert "-We keep no logs." in cmp_["diff"] and "+We keep minimal logs." in cmp_["diff"]
        assert cmp_["diff"].index("--- 20200101000000") < cmp_["diff"].index("+++ 20230101000000")  # old -> new
        assert cmp_["lines_added"] == 1 and cmp_["lines_removed"] == 1
        assert "<p>" not in cmp_["diff"] and "gtag" not in cmp_["diff"]

    def test_compare_same_body(self, svc, netjail):  # noqa: ANN001
        _Archive(netjail, bodies={("20200101000000", URL): (b"v1\n", "text/plain"),
                                  ("20210101000000", URL): (b"v1\n", "text/plain")})
        cmp_ = svc.wayback_snapshot(URL, "20210101000000", compare_to="20200101000000")[
            "results"]["wayback"]["data"]["comparison"]
        assert cmp_["same_body"] is True and cmp_["diff"] == ""

    def test_compare_normalized_without_cdn_beacon(self, svc, netjail):  # noqa: ANN001
        beacon = (b"<script defer src='https://static.cloudflareinsights.com/beacon.min.js' "
                  b"data-cf-beacon='{\"token\": \"0123456789abcdef0123456789abcdef\"}'></script>")
        page = b"<html><head><title>T</title></head><body>same</body></html>"
        _Archive(netjail, bodies={("20200101000000", URL): (page, "text/html"),
                                  ("20210101000000", URL): (page.replace(b"</body>", beacon + b"</body>"), "text/html")})
        out = svc.wayback_snapshot(URL, "20210101000000", compare_to="20200101000000")["results"]["wayback"]["data"]
        assert out["normalized"]["removed"] == ["cloudflare_web_analytics_beacon"]
        assert out["comparison"]["same_body"] is False and out["comparison"]["same_body_normalized"] is True

    def test_text_diff_plain(self, svc, netjail):  # noqa: ANN001
        _Archive(netjail, bodies={("20200101000000", URL): (b"key: AAAA\nstatus: ok\n", "text/plain"),
                                  ("20210101000000", URL): (b"key: BBBB\nstatus: ok\n", "text/plain")})
        cmp_ = svc.wayback_snapshot(URL, "20200101000000", compare_to="20210101000000")[
            "results"]["wayback"]["data"]["comparison"]
        assert cmp_["compared"] == "text lines" and "-key: AAAA" in cmp_["diff"] and "+key: BBBB" in cmp_["diff"]

    def test_not_archived(self, svc, netjail):  # noqa: ANN001
        _Archive(netjail)
        out = svc.wayback_snapshot(URL, "20200101000000")
        assert out["error"] == "not_archived" and any("no capture" in w for w in out["warnings"])

    def test_nearest_capture_warning(self, svc, netjail):  # noqa: ANN001
        _Archive(netjail, bodies={
            ("2019", URL): lambda u: _replay(u, 302, memento=False, location=f"/web/20200101000000id_/{URL}"),
            ("20200101000000", URL): (b"v1", "text/plain")})
        out = svc.wayback_snapshot(URL, "2019")
        assert any("nearest capture served" in w for w in out["warnings"])

    def test_archived_redirect_destination_entity(self, svc, netjail):  # noqa: ANN001
        other = "https://new-home.example.com/about"
        _Archive(netjail, bodies={
            ("20200101000000", PAGE): lambda u: _replay(u, 302, location=f"/web/20200101000000id_/{other}"),
            ("20200101000000", other): (b"moved", "text/plain")})
        out = svc.wayback_snapshot(PAGE, "20200101000000")
        assert any("archived redirect" in w for w in out["warnings"])
        assert any(e["value"] == "new-home.example.com" and e["relation"] == "archived redirect destination"
                   for e in out["entities"])

    def test_no_evidence_option(self, svc, netjail):  # noqa: ANN001
        from stealthops import evidence
        self._archive(netjail)
        out = svc.wayback_snapshot(PAGE, "20200101000000", save_evidence=False, include_body=True)
        assert out["results"]["wayback"]["data"]["evidence"] == {"saved": False}
        assert "We keep no logs." in out["results"]["wayback"]["data"]["body"]
        assert evidence.list_records() == []


# --------------------------------------------------------------------- console + MCP

class TestConsoleAndRender:
    def test_parse(self):  # noqa: ANN001
        from stealthops.console_parse import parse_pivot_command
        assert parse_pivot_command(["wb", "versions", "evil-target[.]example/a", "from=2020", "all", "n=50"]) == (
            "wayback_versions", {"url": "evil-target.example/a", "from_date": "2020", "collapse": "none", "limit": 50})
        assert parse_pivot_command(["wb", "snap", URL, "2020", "vs=2021", "body", "tag=t1"]) == (
            "wayback_snapshot", {"url": URL, "timestamp": "2020", "include_body": True, "compare_to": "2021",
                                 "evidence_tag": "t1"})
        assert parse_pivot_command(["wb", "snap", URL]).startswith("usage: wb")
        assert parse_pivot_command(["wb", "evil-target.example"]) is None  # provider shortcut stays
        assert parse_pivot_command(["wayback", "versions", URL, "day"])[1]["collapse"] == "timestamp:8"

    def test_more_pages_versions(self):  # noqa: ANN001
        from stealthops.console_parse import next_page
        last = {"method": "wayback_versions", "kwargs": {"url": URL}, "result": {"next_cursor": "k2"}}
        assert next_page(last) == ("wayback_versions", {"url": URL, "cursor": "k2"})

    def test_render(self, svc, netjail):  # noqa: ANN001
        from stealthops.formatter import format_envelope
        _Archive(netjail, cdx=_cdx_lines(ROWS),
                 bodies={("20200101000000", URL): (b"key: AAAA\n", "text/plain"),
                         ("20210301120000", URL): (b"key: BBBB\n", "text/plain")})
        text = format_envelope(svc.wayback_versions(URL))
        assert "distinct contents=2" in text and "by 20210301120000: AAAA1111 -> BBBB2222" in text
        text = format_envelope(svc.wayback_snapshot(URL, "20210301120000", compare_to="20200101000000"))
        assert "+key: BBBB" in text and "evidence:" in text

    def test_mcp_tools_registered_passive(self):  # noqa: ANN001
        import asyncio
        from mcp import Client
        from stealthops.mcp_server import build_server
        from stealthops.service import StealthService
        server = build_server(StealthService(tor_engine=FakeTor(up=True), load_keystore=False))

        async def names():  # noqa: ANN202
            async with Client(server) as client:
                return {t.name: t for t in (await client.list_tools()).tools}
        tools = asyncio.run(names())
        for name in ("wayback_versions", "wayback_snapshot"):
            assert name in tools and tools[name].annotations.read_only_hint


# --------------------------------------------------------------------- v1.1.58: paging + challenge pages

def _rows(n: int, start: int = 0):  # noqa: ANN202
    return [(f"2020{(i // 28) % 12 + 1:02d}{i % 28 + 1:02d}000000", "200", "text/plain", f"D{i:07d}", "500", URL)
            for i in range(start, start + n)]


class _PagedCdx:
    """CDX that honours limit + resumeKey like the real server: `limit` rows, blank line, key."""

    def __init__(self, netjail, total: int) -> None:  # noqa: ANN001
        self.all = _rows(total)
        netjail.responder = self

    def __call__(self, method, url, kw):  # noqa: ANN001
        from urllib.parse import parse_qs, urlparse
        q = {k: v[0] for k, v in parse_qs(urlparse(url).query).items()}
        start = int(q.get("resumeKey", "key-0").split("-")[1])
        limit = int(q["limit"])
        page = self.all[start:start + limit]
        more = start + limit < len(self.all)
        return make_response(url, 200, _cdx_lines(page, resume=f"key-{start + limit}" if more else None),
                             content_type="text/plain")


class TestVersionsPaging:
    def test_full_page_returns_cursor(self, netjail):  # noqa: ANN001
        _PagedCdx(netjail, 40)
        out = wayback.versions(URL, limit=10)
        assert len(out["captures"]) == 10 and out["resume_key"] == "key-10"
        assert not out.get("possibly_truncated")

    def test_pages_join_to_one_call(self, svc, netjail):  # noqa: ANN001
        _PagedCdx(netjail, 25)
        seen, cursor = [], None
        for _ in range(5):
            out = svc.wayback_versions(URL, limit=10, cursor=cursor)
            seen += [c["timestamp"] for c in out["results"]["wayback"]["data"]["captures"]]
            cursor = out.get("next_cursor")
            if not cursor:
                break
        whole = svc.wayback_versions(URL, limit=1000)
        assert seen == [c["timestamp"] for c in whole["results"]["wayback"]["data"]["captures"]]
        assert len(seen) == 25 and whole.get("next_cursor") is None
        assert "resumeKey=key-10" in netjail.calls[1].url  # page 2 starts at capture 11

    def test_cursor_page_not_served_from_page_one_cache(self, svc, netjail):  # noqa: ANN001
        _PagedCdx(netjail, 25)
        first = svc.wayback_versions(URL, limit=10)
        second = svc.wayback_versions(URL, limit=10, cursor=first["next_cursor"])
        a = first["results"]["wayback"]["data"]["captures"]
        b = second["results"]["wayback"]["data"]["captures"]
        assert a[0]["timestamp"] != b[0]["timestamp"]

    def test_server_ignoring_limit_still_gives_key(self, netjail):  # noqa: ANN001
        _Archive(netjail, cdx=_cdx_lines(_rows(15), resume="key-x"))
        out = wayback.versions(URL, limit=10)
        assert len(out["captures"]) == 10 and out["resume_key"] == "key-x"

    def test_full_page_without_key_warns(self, svc, netjail):  # noqa: ANN001
        _Archive(netjail, cdx=_cdx_lines(_rows(10)))
        out = svc.wayback_versions(URL, limit=10)
        assert out["results"]["wayback"]["data"]["possibly_truncated"] is True
        assert any("may be truncated" in w for w in out["warnings"])

    def test_cursor_warning(self, svc, netjail):  # noqa: ANN001
        _PagedCdx(netjail, 12)
        out = svc.wayback_versions(URL, limit=10)
        assert out["next_cursor"] and any("page with cursor" in w for w in out["warnings"])


JS_CHECK = (b"<html><head><title></title></head><body><noscript>Please turn JavaScript on and reload "
            b"the page.</noscript><script src='/challenge.js'></script></body></html>")


class TestChallengePages:
    def test_signals(self):  # noqa: ANN001
        assert wayback.challenge_signals("<p>Please turn JavaScript on and reload</p>")
        assert wayback.challenge_signals("", 503, {"server": "ddos-guard"}) == ["archived HTTP 503 from ddos-guard"]
        assert wayback.challenge_signals("<p>We keep no logs.</p>", 200, {"server": "nginx"}) == []

    def test_snapshot_flagged(self, svc, netjail):  # noqa: ANN001
        _Archive(netjail, bodies={("20220101000000", PAGE): (JS_CHECK, "text/html")})
        out = svc.wayback_snapshot(PAGE, "20220101000000")
        data = out["results"]["wayback"]["data"]
        assert data["challenge_page_suspected"] is True and data["challenge_signals"]
        assert any("bot-check" in w for w in out["warnings"])

    def test_normal_page_not_flagged(self, svc, netjail):  # noqa: ANN001
        _Archive(netjail, bodies={("20200101000000", PAGE): (HTML_V1, "text/html")})
        data = svc.wayback_snapshot(PAGE, "20200101000000")["results"]["wayback"]["data"]
        assert data["challenge_page_suspected"] is False and "challenge_signals" not in data

    def test_compare_against_challenge_warns(self, svc, netjail):  # noqa: ANN001
        _Archive(netjail, bodies={("20200101000000", PAGE): (HTML_V1, "text/html"),
                                  ("20220101000000", PAGE): (JS_CHECK, "text/html")})
        out = svc.wayback_snapshot(PAGE, "20200101000000", compare_to="20220101000000")
        assert out["results"]["wayback"]["data"]["comparison"]["other_challenge_page_suspected"] is True
        assert any("one side of the comparison" in w for w in out["warnings"])


class TestUrlListTool:
    """2026-12-23 review: the slow URL list is its own tool (lookups keep the timeline)."""

    @staticmethod
    def _serve(netjail, body, status=200, ctype="text/plain"):  # noqa: ANN001, ANN205
        netjail.responder = lambda m, url, kw: make_response(url, status, body, content_type=ctype)

    def test_envelope_cache_and_route(self, svc, netjail):  # noqa: ANN001
        lines = "".join(f"http://admin.evil-target.example/login{i} 2020010{i + 1}000000 200 text/html\n"
                        for i in range(3))
        self._serve(netjail, lines)
        out = svc.wayback_urls("hxxps://evil-target[.]example/x")
        assert not out.get("error") and out["target"] == "evil-target.example"
        data = out["results"]["wayback"]["data"]
        assert data["unique_urls"] == 3 and "admin" in data["subdomains"]
        assert out["route"]["touches_target"] is False
        call = netjail.calls[0]
        assert call.host == "web.archive.org" and "matchType=domain" in call.url
        assert svc.wayback_urls("evil-target.example")["results"]["wayback"]["cached_at"]
        assert len(netjail.calls) == 1
        json.dumps(out)

    def test_failure_not_cached_and_says_retry(self, svc, netjail):  # noqa: ANN001
        self._serve(netjail, "<html><title>Temporarily Offline</title></html>", 503, "text/html")
        out = svc.wayback_urls("evil-target.example")
        assert out["error"] and any("try again" in w for w in out["warnings"])
        self._serve(netjail, "http://evil-target.example/ 20200101000000 200 text/html\n")
        assert svc.wayback_urls("evil-target.example")["results"]["wayback"]["data"]["unique_urls"] == 1

    def test_refuses_ip_and_parses_console(self, svc) -> None:  # noqa: ANN001
        from stealthops.console_parse import parse_pivot_command
        assert svc.wayback_urls("192.0.2.1")["error"].startswith("domain_required")
        assert parse_pivot_command(["wb", "urls", "evil-target[.]example", "n=500"]) == (
            "wayback_urls", {"domain": "evil-target.example", "limit": 500})
        assert parse_pivot_command(["wb", "urls"]).startswith("usage: wb urls")
        assert parse_pivot_command(["wb", "urls"], "evil-target.example") == (
            "wayback_urls", {"domain": "evil-target.example"})   # last target, like ct / pdns


class TestUrlListPaging:
    def test_pages_fit_the_result_limit(self, svc, netjail):  # noqa: ANN001
        lines = "".join(f"http://evil-target.example/{'p' * 250}{i} 2020010{i % 9 + 1}000000 200 text/html\n"
                        for i in range(300))
        netjail.responder = lambda m, url, kw: make_response(url, 200, lines, content_type="text/plain")
        first = svc.wayback_urls("evil-target.example", limit=300)
        rows = first["results"]["wayback"]["data"]["urls"]
        assert 10 < len(rows) < 300 and first["next_url_offset"] == len(rows)
        assert len(json.dumps(first)) <= svc.max_result_bytes and not first.get("truncated_fields", {}).get(
            "results.wayback.data.urls")
        second = svc.wayback_urls("evil-target.example", limit=300, url_offset=first["next_url_offset"])
        assert second["results"]["wayback"]["data"]["urls"][0]["url"].endswith(f"{len(rows)}")
        assert len(netjail.calls) == 1                     # later pages come from the cache
