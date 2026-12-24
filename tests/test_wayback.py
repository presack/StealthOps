"""Wayback Machine CDX: timeline, URL list with caps, degraded-service handling."""

from __future__ import annotations

import json

import pytest
import requests

from conftest import make_response
from stealthops.enrichment.providers import wayback
from stealthops.formatter import format_enrichment_report

DOMAIN = "evil-target.example"

@pytest.fixture(autouse=True)
def _no_retry_wait(monkeypatch):  # noqa: ANN001
    monkeypatch.setattr(wayback, "_RETRY_DELAYS", (0.0, 0.0))


TIMELINE = [["timestamp", "statuscode"], ["20190105120000", "200"], ["20240301000000", "301"]]


def _url_lines(n: int, start: int = 0) -> str:
    return "".join(
        f"http://{'admin.' if i == 0 else ''}{DOMAIN}/{'login' if i == 1 else f'p{i}'} 2020010{1 + i % 9}000000 200 text/html\n"
        for i in range(start, start + n)
    )


def _serve(netjail, urls_body, timeline=TIMELINE, urls_status=200, urls_ctype="text/plain"):  # noqa: ANN001
    def responder(method, url, kw):  # noqa: ANN001, ANN202
        if "matchType=domain" in url:
            if isinstance(urls_body, Exception):
                raise urls_body
            return make_response(url, urls_status, urls_body, content_type=urls_ctype)
        if isinstance(timeline, Exception):
            raise timeline
        return make_response(url, 200, timeline)
    netjail.responder = responder


class TestUrlList:
    def test_urls_returned_with_metadata(self, netjail):  # noqa: ANN001
        _serve(netjail, _url_lines(3))
        out = wayback.run(DOMAIN, "", urls=True)
        assert out["first_seen"] == "2019-01-05" and out["archive_months"] == 2
        assert out["unique_urls"] == 3 and len(out["urls"]) == 3
        first = out["urls"][0]
        assert first == {"url": f"http://admin.{DOMAIN}/p0", "first_seen": "2020-01-01",
                         "status": "200", "mimetype": "text/html"}
        assert out["subdomains"] == ["admin"] and out["notable_subdomains"] == ["admin"]
        assert out["notable_paths"] == [f"http://{DOMAIN}/login"]
        assert not out.get("partial") and not out.get("transient") and not out.get("url_cap_hit")

    def test_text_output_and_limit_sent(self, netjail, monkeypatch):  # noqa: ANN001
        monkeypatch.setenv("WAYBACK_URL_LIMIT", "99999")
        _serve(netjail, _url_lines(2))
        wayback.run(DOMAIN, "", urls=True)
        call = next(c for c in netjail.calls if "matchType=domain" in c.url)
        assert "limit=1000" in call.url and "output=json" not in call.url

    def test_row_limit_enforced_client_side(self, netjail, monkeypatch):  # noqa: ANN001
        monkeypatch.setenv("WAYBACK_URL_LIMIT", "5")
        _serve(netjail, _url_lines(50))  # server ignoring the limit
        out = wayback.run(DOMAIN, "", urls=True)
        assert len(out["urls"]) == 5 and out["url_cap_hit"] is True

    def test_byte_cap_keeps_partial_list(self, netjail, monkeypatch):  # noqa: ANN001
        monkeypatch.setattr(wayback, "_URL_MAX_BYTES", 2000)
        _serve(netjail, _url_lines(200))
        out = wayback.run(DOMAIN, "", urls=True)
        assert 0 < len(out["urls"]) < 200
        assert out["url_discovery_error"].startswith("partial:")
        assert out["partial"] is True and out["transient"] is True

    def test_long_urls_cut(self, netjail):  # noqa: ANN001
        _serve(netjail, f"http://{DOMAIN}/?q={'a' * 900} 20200101000000 200 text/html\n")
        out = wayback.run(DOMAIN, "", urls=True)
        assert len(out["urls"][0]["url"]) == wayback._URL_MAX_CHARS

    def test_last_line_without_newline(self, netjail):  # noqa: ANN001
        _serve(netjail, _url_lines(2).rstrip("\n"))
        assert len(wayback.run(DOMAIN, "", urls=True)["urls"]) == 2


class TestDegraded:
    def test_url_timeout_keeps_timeline(self, netjail):  # noqa: ANN001
        _serve(netjail, requests.ReadTimeout("Read timed out. (read timeout=25)"))
        out = wayback.run(DOMAIN, "", urls=True)
        assert out["first_seen"] == "2019-01-05"
        assert "timed out after 25s" in out["url_discovery_error"]
        assert "error" not in out and out["partial"] is True and out["transient"] is True
        assert "URL discovery failed" in wayback.summary(out)

    def test_offline_html_page(self, netjail):  # noqa: ANN001
        _serve(netjail, "<html>Temporarily Offline</html>", urls_status=503, urls_ctype="text/html")
        out = wayback.run(DOMAIN, "", urls=True)
        assert out["url_discovery_error"].startswith("http 503: Wayback CDX answered with an HTML page")
        assert "<html" not in out["url_discovery_error"] and out["first_seen"]

    def test_both_down(self, netjail):  # noqa: ANN001
        _serve(netjail, requests.ConnectionError("boom"), timeline=requests.ReadTimeout("Read timed out."))
        out = wayback.run(DOMAIN, "", urls=True)
        assert out["error"] == "wayback_unavailable" and out["transient"] is True
        lines = format_enrichment_report({"providers": {"wayback": out}, "selection": [], "resolved": []})
        assert "Wayback unavailable" in lines and "Failed: Timeline" in lines and "Failed: URL discovery" in lines
        assert "ConnectionError: boom" in lines

    def test_never_archived(self, netjail):  # noqa: ANN001
        _serve(netjail, "", timeline=[])
        out = wayback.run(DOMAIN, "", urls=True)
        assert out["archive_months"] == 0 and out["urls"] == []
        assert wayback.summary(out).startswith("Never archived")


class TestUrlListSplit:
    """2026-12-23 review: the URL list (25-60 s live) is not part of lookups any more."""

    def test_lookup_asks_only_for_the_timeline(self, netjail):  # noqa: ANN001
        _serve(netjail, _url_lines(3))
        out = wayback.run(DOMAIN, "")
        assert not any("matchType=domain" in c.url for c in netjail.calls)
        assert "urls" not in out and "wb urls" in out["url_list_note"] and not out.get("partial")

    def test_url_list_tool(self, netjail):  # noqa: ANN001
        _serve(netjail, _url_lines(3))
        out = wayback.url_list(DOMAIN, limit=50)
        assert len(out["urls"]) == 3 and out["calls_made"] == 1 and not out.get("error")
        call = next(c for c in netjail.calls if "matchType=domain" in c.url)
        assert "limit=50" in call.url

    def test_url_list_failure_is_transient(self, netjail):  # noqa: ANN001
        _serve(netjail, requests.ReadTimeout("Read timed out."))
        out = wayback.url_list(DOMAIN)
        assert out["error"] and out["transient"] is True


class TestCachingAndRender:
    def test_transient_payload_not_cached(self, netjail, monkeypatch):  # noqa: ANN001
        from stealthops import cache
        from stealthops.enrichment.manager import EnrichmentManager
        puts = []
        monkeypatch.setattr(cache, "get", lambda *a, **k: None)
        monkeypatch.setattr(cache, "put", lambda t, s, p: puts.append(s) or True)
        _serve(netjail, _url_lines(2), timeline=requests.ReadTimeout("Read timed out."))
        EnrichmentManager().run_cached(DOMAIN, "wayback")
        assert "wayback" not in puts
        _serve(netjail, _url_lines(2))
        EnrichmentManager().run_cached(DOMAIN, "wayback")
        assert "wayback" in puts

    @pytest.mark.parametrize("full", [False, True])
    def test_console_render(self, netjail, full):  # noqa: ANN001
        _serve(netjail, _url_lines(40))
        out = wayback.run(DOMAIN, "", urls=True)
        text = format_enrichment_report({"providers": {"wayback": out}, "selection": [], "resolved": []}, full=full)
        assert "- URLs (40):" in text and "First capture" in text
        assert f"http://{DOMAIN}/p39" in text if full else "30 more (`full` shows them)" in text
        json.dumps(out)
