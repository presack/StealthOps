"""Browser header profiles for active_fetch / asset_hash."""

from __future__ import annotations

import pytest

from conftest import FakeTor, make_response
from helpers import TARGET_DOMAIN
from stealthops import browser_profiles as bp
from stealthops.service import StealthService

URL = f"https://{TARGET_DOMAIN}/"
CHROME_MAC_131 = ("Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) "
                  "Chrome/131.0.0.0 Safari/537.36")


@pytest.fixture
def tor_svc(isolated_env):  # noqa: ANN001
    return StealthService(tor_engine=FakeTor(up=True), load_keystore=False, allow_active=True)


class TestProfiles:
    def test_default_is_tor_browser(self) -> None:
        headers, info = bp.build()
        assert info["profile"] == "tor-browser"
        assert headers["User-Agent"] == (f"Mozilla/5.0 (Windows NT 10.0; Win64; x64; rv:{bp.FIREFOX_ESR}.0) "
                                         f"Gecko/20100101 Firefox/{bp.FIREFOX_ESR}.0")
        assert list(headers)[:3] == ["User-Agent", "Accept", "Accept-Language"]
        assert headers["Sec-Fetch-Mode"] == "navigate" and "sec-ch-ua" not in headers

    def test_chrome_brands_match_real_chrome(self) -> None:
        # values Chrome 120 and 131 really sent
        assert bp.chrome_brands(120) == '"Not_A Brand";v="8", "Chromium";v="120", "Google Chrome";v="120"'
        assert bp.chrome_brands(131) == '"Google Chrome";v="131", "Chromium";v="131", "Not_A Brand";v="24"'

    def test_user_agent_picks_matching_set(self) -> None:
        headers, info = bp.build(user_agent=CHROME_MAC_131)
        assert info["profile"] == "chrome (from user_agent)"
        assert headers["User-Agent"] == CHROME_MAC_131 and headers["sec-ch-ua-platform"] == '"macOS"'
        assert '"Chromium";v="131"' in headers["sec-ch-ua"] and headers["Accept-Language"] == "en-US,en;q=0.9"
        edge, _ = bp.build(user_agent=CHROME_MAC_131.replace("Safari/537.36", "Safari/537.36 Edg/131.0.0.0"))
        assert '"Microsoft Edge";v="131"' in edge["sec-ch-ua"]
        other, info = bp.build(user_agent="Mozilla/5.0 (iPhone; CPU iPhone OS 17_0 like Mac OS X)")
        assert info["profile"] == "tor-browser headers, given user_agent" and other["User-Agent"].startswith(
            "Mozilla/5.0 (iPhone")

    def test_profile_with_other_browser_ua_warns(self) -> None:
        headers, info = bp.build("firefox-win", CHROME_MAC_131)
        assert headers["User-Agent"] == CHROME_MAC_131 and "mismatch" in info["warnings"][0]
        _, info = bp.build("edge-win", CHROME_MAC_131)
        assert "warnings" not in info

    def test_custom_headers(self) -> None:
        headers, info = bp.build("chrome-win", extra={"accept-language": "de-DE,de;q=0.9",
                                                       "Referer": "https://search.example/"})
        assert headers["Accept-Language"] == "de-DE,de;q=0.9"            # replaced in place
        assert list(headers)[-1] == "Referer" and info["custom_headers"] == ["accept-language", "Referer"]

    @pytest.mark.parametrize("extra,needle", [
        ({"Cookie": "a=b"}, "not allowed"), ({"Authorization": "Bearer x"}, "not allowed"),
        ({"Host": "other.example"}, "host_header"), ({"Content-Type": "text/plain"}, "not allowed"),
        ({"Referer": "javascript:alert(1)"}, "http(s) URL"), ({"Accept": "a\r\nX-Injected: 1"}, "printable ASCII"),
        ({"X Bad": "1"}, "not allowed"),
    ])
    def test_refused_headers(self, extra, needle) -> None:  # noqa: ANN001
        with pytest.raises(ValueError, match=needle.replace("(", r"\(").replace(")", r"\)")):
            bp.build(extra=extra)

    def test_unknown_profile(self) -> None:
        with pytest.raises(ValueError, match="browser_profile"):
            bp.build("netscape")

    def test_undecodable_encodings_dropped(self, monkeypatch) -> None:  # noqa: ANN001
        monkeypatch.setattr(bp, "decodable_encodings", lambda: {"gzip", "deflate"})
        assert bp.build("chrome-win")[0]["Accept-Encoding"] == "gzip, deflate"

    def test_subresource(self) -> None:
        headers, _ = bp.build("chrome-win", subresource=True)
        assert headers["Accept"] == "*/*" and headers["Sec-Fetch-Dest"] == "empty"
        assert "Sec-Fetch-User" not in headers and "Upgrade-Insecure-Requests" not in headers


class TestActiveFetchProfiles:
    def test_headers_sent_in_profile_order(self, netjail, tor_svc) -> None:  # noqa: ANN001
        seen = {}
        netjail.responder = lambda m, url, kw: (seen.update(kw), make_response(url, 200, "<title>x</title>",
                                                                               content_type="text/html"))[1]
        out = tor_svc.active_fetch(URL, browser_profile="chrome-win", headers={"DNT": "1"})
        expected = bp.build("chrome-win", extra={"DNT": "1"})[0]
        assert list(seen["headers"].items()) == list(expected.items())
        data = out["results"]["fetch"]["data"]
        assert data["browser_profile"] == "chrome-win" and data["request_headers"]["DNT"] == "1"
        assert "TLS handshake" in data["profile_note"]

    def test_refused_header_sends_nothing(self, netjail, tor_svc) -> None:  # noqa: ANN001
        out = tor_svc.active_fetch(URL, headers={"Cookie": "session=1"})
        assert out["sent"] is False and "not allowed" in out["error"] and not netjail.calls

    def test_asset_hash_uses_subresource_headers(self, netjail, tor_svc) -> None:  # noqa: ANN001
        seen = {}
        netjail.responder = lambda m, url, kw: (seen.update(kw), make_response(url, 200, "x",
                                                                               content_type="text/javascript"))[1]
        out = tor_svc.asset_hash(URL + "app.js", user_agent=CHROME_MAC_131)
        assert seen["headers"]["Accept"] == "*/*" and seen["headers"]["sec-ch-ua-platform"] == '"macOS"'
        assert out["results"]["asset"]["data"]["browser_profile"] == "chrome (from user_agent)"
