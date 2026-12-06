"""Tracker / contact / indicator extraction."""

from __future__ import annotations

from conftest import make_response
from helpers import TARGET_DOMAIN
from stealthops import extract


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
        monkeypatch.setattr(svc, "_tor_fetch", lambda url, cap, **kw: {
            "response": resp, "body": body, "sha256": "0" * 64, "size": len(body), "truncated": False})
        out = svc.active_fetch(f"https://{TARGET_DOMAIN}/")
        data = out["results"]["fetch"]["data"]
        assert any(t["value"] == "G-AB12CD34EF" for t in data["trackers"])
        types = {(e["type"], e["value"]) for e in out["entities"]}
        assert ("tracker", "G-AB12CD34EF") in types and ("contact", "t.me/shopowner") in types
