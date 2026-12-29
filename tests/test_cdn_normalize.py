"""Page hashes without Cloudflare's injected Web Analytics beacon; Safari / firefox-mac profiles."""

from __future__ import annotations

import hashlib

import pytest

from conftest import FakeTor, make_response
from helpers import TARGET_DOMAIN
from stealthops import browser_profiles as bp, fingerprints
from stealthops.service import StealthService

TOKEN = "0123456789abcdef0123456789abcdef"
PAGE = "<html><head><title>Panel</title></head><body>ok\n{beacon}</body></html>"


def beacon(ray: str = "8f00000000000001") -> str:
    return ('<script defer src="https://static.cloudflareinsights.com/beacon.min.js/vcd15cbe7772f49c399c6a5babf2'
            '2c1241717689176015" integrity="sha512-AAAA==" data-cf-beacon=\'{"rayId":"' + ray + '","version":'
            '"2024.11.0","token":"' + TOKEN + '","r":1,"server_timing":{"name":{"cfCacheStatus":true}}}\' '
            'crossorigin="anonymous"></script>')


PLAIN = PAGE.format(beacon="").encode()


@pytest.fixture
def tor_svc(isolated_env):  # noqa: ANN001
    return StealthService(tor_engine=FakeTor(up=True), load_keystore=False, allow_active=True)


class TestNormalize:
    def test_removes_injected_beacon_only(self) -> None:
        body = PAGE.format(beacon=beacon()).encode()
        out, removed, nbytes = fingerprints.normalize_body(body)
        assert out == PLAIN and removed == ["cloudflare_web_analytics_beacon"] and nbytes == len(body) - len(PLAIN)

    @pytest.mark.parametrize("eol", ["\n", "\r\n"])
    def test_line_break_cloudflare_adds_is_removed(self, eol) -> None:  # noqa: ANN001
        # Cloudflare inserts "<script ...></script>" plus one line break before </body>
        original = f"<html><body>ok{eol}<div>x</div>{eol}</body>{eol}</html>".encode()
        served = original.replace(b"</body>", (beacon() + eol).encode() + b"</body>")
        out, removed, nbytes = fingerprints.normalize_body(served)
        assert out == original and nbytes == len(served) - len(original)
        assert removed == ["cloudflare_web_analytics_beacon"]

    def test_only_one_line_break_removed(self) -> None:
        original = b"<html><body>ok\n\n</body></html>"
        served = original.replace(b"</body>", (beacon() + "\n").encode() + b"</body>")
        assert fingerprints.normalize_body(served)[0] == original

    def test_owner_snippet_and_attribute_order(self) -> None:
        snippet = ("<script data-cf-beacon='{\"token\": \"" + TOKEN + "\"}' defer "
                   "src='https://static.cloudflareinsights.com/beacon.min.js'></script>")
        assert fingerprints.normalize_body(PAGE.format(beacon=snippet).encode())[0] == PLAIN

    def test_other_scripts_untouched(self) -> None:
        body = PAGE.format(beacon='<script src="https://cdn.example/beacon.min.js"></script>').encode()
        assert fingerprints.normalize_body(body) == (body, [], 0)

    def test_rewrites_reported(self) -> None:
        body = b'<a class="__cf_email__" data-cfemail="0011">[email&#160;protected]</a>'
        assert fingerprints.cdn_rewrites(body) == ["cloudflare_email_obfuscation"]


class TestActiveFetch:
    def _serve(self, netjail, ray: str | None) -> None:  # noqa: ANN001
        page = PAGE.format(beacon=beacon(ray) if ray else "")
        netjail.responder = lambda m, url, kw: make_response(url, 200, page, content_type="text/html")

    def test_same_normalized_hash_across_fetches(self, netjail, tor_svc) -> None:  # noqa: ANN001
        hashes = []
        for ray in ("8f00000000000001", "8f00000000000002", None):
            self._serve(netjail, ray)
            d = tor_svc.active_fetch(f"https://{TARGET_DOMAIN}/", save_evidence=False)["results"]["fetch"]["data"]
            hashes.append((d["body_sha256"], d["body_sha256_normalized"]))
        assert len({raw for raw, _ in hashes}) == 3                      # raw differs per request / client
        assert {n for _, n in hashes} == {hashlib.sha256(PLAIN).hexdigest()}
        assert hashes[2][0] == hashes[2][1]                               # nothing injected: both the same

    def test_block_fingerprints_and_token(self, netjail, tor_svc) -> None:  # noqa: ANN001
        self._serve(netjail, "8f00000000000001")
        out = tor_svc.active_fetch(f"https://{TARGET_DOMAIN}/", save_evidence=False)
        d = out["results"]["fetch"]["data"]
        assert d["normalized"]["removed"] == ["cloudflare_web_analytics_beacon"]
        assert d["fingerprints"]["html_hash_normalized"] == fingerprints.html_hash(PLAIN)
        assert len(d["fingerprints"]["shodan_queries"]) == 3
        assert any(e["value"] == TOKEN for e in out["entities"])          # token still a tracker pivot

    def test_origin_check_compares_normalized(self, netjail, tor_svc) -> None:  # noqa: ANN001
        self._serve(netjail, "8f00000000000003")
        out = tor_svc.active_fetch("https://1.0.0.1/", host_header=TARGET_DOMAIN, verify_tls=False,
                                   save_evidence=False)
        oc = out["results"]["fetch"]["data"]["origin_check"]
        assert oc["body_sha256_normalized"] == hashlib.sha256(PLAIN).hexdigest()
        assert "body_sha256_normalized" in oc["note"]


class TestProfileUpdates:
    def test_safari_and_firefox_mac(self) -> None:
        assert f"Version/{bp.SAFARI_VERSION} Safari" in bp.build("safari-mac")[0]["User-Agent"]
        ua = bp.build("firefox-mac")[0]["User-Agent"]
        assert "Macintosh; Intel Mac OS X 10.15; rv:" in ua and bp.family(ua) == "firefox"
