"""v3 .onion addresses in active_fetch / asset_hash (v1.1.62)."""

from __future__ import annotations

import base64
import hashlib

import pytest
import requests

from conftest import FakeTor, make_response
from helpers import TARGET_DOMAIN
from stealthops import onion
from stealthops.service import StealthService, active_tools


def _v3(seed: bytes) -> str:
    """A well-formed synthetic v3 address (random key, correct checksum)."""
    pubkey = hashlib.sha256(seed).digest()
    check = hashlib.sha3_256(b".onion checksum" + pubkey + b"\x03").digest()[:2]
    return base64.b32encode(pubkey + check + b"\x03").decode().lower() + ".onion"


ONION = _v3(b"stealthops synthetic onion one")
OTHER = _v3(b"stealthops synthetic onion two")
CLEARNET = f"https://{TARGET_DOMAIN}/tos"


@pytest.fixture
def tor_svc(isolated_env):  # noqa: ANN001
    return StealthService(tor_engine=FakeTor(up=True), load_keystore=False, allow_active=True)


def _html(url: str, body: str, **headers: str) -> requests.Response:
    resp = make_response(url, 200, f"<html><head><title>t</title></head><body>{body}</body></html>",
                         content_type="text/html")
    resp.headers.update(headers)
    return resp


class TestAddress:
    def test_v3_checksum(self):
        assert onion.check_v3(ONION) is None and onion.check_v3("www." + ONION) is None
        broken = ("b" if ONION[0] != "b" else "c") + ONION[1:]
        assert "checksum" in onion.check_v3(broken)
        assert "v2" in onion.check_v3("abcdefghij234567.onion")
        assert onion.check_v3("abc.onion")

    def test_find_onions(self):
        text = f"mirror: http://{ONION.upper()}/ and {OTHER} and {'a' * 56}.onion"
        assert onion.find_onions(text) == [ONION, OTHER]  # the invalid one is dropped


class TestFetch:
    def test_onion_fetched_through_tor_with_long_timeout(self, netjail, tor_svc):  # noqa: ANN001
        seen = {}
        netjail.responder = lambda m, url, kw: (seen.update(kw), _html(url, "hello"))[1]
        out = tor_svc.active_fetch(f"http://{ONION}/")
        data = out["results"]["fetch"]["data"]
        assert not out.get("error") and data["onion"] is True and len(data["attempts"]) == 1
        assert seen["timeout"] == active_tools.ONION_FETCH_TIMEOUT
        assert seen["proxies"]["http"].startswith("socks5h://")
        assert out["route"]["onion"] is True and out["route"]["exit_ip"] is None
        assert netjail.calls and all(c.kind == "http" for c in netjail.calls)  # no local DNS

    @pytest.mark.parametrize("url", ["http://abcdefghij234567.onion/", "http://abc.onion/",
                                     "http://printer.local/", "http://x.internal/", "http://localhost/"])
    def test_refused(self, netjail, tor_svc, url):  # noqa: ANN001
        out = tor_svc.active_fetch(url)
        assert out["error"].startswith("refused") and out["sent"] is False and netjail.calls == []

    def test_one_retry_on_new_circuit(self, netjail, tor_svc):  # noqa: ANN001
        calls = []

        def responder(m, url, kw):  # noqa: ANN001
            calls.append(kw["proxies"]["http"])
            if len(calls) == 1:
                raise requests.exceptions.ConnectTimeout("timed out")
            return _html(url, "late")
        netjail.responder = responder
        out = tor_svc.active_fetch(f"http://{ONION}/")
        data = out["results"]["fetch"]["data"]
        assert [a["ok"] for a in data["attempts"]] == [False, True]
        assert data["attempts"][1]["circuit"] == "one-off (onion retry)"
        assert any("new circuit" in w for w in out["warnings"])

    def test_gives_up_after_two(self, netjail, tor_svc):  # noqa: ANN001
        def responder(m, url, kw):  # noqa: ANN001
            raise requests.exceptions.ConnectTimeout("timed out")
        netjail.responder = responder
        out = tor_svc.asset_hash(f"http://{ONION}/logo.png")
        assert out["error_class"] == "timeout" and out["onion"] is True and len(out["attempts"]) == 2
        assert "offline" in out["hint"]

    def test_clearnet_no_retry(self, netjail, tor_svc):  # noqa: ANN001
        n = []

        def responder(m, url, kw):  # noqa: ANN001
            n.append(1)
            raise requests.exceptions.ConnectTimeout("timed out")
        netjail.responder = responder
        out = tor_svc.active_fetch(f"https://{TARGET_DOMAIN}/")
        assert out["error_class"] == "timeout" and len(n) == 1 and "onion" not in out


class TestAdvertised:
    def test_clearnet_page_lists_onions(self, netjail, tor_svc):  # noqa: ANN001
        netjail.responder = lambda m, url, kw: _html(url, f"Tor mirror: {ONION}", **{"Onion-Location": f"http://{OTHER}/"})
        out = tor_svc.active_fetch(CLEARNET)
        data = out["results"]["fetch"]["data"]
        assert {n["host"] for n in data["onion_addresses"]} == {ONION, OTHER}
        assert data["onion_location"] == f"http://{OTHER}/"
        assert {e["value"] for e in out["entities"] if "onion address" in e["relation"]} == {ONION, OTHER}

    def test_verification_matches_saved_page(self, netjail, tor_svc):  # noqa: ANN001
        netjail.responder = lambda m, url, kw: _html(url, f"Tor mirror: {ONION}" if TARGET_DOMAIN in url else "onion")
        tor_svc.active_fetch(CLEARNET)
        out = tor_svc.active_fetch(f"http://{ONION}/", advertised_on=CLEARNET)
        ver = out["results"]["fetch"]["data"]["onion_verification"]
        assert ver["matched"] is True and ver["basis"] == "page text" and ver["evidence_record"]

    def test_verification_mismatch_and_missing(self, netjail, tor_svc):  # noqa: ANN001
        netjail.responder = lambda m, url, kw: _html(url, f"Tor mirror: {OTHER}")
        missing = tor_svc.active_fetch(f"http://{ONION}/", advertised_on=CLEARNET)
        assert missing["results"]["fetch"]["data"]["onion_verification"]["matched"] is None
        tor_svc.active_fetch(CLEARNET)
        out = tor_svc.active_fetch(f"http://{ONION}/", advertised_on=CLEARNET)
        assert out["results"]["fetch"]["data"]["onion_verification"]["matched"] is False
        assert any("does not name" in w for w in out["warnings"])

    def test_verification_prefers_exact_page(self, netjail, tor_svc):  # noqa: ANN001
        sub = CLEARNET.rstrip("/") + "/about/pgp"
        netjail.responder = lambda m, url, kw: _html(url, "nothing here", **{"Onion-Location": f"http://{ONION}/"})
        tor_svc.active_fetch(sub)  # only another page of the site is saved: site-wide header matches
        out = tor_svc.active_fetch(f"http://{ONION}/", advertised_on=CLEARNET)
        ver = out["results"]["fetch"]["data"]["onion_verification"]
        assert ver["matched"] is True and ver["matched_url"] == sub and ver["exact_url"] is False and ver["note"]
        tor_svc.active_fetch(CLEARNET)
        tor_svc.active_fetch(sub)  # newer, but not the exact page
        ver = tor_svc.active_fetch(f"http://{ONION}/", advertised_on=CLEARNET)["results"]["fetch"]["data"][
            "onion_verification"]
        assert ver["exact_url"] is True and ver["matched_url"].rstrip("/") == CLEARNET.rstrip("/") and "note" not in ver
