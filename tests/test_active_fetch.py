"""active_fetch options for scripted live checks: redirects not followed, self-signed TLS with the
certificate as evidence, machine-readable error classes, evidence tags, and use from several threads."""

from __future__ import annotations

import datetime as dt
import ipaddress
import threading
from concurrent.futures import ThreadPoolExecutor

import pytest
import requests

from conftest import FakeTor, make_response
from helpers import TARGET_DOMAIN, is_read_only
from stealthops import service as service_mod
from stealthops.service import active_tools
from stealthops.service import StealthService

URL = f"https://{TARGET_DOMAIN}/"
PAGE = "<html><head><title>Panel</title></head><body>ok</body></html>"


@pytest.fixture
def tor_svc(isolated_env):  # noqa: ANN001
    return StealthService(tor_engine=FakeTor(up=True), load_keystore=False, allow_active=True)


def _page(url: str, status: int = 200, **headers: str) -> requests.Response:
    resp = make_response(url, status, PAGE, content_type="text/html")
    resp.headers.update(headers)
    return resp


class TestRedirects:
    def test_first_answer_when_not_following(self, netjail, tor_svc) -> None:  # noqa: ANN001
        seen = {}

        def responder(m, url, kw):  # noqa: ANN001
            seen.update(kw)
            return _page(url, 302, location="/login")
        netjail.responder = responder
        out = tor_svc.active_fetch(URL, follow_redirects=False)
        d = out["results"]["fetch"]["data"]
        assert seen["allow_redirects"] is False and seen["verify"] is True
        assert d["status_code"] == 302 and d["location"] == "/login" and d["redirects_followed"] is False
        assert not out.get("error") and "error_class" not in out

    def test_default_still_follows(self, netjail, tor_svc) -> None:  # noqa: ANN001
        seen = {}
        netjail.responder = lambda m, url, kw: (seen.update(kw), _page(url))[1]
        tor_svc.active_fetch(URL)
        assert seen["allow_redirects"] is True


def _self_signed_der() -> bytes:
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(x509.oid.NameOID.COMMON_NAME, "panel.evil-target.example")])
    now = dt.datetime(2026, 1, 1, tzinfo=dt.timezone.utc)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
            .serial_number(0x1234ABCD).not_valid_before(now).not_valid_after(now + dt.timedelta(days=365))
            .add_extension(x509.SubjectAlternativeName([x509.DNSName("panel.evil-target.example"),
                                                        x509.IPAddress(ipaddress.ip_address("198.51.100.7"))]),
                           critical=False)
            .sign(key, hashes.SHA256()))
    return cert.public_bytes(serialization.Encoding.DER)


class TestTls:
    def test_certificate_read_from_the_connection(self) -> None:
        import hashlib
        der = _self_signed_der()

        class Sock:
            def getpeercert(self, binary_form=False):  # noqa: ANN001
                return der if binary_form else {}

        class Raw:
            _connection = type("Conn", (), {"sock": Sock()})()
        resp = requests.Response()
        resp.raw = Raw()
        cert = service_mod._peer_certificate(resp)
        assert cert["sha256"] == hashlib.sha256(der).hexdigest() and cert["self_signed"] is True
        assert cert["subject"] == cert["issuer"] == "CN=panel.evil-target.example"
        assert cert["san"] == ["panel.evil-target.example", "198.51.100.7"] and cert["serial"] == "1234abcd"
        assert cert["not_after"] == "2027-01-01T00:00:00Z"
        assert service_mod._peer_certificate(requests.Response()) is None  # no connection: nothing, no error

    def test_unverified_fetch_reports_certificate(self, netjail, tor_svc, monkeypatch) -> None:  # noqa: ANN001
        seen = {}
        netjail.responder = lambda m, url, kw: (seen.update(kw), _page(url))[1]
        # patched where active_fetch looks it up (the active_tools mixin module)
        monkeypatch.setattr(active_tools, "_peer_certificate", lambda resp: {"sha256": "ab" * 32, "self_signed": True})
        out = tor_svc.active_fetch("https://149.112.112.112/", verify_tls=False)
        d = out["results"]["fetch"]["data"]
        assert seen["verify"] is False and d["tls_verified"] is False
        assert d["certificate"]["sha256"] == "ab" * 32 and d["title"] == "Panel"
        assert any("TLS not verified" in w for w in out["warnings"])
        assert d["evidence"]["saved"]


class TestErrorClasses:
    @pytest.mark.parametrize("exc, cls", [
        (requests.exceptions.ConnectionError("SOCKSHTTPSConnectionPool: Failed to establish a new connection: "
                                             "0x05: Connection refused"), "connection_refused"),
        (requests.exceptions.ConnectionError("Failed to establish a new connection: 0x06: TTL expired"), "timeout"),
        (requests.exceptions.ReadTimeout("read timed out"), "timeout"),
        (requests.exceptions.SSLError("certificate verify failed: self-signed certificate"), "tls_error"),
        (requests.exceptions.ConnectionError("0x04: Host unreachable"), "unreachable"),
        (requests.exceptions.TooManyRedirects("Exceeded 5 redirects."), "http_error"),
    ])
    def test_failures_are_classified(self, netjail, tor_svc, exc, cls) -> None:  # noqa: ANN001
        def boom(m, url, kw):  # noqa: ANN001
            raise exc
        netjail.responder = boom
        out = tor_svc.active_fetch(URL)
        assert out["error_class"] == cls and out["error"].startswith(cls) and out["sent"] is True

    def test_unusual_port_hint(self, netjail, tor_svc) -> None:  # noqa: ANN001
        def boom(m, url, kw):  # noqa: ANN001
            raise requests.exceptions.ConnectionError("0x01: General SOCKS server failure")
        netjail.responder = boom
        out = tor_svc.active_fetch(f"http://{TARGET_DOMAIN}:8081/")
        assert out["error_class"] == "unreachable" and "port 8081" in out["detail"]

    def test_http_error_still_returns_the_page(self, netjail, tor_svc) -> None:  # noqa: ANN001
        netjail.responder = lambda m, url, kw: _page(url, 404)
        out = tor_svc.active_fetch(URL)
        assert out["error_class"] == "http_error" and out["results"]["fetch"]["data"]["status_code"] == 404

    def test_tor_down_sends_nothing(self, netjail, isolated_env) -> None:  # noqa: ANN001
        svc = StealthService(tor_engine=FakeTor(up=False), load_keystore=False, allow_active=True)
        out = svc.active_fetch(URL)
        assert out["error_class"] == "tor_unavailable" and out["sent"] is False and not netjail.calls

    def test_tor_dying_mid_fetch_blames_tor(self, netjail, isolated_env) -> None:  # noqa: ANN001
        tor = FakeTor(up=True)
        tor.is_proxy_running = lambda: False
        svc = StealthService(tor_engine=tor, load_keystore=False, allow_active=True)

        def refused(m, url, kw):  # noqa: ANN001
            raise requests.exceptions.ConnectionError("[WinError 10061] actively refused (127.0.0.1:9150)")
        netjail.responder = refused
        out = svc.active_fetch(URL)
        assert out["error_class"] == "tor_unavailable" and out["sent"] is False


class TestEvidenceTagsAndThreads:
    def test_tagged_run_listed_together(self, netjail, tor_svc) -> None:  # noqa: ANN001
        netjail.responder = lambda m, url, kw: _page(url)
        tag = "cycle 2026-12-06T13:48Z"
        tor_svc.active_fetch(URL, evidence_tag=tag)
        tor_svc.active_fetch(URL + "login", evidence_tag=tag)
        tor_svc.active_fetch(URL + "other")
        listed = tor_svc.evidence_list(tag=tag)["results"]["evidence"]["data"]["records"]
        assert len(listed) == 2 and all(r["tag"] == tag for r in listed)
        assert tor_svc.evidence_list()["total"] == 3

    def test_four_workers(self, netjail, tor_svc) -> None:  # noqa: ANN001
        lock = threading.Lock()
        active, peak = [0], [0]

        def responder(m, url, kw):  # noqa: ANN001
            with lock:
                active[0] += 1
                peak[0] = max(peak[0], active[0])
            try:
                threading.Event().wait(0.02)
                return _page(url)
            finally:
                with lock:
                    active[0] -= 1
        netjail.responder = responder
        urls = [f"https://h{i}.{TARGET_DOMAIN}/" for i in range(12)]
        with ThreadPoolExecutor(max_workers=4) as pool:
            outs = list(pool.map(lambda u: tor_svc.active_fetch(u, evidence_tag="threads"), urls))
        assert all(o["results"]["fetch"]["data"]["requested_url"] == u for o, u in zip(outs, urls))
        assert peak[0] > 1  # really concurrent
        assert tor_svc.tor.verify_calls >= 12  # each call checked Tor before sending
        records = tor_svc.evidence_list(tag="threads", limit=50)["results"]["evidence"]["data"]["records"]
        assert sorted(r["url"] for r in records) == sorted(urls)


class TestActiveGate:
    def test_off_by_default_sends_nothing(self, netjail, isolated_env) -> None:  # noqa: ANN001
        tor = FakeTor(up=True)
        svc = StealthService(tor_engine=tor, load_keystore=False)  # a script that just imports StealthOps
        for out in (svc.active_fetch(URL), svc.asset_hash(URL + "favicon.ico", save_evidence=True)):
            assert out["error"] == out["error_class"] == "active_disabled" and out["sent"] is False
        assert not netjail.calls and tor.verify_calls == 0  # not even the Tor check
        assert svc.evidence_list()["total"] == 0

    def test_mcp_server_passes_its_flag(self) -> None:
        import inspect
        from stealthops import mcp_server
        assert "allow_active=bool(args.allow_active)" in inspect.getsource(mcp_server.main)


SIGN_IN = "Sign in — Example Portal"  # U+2014


class TestCharset:
    def _serve(self, netjail, body: bytes, ctype: str) -> None:  # noqa: ANN001
        def responder(m, url, kw):  # noqa: ANN001
            resp = make_response(url, 200, body, content_type=ctype)
            resp.encoding = "ISO-8859-1"  # what requests assumes for text/* without a charset
            return resp
        netjail.responder = responder

    def test_utf8_without_declared_charset(self, netjail, tor_svc) -> None:  # noqa: ANN001
        self._serve(netjail, f"<html><head><title>{SIGN_IN}</title></head></html>".encode(), "text/html")
        d = tor_svc.active_fetch(URL)["results"]["fetch"]["data"]
        assert d["title"] == SIGN_IN and d["encoding"] == {"name": "utf-8", "source": "valid utf-8"}

    def test_declared_charsets(self) -> None:
        cp = f"<html><head><meta charset=\"windows-1252\"><title>{SIGN_IN}</title>".encode("cp1252")
        text, enc = service_mod._decode_page(cp, "text/html")
        assert SIGN_IN in text and enc == {"name": "cp1252", "source": "meta charset"}
        text, enc = service_mod._decode_page(SIGN_IN.encode("utf-8"), "text/html; charset=UTF-8")
        assert text == SIGN_IN and enc["source"] == "content-type header"
        latin = "café".encode("latin-1")
        assert service_mod._decode_page(latin, "text/html")[1]["source"] in ("detected", "fallback")
        assert service_mod._decode_page(b"x", "text/html; charset=no-such-codec")[1]["source"] == "valid utf-8"


class TestUserAgentAndTags:
    def test_user_agent_per_call(self, netjail, tor_svc) -> None:  # noqa: ANN001
        seen = {}
        netjail.responder = lambda m, url, kw: (seen.update(kw), _page(url))[1]
        out = tor_svc.active_fetch(URL, user_agent="Mozilla/5.0 (iPhone; CPU iPhone OS 17_0 like Mac OS X)")
        assert seen["headers"]["User-Agent"].startswith("Mozilla/5.0 (iPhone")
        assert out["results"]["fetch"]["data"]["user_agent"].startswith("Mozilla/5.0 (iPhone")
        tor_svc.active_fetch(URL)
        assert "Firefox" in seen["headers"]["User-Agent"]  # default unchanged
        n = len(netjail.calls)
        bad = tor_svc.active_fetch(URL, user_agent="x\r\nX-Injected: 1")
        assert bad["sent"] is False and "user_agent" in bad["error"] and len(netjail.calls) == n

    def test_tag_prefix(self, netjail, tor_svc) -> None:  # noqa: ANN001
        netjail.responder = lambda m, url, kw: _page(url)
        for tag in ("tracker-a run 1", "tracker-a run 2", "tracker-b run 1"):
            tor_svc.active_fetch(URL, evidence_tag=tag)
        rows = tor_svc.evidence_list(tag_prefix="tracker-a ")["results"]["evidence"]["data"]["records"]
        assert sorted(r["tag"] for r in rows) == ["tracker-a run 1", "tracker-a run 2"]


class TestAssetCopy:
    def test_read_only_copy_with_matching_hash(self, netjail, tor_svc, tmp_path) -> None:  # noqa: ANN001
        import hashlib
        import os
        bundle = b"console.log('build 1')"
        netjail.responder = lambda m, url, kw: make_response(url, 200, bundle, content_type="application/javascript")
        url = URL + "assets/index-Ab12Cd34.js?v=1767225600"
        out = tor_svc.asset_hash(url, save_evidence=True, copy_to=str(tmp_path / "builds"))
        d = out["results"]["asset"]["data"]
        copy = d["copy"]
        assert copy["path"].endswith("index-Ab12Cd34.js") and copy["sha256_verified"] and copy["read_only"]
        with open(copy["path"], "rb") as fh:
            assert hashlib.sha256(fh.read()).hexdigest() == d["sha256"] == hashlib.sha256(bundle).hexdigest()
        assert is_read_only(copy["path"])
        assert os.path.exists(d["evidence"]["body_path"])  # the evidence store's own read-only blob
        again = tor_svc.asset_hash(url, copy_to=str(tmp_path / "builds"))["results"]["asset"]["data"]["copy"]
        assert again["path"] == copy["path"]  # same bytes: reused
        netjail.responder = lambda m, url, kw: make_response(url, 200, b"changed", content_type="application/javascript")
        other = tor_svc.asset_hash(url, copy_to=str(tmp_path / "builds"))["results"]["asset"]["data"]["copy"]
        assert other["path"] != copy["path"] and other["sha256_verified"]  # never overwritten
        for p in (copy["path"], other["path"]):
            os.chmod(p, 0o600)  # let pytest clean up
