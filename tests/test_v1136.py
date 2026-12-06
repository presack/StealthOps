"""v1.1.36: research-instance feedback fixes (synthetic values only)."""

from __future__ import annotations

import base64
import csv
import hashlib
import json
import os
import time

import pytest

import budget
import cache
import cases
import decode
import evidence
import fingerprints as fp
import noise
from conftest import FakeTor, make_response
from service import StealthService, _platform_registrable, _shrink_to_fit
from test_safety_phase1 import FAKE_KEYS, TARGET_DOMAIN, TARGET_IP
from test_v1131 import _row, _saf
from test_v1132 import _banner


@pytest.fixture
def svc(isolated_env, monkeypatch):  # noqa: ANN001
    for k, v in FAKE_KEYS.items():
        monkeypatch.setenv(k, v)
    budget._reset_for_tests()
    return StealthService(tor_engine=FakeTor(up=True), load_keystore=False)


class TestFavicon:
    @pytest.mark.parametrize("data,ok", [
        (b"\x00\x00\x01\x00icon", True), (b"\x89PNG\r\n\x1a\nxx", True), (b"GIF89a..", True),
        (b"RIFF\x00\x00\x00\x00WEBPVP8", True), (b"<svg xmlns='http://www.w3.org/2000/svg'/>", True),
        (b"<html><title>404 Not Found</title></html>", False), (b"", False), (b"{\"error\":1}", False),
    ])
    def test_is_image(self, data, ok) -> None:  # noqa: ANN001
        assert fp.is_image(data) is ok

    def test_evidence_error_page_refused(self, netjail, svc) -> None:  # noqa: ANN001
        page = b"<html><title>404 Not Found</title></html>"
        sha = hashlib.sha256(page).hexdigest()
        evidence.save("asset_hash", f"https://{TARGET_DOMAIN}/favicon.ico", page, sha, False, {})
        out = svc.fingerprint_search("favicon", evidence_sha256=sha)
        assert "not an image" in out["error"] and netjail.calls == []


class TestReverseNoiseAndBusyPairs:
    def test_single_cloudflare_name_tags_noise(self, netjail, svc) -> None:  # noqa: ANN001
        netjail.responder = lambda m, url, kw: make_response(url, 200, _saf([_row("a.example"), _row("b.example")]))
        out = svc.reverse_lookup("ns", "amy.ns.cloudflare.com")
        assert out["target"] == "amy.ns.cloudflare.com" and out["target_type"] == "ns"
        assert {e["noise"] for e in out["entities"]} == {"shared_host"}
        assert {e["tier"] for e in out["entities"]} == {"context"}

    def test_distinct_pair_not_noise(self, netjail, svc) -> None:  # noqa: ANN001
        netjail.responder = lambda m, url, kw: make_response(url, 200, _saf([_row("both.example")]))
        out = svc.reverse_lookup("ns", "ns1.host.example, ns2.host.example")
        assert out["complete"] is True and not any(e.get("noise") for e in out["entities"])

    def test_overflowing_pair_switches_to_first_seen(self, netjail, svc) -> None:  # noqa: ANN001
        def responder(m, url, kw):  # noqa: ANN001
            if "time_first_after" in url:
                return make_response(url, 200, _saf([_row("new.example", first=1795000000)]))
            return make_response(url, 200, _saf([_row(f"old{i}.example") for i in range(3)]))
        netjail.responder = responder
        out = svc.reverse_lookup("ns", "ns1.host.example, ns2.host.example", seen_after="2026-11-01", max_results=3)
        assert out["strategy"].startswith("first_seen_after (auto")
        assert [e["value"] for e in out["entities"]] == ["new.example"] and out["complete"] is True
        assert any("time_first_after=1793491200" in c.url for c in netjail.calls)

    def test_incomplete_flag(self, netjail, svc) -> None:  # noqa: ANN001
        netjail.responder = lambda m, url, kw: make_response(url, 200, _saf([_row("x.example"), _row("y.example")]))
        out = svc.reverse_lookup("ns", "ns1.host.example, ns2.host.example", max_results=2)
        assert out["complete"] is False and out["warnings"][0].startswith("INCOMPLETE")


class TestCTNoise:
    def test_random_and_mass_issued_names(self, netjail, svc) -> None:  # noqa: ANN001
        rows = [{"id": 1, "issuer_name": 'C=US, O="Example CA, Inc.", CN=E1', "common_name": TARGET_DOMAIN,
                 "name_value": f"{TARGET_DOMAIN}\nwww.{TARGET_DOMAIN}", "not_before": "2026-09-01T00:00:00",
                 "not_after": "2026-12-01T00:00:00"},
                {"id": 2, "issuer_name": "C=US, O=Example CA, CN=E1", "common_name": f"www.{TARGET_DOMAIN}",
                 "name_value": f"www.{TARGET_DOMAIN}", "not_before": "2026-10-01T00:00:00",
                 "not_after": "2026-12-30T00:00:00"}]
        rows += [{"id": 10 + i, "issuer_name": "C=US, O=Example CA, CN=E1", "common_name": f"q{i}x.{TARGET_DOMAIN}",
                  "name_value": f"q{i}x.{TARGET_DOMAIN}", "not_before": "2026-10-01T00:00:00",
                  "not_after": "2026-12-30T00:00:00"} for i in range(60)]
        rows.append({"id": 99, "issuer_name": "C=US, O=Example CA, CN=E1", "common_name": f"xk7qz9wv3p.{TARGET_DOMAIN}",
                     "name_value": f"xk7qz9wv3p.{TARGET_DOMAIN}", "not_before": "2026-10-01T00:00:00",
                     "not_after": "2026-12-30T00:00:00"})
        netjail.responder = lambda m, url, kw: make_response(url, 200, rows)
        out = svc.ct_search(TARGET_DOMAIN, limit=500)
        ents = {e["value"]: e for e in out["entities"]}
        assert ents[f"xk7qz9wv3p.{TARGET_DOMAIN}"]["noise"] == "ct_mass_issuance"
        assert ents[f"q5x.{TARGET_DOMAIN}"]["noise"] == "ct_mass_issuance"
        assert "noise" not in ents[f"www.{TARGET_DOMAIN}"]  # on two certificates: a real host
        issuers = out["results"]["crtsh"]["data"]["issuers"]
        assert "Example CA, Inc." in issuers and not any(k.startswith('"') or k.endswith('"') for k in issuers)


class TestBaseline:
    def test_query_count_cap_and_both_rates(self, netjail, svc, monkeypatch) -> None:  # noqa: ANN001
        from enrichment.providers import dnsdb
        names = {f"198.51.100.{i}": ([f"r{i}.wild.example"] if i < 4 else [] if i < 12 else ["h.other.example"])
                 for i in range(20)}
        pool = list(names)

        def sample(asn, count, rng):  # noqa: ANN001
            batch = pool[:count]
            del pool[:count]
            return batch, None
        monkeypatch.setattr(svc, "_sample_ips", sample)
        monkeypatch.setattr(dnsdb, "ip_names", lambda ip, key, limit=200, since=None: {
            "source": "dnsdb", "ip": ip, "names": names[ip]})
        b = svc.baseline_check("*.wild.example", asn="64500", n=10, max_queries=20, observed="2/20")["baseline"]
        assert b["dnsdb_queries"] == 20 and b["max_queries"] == 20
        assert b["background_rate_all_ips"] == 0.2 and b["background_rate_ips_with_dns_data"] == 0.3333
        assert b["observed_basis"] == "all_ips" and b["background_rate"] == 0.2
        assert svc.baseline_check("x.example", asn="1", observed_basis="weird")["error"]


class TestShrink:
    def test_big_results_shrink_and_page(self) -> None:
        out = {"tool": "x", "results": {}, "entities": [{"value": f"h{i}.example", "relation": "r" * 400}
                                                         for i in range(200)],
               "entity_count": 200, "warnings": [], "truncated_fields": {}, "next_offset": None,
               "hits": [{"page": "p" * 3000} for _ in range(40)]}
        small = _shrink_to_fit(out, 0)
        size = len(json.dumps(small))
        assert size < 45_000 and len(small["hits"]) == 10 and small["truncated"] is True
        assert small["next_offset"] == len(small["entities"]) and "shrunk" in small["warnings"][-1]

    def test_small_results_untouched(self) -> None:
        out = {"tool": "x", "entities": [], "warnings": []}
        assert _shrink_to_fit(dict(out), 0) == out


class TestDecoderXorKeyVar:
    def test_repeating_key(self) -> None:
        key, data = b"k3y!", b'{"gate":"https://evil-target.example/g.php"}'
        enc = bytes(v ^ key[i % len(key)] for i, v in enumerate(data))
        js = (f'var e=atob("{base64.b64encode(key).decode()}"), t=atob("{base64.b64encode(enc).decode()}");'
              "for(var n=0;n<t.length;n++)o[n]=t.charCodeAt(n)^e.charCodeAt(n%e.length);")
        got = decode.public_view(decode.decode_payloads(js))
        assert got[0]["method"] == "xor_key_var" and got[0]["json"] is True
        assert got[0]["decoded"] == data.decode() and got[0]["key"] == "k3y!"


class TestBulkRows:
    def test_asn_normalized_geo_priority_and_errors(self, netjail, svc, monkeypatch) -> None:  # noqa: ANN001
        payloads = {
            "otx": {"source": "otx", "otx_asn": "ASNone ", "otx_country_code": "US"},
            "ipinfo": {"source": "ipinfo", "asn": "AS64500", "org": "Example Net", "country": "NL"},
            "virustotal": {"source": "virustotal", "asn": 64500, "country": "DE", "as_owner": "Example Net"},
            "greynoise": {"source": "greynoise", "error": "http 429: monthly limit"},
        }
        monkeypatch.setattr(svc.manager, "run_one", lambda t, p, passive_only=True: dict(payloads[p]))
        from test_v1133 import _wait
        st = _wait(svc, svc.bulk_lookup([TARGET_IP, "198.51.100.9"], providers=list(payloads)))
        row = st["rows"][0]
        assert row["asn"] == "AS64500" and row["country"] == "NL" and row["country_source"] == "ipinfo"
        assert any(w.startswith("greynoise failed on 2 of 2") for w in st["warnings"])

    def test_otx_asnone_dropped(self, netjail) -> None:  # noqa: ANN001
        from enrichment.providers import otx
        netjail.responder = lambda m, url, kw: make_response(url, 200, {
            "asn": "ASNone ", "country_code": "US", "pulse_info": {"count": 0, "pulses": []}})
        out = otx.run("198.51.100.9", "k")
        assert "otx_asn" in out and out["otx_asn"] is None


class TestShodanHistory:
    def test_whitespace_error_pages_and_strength(self, netjail, svc) -> None:  # noqa: ANN001
        a = _banner(port=22, ts="2026-09-01T00:00:00")
        b = _banner(port=22, ts="2026-10-01T00:00:00")
        for x, v in ((a, "8.9p1"), (b, "8.9p1\r\n")):
            x.pop("http"); x.pop("ssl"); x["product"] = "OpenSSH"; x["version"] = v
        err = _banner(ts="2026-10-02T00:00:00", title="404 Not Found", title_hash=555, html_hash=666)
        err["http"]["status"] = 404
        ok = _banner(ts="2026-10-03T00:00:00", title="Panel", title_hash=777, html_hash=888)
        netjail.responder = lambda m, url, kw: make_response(url, 200, {"data": [a, b, err, ok]})
        d = svc.shodan_history(TARGET_IP)["results"]["shodan"]["data"]
        assert len(d["ports"]["22/tcp"]) == 1
        qs = {q["query"]: q for q in d["pivot_queries"]}
        assert "http.title_hash:555" not in qs and "http.html:666" not in json.dumps(qs)
        assert qs["http.title_hash:777"]["strength"].startswith("weak: generic title")
        assert d["pivot_queries"][0]["strength"].startswith("strong")

    def test_generic_title_search_warns(self, netjail, svc) -> None:  # noqa: ANN001
        netjail.responder = lambda m, url, kw: make_response(url, 200, {"total": 0})
        out = svc.shodan_search(f"http.title_hash:{fp.mmh3_32('Welcome to nginx!')}", count_only=True)
        assert any("generic title" in w for w in out["warnings"])


class TestSmallFixes:
    def test_known_noise_reload_on_change(self, isolated_env, monkeypatch, tmp_path) -> None:  # noqa: ANN001
        path = tmp_path / "noise.txt"
        path.write_text("domain first.example  # a\n", encoding="utf-8")
        monkeypatch.setenv("STEALTHOPS_KNOWN_NOISE", str(path))
        assert noise.known_noise_reason("x.first.example")
        path.write_text("second.example\n", encoding="utf-8")  # bare name = domain entry
        os.utime(path, (time.time() + 5, time.time() + 5))
        assert noise.known_noise_reason("x.second.example") and not noise.known_noise_reason("x.first.example")

    def test_tranco_window(self, netjail, monkeypatch) -> None:  # noqa: ANN001
        from enrichment.providers import tranco
        ranks = [{"date": f"2026-{m:02d}-{d:02d}", "rank": 1000 + d} for m in (10, 11) for d in range(1, 29)]
        netjail.responder = lambda m, url, kw: make_response(url, 200, {"ranks": ranks})
        got = tranco.REAL_RANK("rank-test.example")
        assert got["days_ranked_30d"] <= 30 and got["date"] == "2026-11-28"

    def test_export_defangs_text_no_bom_utc(self, netjail, svc, tmp_path) -> None:  # noqa: ANN001
        svc.case_open("Op Synthetic")
        svc.case_add([f"drop.{TARGET_DOMAIN}"], tier="detect", note=f"seen on https://{TARGET_DOMAIN}/x via 192.0.2.5")
        out = svc.export("Op Synthetic", format="csv", defang=True)
        path = out["export"]["path"]
        raw = open(path, "rb").read()
        assert not raw.startswith(b"\xef\xbb\xbf") and path.endswith("Z.csv")
        text = raw.decode()
        assert f"https://{TARGET_DOMAIN}" not in text and "192.0.2.5" not in text and "192[.]0[.]2[.]5" in text

    def test_local_route_and_registry_flag(self, netjail, svc) -> None:  # noqa: ANN001
        out = svc.case_list()
        assert "evidence" in out["route"]["network"] and "cases" in out["route"]["network"]
        assert "registry_via_tor" in out["route"]

    def test_platform_registrable(self) -> None:
        assert _platform_registrable("a.cust.edgeone.dev") == "cust.edgeone.dev"
        assert _platform_registrable("cust.pages.dev") == "cust.pages.dev"
        assert _platform_registrable(f"www.{TARGET_DOMAIN}") is None

    def test_cache_put_reports_failure(self, isolated_env, monkeypatch) -> None:  # noqa: ANN001
        assert cache.put("k", "scope", {"a": 1}) is True
        monkeypatch.setattr(cache, "_open", lambda: (_ for _ in ()).throw(OSError("disk full")))
        assert cache.put("k", "scope", {"a": 1}) is False and "disk full" in cache.last_error
