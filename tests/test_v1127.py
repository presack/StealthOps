"""v1.1.27: OTX overhaul, urlscan tracker-ID search."""

from __future__ import annotations

import pytest
import requests

import entities as ent
import extract
import noise
from conftest import FakeTor, make_response
from service import StealthService
from test_safety_phase1 import FAKE_KEYS, TARGET_DOMAIN, TARGET_IP


def _pulse(i, name, author="someone", malware=(), adversary="", subs=1, attack=()):  # noqa: ANN001
    return {"id": f"p{i:04d}", "name": name, "author": {"username": author}, "created": "2026-01-01T00:00:00",
            "modified": "2026-02-01T00:00:00", "TLP": "white", "adversary": adversary,
            "malware_families": [{"display_name": m} for m in malware], "attack_ids": [{"id": a} for a in attack],
            "tags": ["x"], "indicator_count": 10, "subscriber_count": subs}


def _general(pulses, count=None, **extra):  # noqa: ANN001
    return {"pulse_info": {"count": len(pulses) if count is None else count, "pulses": pulses,
                           "related": {"other": {"adversary": ["APT Example"], "malware_families": ["Emotet"]}}},
            **extra}


@pytest.fixture
def svc(isolated_env, monkeypatch):  # noqa: ANN001
    for k, v in FAKE_KEYS.items():
        monkeypatch.setenv(k, v)
    return StealthService(tor_engine=FakeTor(up=True), load_keystore=False)


class TestOTX:
    def test_aggregator_pulses_do_not_raise_risk(self, netjail) -> None:  # noqa: ANN001
        from enrichment.providers import otx
        pulses = [_pulse(1, "Honeypot - Brute Force Indicators"), _pulse(2, "IOC Records Provided by Feed X")]
        netjail.responder = lambda m, url, kw: make_response(url, 200, _general(pulses, reputation=0))
        out = otx.run(TARGET_IP, "k")
        assert out["risk_level"] == "low" and out["aggregator_pulse_count"] == 2 and out["risk_note"]

    def test_curated_pulse_is_medium_and_ranked_first(self, netjail) -> None:  # noqa: ANN001
        from enrichment.providers import otx
        pulses = [_pulse(1, "Honeypot feed", subs=900), _pulse(2, "Emotet C2", malware=["Emotet"], subs=5)]
        netjail.responder = lambda m, url, kw: make_response(url, 200, _general(pulses))
        out = otx.run(TARGET_DOMAIN, "k")
        assert out["risk_level"] == "medium" and out["pulses"][0]["name"] == "Emotet C2"
        assert out["pulses"][0]["link"] == "https://otx.alienvault.com/pulse/p0002"
        assert out["related_adversaries"] == ["APT Example"] and out["related_malware_families"] == ["Emotet"]

    def test_clones_deduped_and_authors_counted(self, netjail) -> None:  # noqa: ANN001
        from enrichment.providers import otx
        pulses = [_pulse(i, "Same pulse", author="a", subs=i) for i in range(3)] + [_pulse(9, "Other", author="b")]
        netjail.responder = lambda m, url, kw: make_response(url, 200, _general(pulses))
        out = otx.run(TARGET_DOMAIN, "k")
        same = next(p for p in out["pulses"] if p["name"] == "Same pulse")
        assert out["distinct_pulses"] == 2 and same["copies"] == 3 and same["id"] == "p0002"
        assert out["top_pulse_names"].count("Same pulse") == 1
        assert out["pulse_authors"] == {"a": 1, "b": 1}

    def test_fifty_is_a_ceiling(self, netjail) -> None:  # noqa: ANN001
        from enrichment.providers import otx
        pulses = [_pulse(i, f"P{i}") for i in range(50)]

        def responder(m, url, kw):  # noqa: ANN001
            if "/search/pulses" in url:
                return make_response(url, 200, {"count": 83, "results": []})
            return make_response(url, 200, _general(pulses))
        netjail.responder = responder
        out = otx.run(TARGET_DOMAIN, "k")
        assert out["pulse_count_capped"] and out["pulse_count_display"] == "50+"
        assert out["pulse_search_hits"] == 83 and "approximate" in out["pulse_search_note"]

    def test_geo_fields_prefixed(self, netjail) -> None:  # noqa: ANN001
        from enrichment.providers import otx
        netjail.responder = lambda m, url, kw: make_response(url, 200, _general([], reputation=0, country_code="CA",
                                                                                 asn="AS852 TELUS"))
        out = otx.run(TARGET_IP, "k")
        assert out["otx_country_code"] == "CA" and out["otx_asn"] == "AS852 TELUS"
        assert "country_code" not in out and "asn" not in out

    def test_timeout_retried_once(self, netjail) -> None:  # noqa: ANN001
        from enrichment.providers import otx
        calls = []

        def responder(m, url, kw):  # noqa: ANN001
            calls.append(url)
            if len(calls) == 1:
                return requests.ReadTimeout("slow")
            return make_response(url, 200, _general([]))
        netjail.responder = responder
        assert "error" not in otx.run(TARGET_DOMAIN, "k") and len(calls) == 2

    def test_pulse_entities(self, netjail) -> None:  # noqa: ANN001
        from enrichment.providers import otx
        netjail.responder = lambda m, url, kw: make_response(url, 200, _general(
            [_pulse(1, "Emotet C2", malware=["Emotet"]), _pulse(2, "Honeypot feed")]))
        found = {e["value"]: e for e in ent.extract("otx", otx.run(TARGET_DOMAIN, "k")) if e["type"] == "pulse"}
        assert found["p0001"]["link"].endswith("/pulse/p0001") and "noise" not in found["p0001"]
        assert found["p0002"]["noise"] == "aggregator_pulse"

    def test_asn_disagreement_flagged(self) -> None:
        block = noise.assess(TARGET_IP, "ip", {"otx": {"data": {"otx_asn": "AS852 TELUS"}},
                                               "ipinfo": {"data": {"asn": "AS40676", "org": "AS40676 Psychz"}}})
        assert block["geo_disagreement"] == "OTX says AS852 TELUS, other providers say AS40676 Psychz: OTX's geolocation is its own view"


class TestUrlscanTrackers:
    @pytest.mark.parametrize("value,query,verified", [
        ("G-TEST1234AB", 'filename:"js?id=G-TEST1234AB"', True),
        ("GTM-TEST12", 'filename:"gtm.js?id=GTM-TEST12"', True),
        ("AW-123456789", 'filename:"js?id=AW-123456789"', True),
        ("ca-pub-1234567890123456", 'filename:"adsbygoogle.js?client=ca-pub-1234567890123456"', False),
        ("UA-1234-1", None, False),
    ])
    def test_query_mapping(self, value, query, verified) -> None:  # noqa: ANN001
        assert extract.urlscan_tracker_query(value) == (query, verified)

    def test_trackers_carry_pivot_query(self) -> None:
        found = extract.find_trackers("gtag('config','G-AB12CD34EF'); <!-- GTM-5XYZ12 -->")
        by = {t["value"]: t.get("urlscan_query") for t in found}
        assert by["G-AB12CD34EF"] == 'filename:"js?id=G-AB12CD34EF"' and by["GTM-5XYZ12"] == 'filename:"gtm.js?id=GTM-5XYZ12"'

    def test_bare_id_rewritten(self, netjail, svc) -> None:  # noqa: ANN001
        netjail.responder = lambda m, url, kw: make_response(url, 200, {"total": 2, "results": []})
        out = svc.urlscan_search("G-TEST1234AB")
        assert out["target"] == 'filename:"js?id=G-TEST1234AB"' and out["query_rewritten_from"] == "G-TEST1234AB"
        assert "filename%3A%22js%3Fid%3DG-TEST1234AB%22" in netjail.calls[0].url

    def test_unrewritable_tracker_zero_hits_warns(self, netjail, svc) -> None:  # noqa: ANN001
        netjail.responder = lambda m, url, kw: make_response(url, 200, {"total": 0, "results": []})
        out = svc.urlscan_search("UA-1234567-1")
        assert any("tracker-shaped query returned nothing" in w for w in out["warnings"])

    def test_normal_query_untouched(self, netjail, svc) -> None:  # noqa: ANN001
        netjail.responder = lambda m, url, kw: make_response(url, 200, {"total": 0, "results": []})
        out = svc.urlscan_search(f"domain:{TARGET_DOMAIN}")
        assert out["target"] == f"domain:{TARGET_DOMAIN}" and "query_rewritten_from" not in out
        assert not any("tracker-shaped" in w for w in out["warnings"])
