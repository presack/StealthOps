"""AlienVault OTX adapter."""

from __future__ import annotations

import requests

from conftest import make_response
from helpers import TARGET_DOMAIN, TARGET_IP
from stealthops import entities as ent, noise


def _pulse(i, name, author="someone", malware=(), adversary="", subs=1, attack=()):  # noqa: ANN001
    return {"id": f"p{i:04d}", "name": name, "author": {"username": author}, "created": "2026-01-01T00:00:00",
            "modified": "2026-02-01T00:00:00", "TLP": "white", "adversary": adversary,
            "malware_families": [{"display_name": m} for m in malware], "attack_ids": [{"id": a} for a in attack],
            "tags": ["x"], "indicator_count": 10, "subscriber_count": subs}


def _general(pulses, count=None, **extra):  # noqa: ANN001
    return {"pulse_info": {"count": len(pulses) if count is None else count, "pulses": pulses,
                           "related": {"other": {"adversary": ["APT Example"], "malware_families": ["Emotet"]}}},
            **extra}


class TestOTX:
    def test_aggregator_pulses_are_not_a_flag(self, netjail) -> None:  # noqa: ANN001
        from stealthops.enrichment.providers import otx
        pulses = [_pulse(1, "Honeypot - Brute Force Indicators"), _pulse(2, "IOC Records Provided by Feed X")]
        netjail.responder = lambda m, url, kw: make_response(url, 200, _general(pulses, reputation=0))
        out = otx.run(TARGET_IP, "k")
        from stealthops import flags
        assert flags.provider_flags("otx", out) == [] and out["aggregator_pulse_count"] == 2 and out["pulse_note"]

    def test_curated_pulse_is_flagged_and_ranked_first(self, netjail) -> None:  # noqa: ANN001
        from stealthops.enrichment.providers import otx
        pulses = [_pulse(1, "Honeypot feed", subs=900), _pulse(2, "Emotet C2", malware=["Emotet"], subs=5)]
        netjail.responder = lambda m, url, kw: make_response(url, 200, _general(pulses))
        out = otx.run(TARGET_DOMAIN, "k")
        from stealthops import flags
        assert flags.provider_flags("otx", out)[0]["text"] == "in 1 curated pulse" and out["pulses"][0]["name"] == "Emotet C2"
        assert out["pulses"][0]["link"] == "https://otx.alienvault.com/pulse/p0002"
        assert out["related_adversaries"] == ["APT Example"] and out["related_malware_families"] == ["Emotet"]

    def test_clones_deduped_and_authors_counted(self, netjail) -> None:  # noqa: ANN001
        from stealthops.enrichment.providers import otx
        pulses = [_pulse(i, "Same pulse", author="a", subs=i) for i in range(3)] + [_pulse(9, "Other", author="b")]
        netjail.responder = lambda m, url, kw: make_response(url, 200, _general(pulses))
        out = otx.run(TARGET_DOMAIN, "k")
        same = next(p for p in out["pulses"] if p["name"] == "Same pulse")
        assert out["distinct_pulses"] == 2 and same["copies"] == 3 and same["id"] == "p0002"
        assert out["top_pulse_names"].count("Same pulse") == 1
        assert out["pulse_authors"] == {"a": 1, "b": 1}

    def test_fifty_is_a_ceiling(self, netjail) -> None:  # noqa: ANN001
        from stealthops.enrichment.providers import otx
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
        from stealthops.enrichment.providers import otx
        netjail.responder = lambda m, url, kw: make_response(url, 200, _general([], reputation=0, country_code="CA",
                                                                                 asn="AS852 TELUS"))
        out = otx.run(TARGET_IP, "k")
        assert out["otx_country_code"] == "CA" and out["otx_asn"] == "AS852 TELUS"
        assert "country_code" not in out and "asn" not in out

    def test_timeout_retried_once(self, netjail) -> None:  # noqa: ANN001
        from stealthops.enrichment.providers import otx
        calls = []

        def responder(m, url, kw):  # noqa: ANN001
            calls.append(url)
            if len(calls) == 1:
                return requests.ReadTimeout("slow")
            return make_response(url, 200, _general([]))
        netjail.responder = responder
        assert "error" not in otx.run(TARGET_DOMAIN, "k") and len(calls) == 2

    def test_pulse_entities(self, netjail) -> None:  # noqa: ANN001
        from stealthops.enrichment.providers import otx
        netjail.responder = lambda m, url, kw: make_response(url, 200, _general(
            [_pulse(1, "Emotet C2", malware=["Emotet"]), _pulse(2, "Honeypot feed")]))
        found = {e["value"]: e for e in ent.extract("otx", otx.run(TARGET_DOMAIN, "k")) if e["type"] == "pulse"}
        assert found["p0001"]["link"].endswith("/pulse/p0001") and "noise" not in found["p0001"]
        assert found["p0002"]["noise"] == "aggregator_pulse"

    def test_asn_disagreement_flagged(self) -> None:
        block = noise.assess(TARGET_IP, "ip", {"otx": {"data": {"otx_asn": "AS852 TELUS"}},
                                               "ipinfo": {"data": {"asn": "AS40676", "org": "AS40676 Psychz"}}})
        assert block["geo_disagreement"] == "OTX says AS852 TELUS, other providers say AS40676 Psychz: OTX's geolocation is its own view"


SAMPLE_A = "a" * 64
SAMPLE_B = "b" * 64


def _malware(rows, count):  # noqa: ANN001
    return {"data": rows, "size": count, "count": count}


class TestMalwareSamples:
    """GET <indicator>/malware (shape checked live 2026-12-26: count = rows so far + 1 when more exist)."""

    def _serve(self, netjail, malware) -> None:  # noqa: ANN001
        def responder(m, url, kw):  # noqa: ANN001, ANN202
            if url.split("?")[0].endswith("/malware"):
                return make_response(url, 200, malware)
            return make_response(url, 200, _general([]))
        netjail.responder = responder

    def test_samples_parsed_with_more(self, netjail) -> None:  # noqa: ANN001
        from stealthops.enrichment.providers import otx
        rows = [{"hash": SAMPLE_A.upper(), "date": "2026-12-20T10:00:00", "datetime_int": 1,
                 "detections": {"avast": None, "clamav": "Win.Trojan.Example", "msdefender": "Trojan:Win32/Example"}}]
        rows += [{"hash": SAMPLE_B, "date": "2026-12-19T10:00:00", "detections": {"avast": None}}] * 19
        self._serve(netjail, _malware(rows, 21))
        out = otx.run(TARGET_DOMAIN, "k")
        first = out["malware_samples"][0]
        assert first["sha256"] == SAMPLE_A and first["detected_by"] == 2 and first["seen"] == "2026-12-20T10:00:00"
        assert out["malware_sample_count"] == "20+" and out["malware_note"] and out["calls_made"] == 2
        hashes = [e for e in ent.extract("otx", out) if e["type"] == "hash"]
        assert hashes[0]["value"] == SAMPLE_A and hashes[0]["last_seen"] == "2026-12-20T10:00:00"

    def test_empty_and_exact_count(self, netjail) -> None:  # noqa: ANN001
        from stealthops.enrichment.providers import otx
        self._serve(netjail, _malware([], 0))
        out = otx.run(TARGET_IP, "k")
        assert out["malware_samples"] == [] and out["malware_sample_count"] == 0 and "malware_note" not in out

    def test_malware_failure_is_partial(self, netjail) -> None:  # noqa: ANN001
        from stealthops.enrichment.providers import otx
        def responder(m, url, kw):  # noqa: ANN001, ANN202
            if url.split("?")[0].endswith("/malware"):
                return make_response(url, 500, {})
            return make_response(url, 200, _general([]))
        netjail.responder = responder
        out = otx.run(TARGET_DOMAIN, "k")
        assert out["malware_samples_error"].startswith("partial:") and "error" not in out

    def test_view_table(self) -> None:
        from stealthops import views
        payload = {"source": "otx", "pulse_count": 0, "malware_sample_count": 1, "malware_note": "n",
                   "malware_samples": [{"sha256": SAMPLE_A, "seen": "2026-12-20T10:00:00",
                                        "detections": {"clamav": "Win.Trojan.Example"}, "detected_by": 1}]}
        table = next(i for i in views.build("otx", payload) if str(i.get("label", "")).startswith("Files seen"))
        assert table["rows"][0]["sha256"] == SAMPLE_A
