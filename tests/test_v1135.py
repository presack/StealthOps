"""v1.1.35: case store + export, baseline_check, ct_search, Tranco, loose ends."""

from __future__ import annotations

import csv
import json
from pathlib import Path

import pytest

import budget
import cases
from conftest import FakeTor, make_response
from service import StealthService
from test_safety_phase1 import FAKE_KEYS, TARGET_DOMAIN, TARGET_IP, assert_no_secrets


@pytest.fixture
def svc(isolated_env, monkeypatch):  # noqa: ANN001
    for k, v in FAKE_KEYS.items():
        monkeypatch.setenv(k, v)
    budget._reset_for_tests()
    return StealthService(tor_engine=FakeTor(up=True), load_keystore=False)


def _fake_provider(svc, monkeypatch, payload):  # noqa: ANN001
    monkeypatch.setattr(svc.manager, "run_one", lambda t, p, passive_only=True: dict(payload))


class TestTiers:
    @pytest.mark.parametrize("entity,tier", [
        ({"type": "tracker", "value": "G-AB12CD34EF"}, "pivot"),
        ({"type": "domain", "value": "x.example"}, "review"),
        ({"type": "asn", "value": "AS64500"}, "context"),
        ({"type": "domain", "value": "x.example", "noise": "shared_infrastructure"}, "context"),
        ({"type": "url", "value": "https://x.example/", "extracted_from": "decoded_inline_payload"}, "review"),
    ])
    def test_suggestions(self, entity, tier) -> None:  # noqa: ANN001
        assert cases.suggest_tier(entity) == tier

    def test_every_entity_carries_a_tier(self, netjail, svc, monkeypatch) -> None:  # noqa: ANN001
        _fake_provider(svc, monkeypatch, {"source": "virustotal", "reverseip_domains": [f"a.{TARGET_DOMAIN}"]})
        out = svc.lookup(TARGET_IP, ["virustotal"])
        assert out["entities"] and all(e["tier"] in cases.TIERS for e in out["entities"])


class TestCaseStore:
    def test_flow(self, netjail, svc, monkeypatch, tmp_path) -> None:  # noqa: ANN001
        assert svc.case_open("bad/name")["error"]
        opened = svc.case_open("Op Example", "synthetic")
        assert opened["case"]["created"] is True
        _fake_provider(svc, monkeypatch, {"source": "virustotal", "reverseip_domains": [
            f"panel.{TARGET_DOMAIN}"]})
        out = svc.lookup(TARGET_IP, ["virustotal"])
        assert out["case"] == {"name": "Op Example", "added": out["entity_count"]}
        again = svc.lookup(TARGET_IP, ["virustotal"])  # cached; merged, nothing new
        assert again["case"]["added"] == 0
        assert svc.case_add([f"hxxps://drop.{TARGET_DOMAIN}/x", "not an indicator"], tier="detect",
                            note="from decoded JS")["added"] == 1
        tag = svc.case_tag(f"panel.{TARGET_DOMAIN}", "pivot", note="kit panel")
        assert tag["updated"] == 1
        assert svc.case_tag("nope.example", "pivot")["error"].startswith("value is not in the case")
        assert "tier must be" in svc.case_tag(f"panel.{TARGET_DOMAIN}", "hot")["error"]
        svc.lookup(TARGET_IP, ["virustotal"], fresh=True)  # analyst tier survives re-observation
        shown = svc.case_show(tiers=["pivot", "detect"])
        got = {(e["value"], e["tier"], e.get("tier_source")) for e in shown["entities"]}
        assert (f"panel.{TARGET_DOMAIN}", "pivot", "analyst") in got
        assert (f"https://drop.{TARGET_DOMAIN}/x", "detect", "analyst") in got
        assert shown["entities"][0]["tier"] == "pivot"  # pivot first
        listed = svc.case_list()
        assert listed["active_case"] == "Op Example" and listed["cases"][0]["tiers"]["pivot"] == 1
        svc.case_close()
        assert "case" not in svc.lookup(TARGET_IP, ["virustotal"])
        assert netjail.calls == []

    def test_export_defanged_csv_and_json(self, netjail, svc, monkeypatch, tmp_path) -> None:  # noqa: ANN001
        svc.case_open("exp")
        svc.case_add([f"https://drop.{TARGET_DOMAIN}/x", TARGET_IP], tier="detect")
        svc.case_add([f"cdn.{TARGET_DOMAIN}"])
        cases.add_entities("exp", [{"type": "domain", "value": f"junk.{TARGET_DOMAIN}", "noise": "known_junk_domain",
                                    "source": "dnsdb", "relation": "x"}])
        out = svc.export(format="csv", tiers=["detect"])
        path = Path(out["export"]["path"])
        assert path.parent == Path(__import__("os").environ["STEALTHOPS_EXPORT_DIR"])
        rows = list(csv.DictReader(path.open(encoding="utf-8-sig")))
        assert {r["value"] for r in rows} == {f"hxxps://drop[.]{TARGET_DOMAIN.replace('.', '[.]')}/x",
                                               TARGET_IP.replace(".", "[.]")}
        j = svc.export(format="json", defang=False)
        data = json.loads(Path(j["export"]["path"]).read_text(encoding="utf-8"))
        values = {e["value"] for e in data["entities"]}
        assert f"cdn.{TARGET_DOMAIN}" in values and f"junk.{TARGET_DOMAIN}" not in values  # noise left out
        assert any("NOT defanged" in w for w in j["warnings"])
        assert len(json.loads(Path(svc.export(include_noise=True)["export"]["path"]).read_text())["entities"]) == 4
        assert svc.export(format="xml")["error"] and svc.export(name="missing")["error"]


class TestBaseline:
    def _stub(self, svc, monkeypatch, names_by_ip):  # noqa: ANN001
        from enrichment.providers import dnsdb
        ips = list(names_by_ip)
        monkeypatch.setattr(svc, "_sample_ips", lambda asn, count, rng: (ips[:count], None))
        monkeypatch.setattr(dnsdb, "ip_names", lambda ip, key, limit=200, since=None: {
            "source": "dnsdb", "ip": ip, "names": names_by_ip[ip]})

    def test_background_noise(self, netjail, svc, monkeypatch) -> None:  # noqa: ANN001
        names = {f"198.51.100.{i}": ([f"r{i}.wild.example"] if i % 4 == 0 else [f"h{i}.other.example"])
                 for i in range(20)}
        self._stub(svc, monkeypatch, names)
        out = svc.baseline_check("*.wild.example", asn="AS64500", n=20, observed="12/150")
        b = out["baseline"]
        assert b["matching_ips"] == 5 and b["background_rate"] == 0.25 and b["scope"] == "AS64500"
        assert b["verdict"] == "consistent_with_background" and any("known_noise" in w for w in out["warnings"])

    def test_above_background(self, netjail, svc, monkeypatch) -> None:  # noqa: ANN001
        self._stub(svc, monkeypatch, {f"198.51.100.{i}": [f"h{i}.other.example"] for i in range(20)})
        b = svc.baseline_check("panel.example", asn="64500", observed="30/100")["baseline"]
        assert b["matching_ips"] == 0 and b["verdict"] == "above_background"

    def test_validation(self, netjail, svc) -> None:  # noqa: ANN001
        assert svc.baseline_check("bad pattern!")["error"]
        assert "asn" in svc.baseline_check("x.example", asn="cloudflare")["error"]
        assert "observed" in svc.baseline_check("x.example", asn="1", observed="lots")["error"]
        assert netjail.calls == []


CRT_ROWS = [
    {"id": 1, "issuer_name": "C=US, O=Let's Encrypt, CN=R11", "common_name": TARGET_DOMAIN,
     "name_value": f"{TARGET_DOMAIN}\nwww.{TARGET_DOMAIN}\n*.{TARGET_DOMAIN}\nsister-brand.example",
     "not_before": "2026-09-01T00:00:00", "not_after": "2026-11-30T00:00:00"},
    {"id": 2, "issuer_name": "C=US, O=Let's Encrypt, CN=R11", "common_name": f"mail.{TARGET_DOMAIN}",
     "name_value": f"mail.{TARGET_DOMAIN}", "not_before": "2026-10-01T00:00:00", "not_after": "2026-12-30T00:00:00"},
    {"id": 3, "issuer_name": "C=US, O=Big CDN, CN=CA", "common_name": "cdn.example",
     "name_value": "\n".join([f"www.{TARGET_DOMAIN}"] + [f"customer{i}.example" for i in range(15)]),
     "not_before": "2026-08-01T00:00:00", "not_after": "2026-12-01T00:00:00"},
]


class TestCT:
    def test_names_cocerts_and_noise(self, netjail, svc) -> None:  # noqa: ANN001
        netjail.responder = lambda m, url, kw: make_response(url, 200, CRT_ROWS)
        out = svc.ct_search(f"hxxps://{TARGET_DOMAIN.replace('.', '[.]')}/login")
        assert out["target"] == TARGET_DOMAIN and "q=%25." in netjail.calls[0].url
        d = out["results"]["crtsh"]["data"]
        assert d["certificate_count"] == 3 and d["wildcards"] == [f"*.{TARGET_DOMAIN}"]
        www = next(n for n in d["names"] if n["name"] == f"www.{TARGET_DOMAIN}")
        assert www["certificates"] == 2 and www["first_seen"] == "2026-08-01T00:00:00"
        ents = {e["value"]: e for e in out["entities"]}
        assert ents["sister-brand.example"]["relation"] == f"shares a certificate with {TARGET_DOMAIN}"
        assert "noise" not in ents["sister-brand.example"]
        assert ents["customer3.example"]["noise"] == "shared_certificate"
        svc.ct_search(TARGET_DOMAIN)
        assert len(netjail.calls) == 1  # cached

    def test_overloaded(self, netjail, svc, monkeypatch) -> None:  # noqa: ANN001
        from enrichment.providers import crtsh
        monkeypatch.setattr(crtsh.time, "sleep", lambda s: None)
        netjail.responder = lambda m, url, kw: make_response(url, 502, "bad gateway", content_type="text/html")
        out = svc.ct_search(TARGET_DOMAIN)
        assert out["error"] == "crt.sh: http 502" and len(netjail.calls) == 2
        assert svc.ct_search("198.51.100.1")["error"] == "ct_search needs a domain"


class TestTranco:
    def test_rank_and_popular_warning(self, netjail, svc, monkeypatch) -> None:  # noqa: ANN001
        from enrichment.providers import tranco
        monkeypatch.setattr(tranco, "rank", tranco.REAL_RANK)
        netjail.responder = lambda m, url, kw: make_response(url, 200, {"ranks": [
            {"date": "2026-12-05", "rank": 900}, {"date": "2026-12-04", "rank": 850}]}) \
            if "tranco-list.eu" in url else make_response(url, 404, {})
        _fake_provider(svc, monkeypatch, {"source": "virustotal"})
        out = svc.lookup(f"www.{TARGET_DOMAIN}", ["virustotal"])
        assert out["popularity"]["rank"] == 900 and out["popularity"]["best_rank_30d"] == 850
        assert f"/ranks/domain/{TARGET_DOMAIN}" in netjail.calls[0].url  # registrable domain
        assert any("popular domain" in w for w in out["warnings"])
        assert "popularity" not in svc.lookup(TARGET_IP, ["virustotal"])

    def test_unranked(self, netjail, monkeypatch) -> None:  # noqa: ANN001
        from enrichment.providers import tranco
        netjail.responder = lambda m, url, kw: make_response(url, 200, {"ranks": []})
        assert tranco.REAL_RANK(TARGET_DOMAIN) == {"source": "tranco", "domain": TARGET_DOMAIN, "ranked": False}


class TestLooseEnds:
    def test_tor_preview_is_cached(self) -> None:
        from tor_engine import TorEngine
        eng = TorEngine.__new__(TorEngine)
        calls = []

        class Up:
            def preview_update_source(self):  # noqa: ANN201
                calls.append(1)
                return {"version": "15.0", "download_url": "https://dist.torproject.org/x.tar.gz"}
        eng.updater = Up()
        assert "15.0" in eng.preview_update_source() and "15.0" in eng.preview_update_source()
        assert len(calls) == 1
        eng.preview_update_source(refresh=True)
        assert len(calls) == 2

    def test_ripestat_before_port43(self, netjail, monkeypatch) -> None:  # noqa: ANN001
        from core_ops import QueryConfig, StealthQueryEngine
        eng = StealthQueryEngine(QueryConfig(route_mode="public"))
        monkeypatch.setattr(eng, "_ip_whois_fallback", lambda ip: pytest.fail("port-43 used"))
        monkeypatch.setattr(eng, "asn_rdap_lookup", lambda asn: {"org_name": "Example Net"})

        def responder(m, url, kw):  # noqa: ANN001
            if "stat.ripe.net" in url:
                return make_response(url, 200, {"data": {"asns": ["64500"], "prefix": "198.51.100.0/24"}})
            return make_response(url, 200, {"handle": "NET-1", "name": "EXAMPLE-NET"})
        netjail.responder = responder
        out = eng.network_whois_lookup({}, ip_override="149.112.112.112")
        assert out["asn"] == "64500" and out["routed_prefix"] == "198.51.100.0/24" and out["asn_org"] == "Example Net"
