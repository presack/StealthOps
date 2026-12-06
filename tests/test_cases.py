"""Case store: tiers, case tools, export, console lookup capture."""

from __future__ import annotations

import csv
import json
from pathlib import Path

import pytest

from conftest import FakeTor
from helpers import TARGET_DOMAIN, TARGET_IP
from stealthops import cases
from stealthops.formatter import format_envelope
from stealthops.service import StealthService


def _fake_provider(svc_keyed, monkeypatch, payload):  # noqa: ANN001
    monkeypatch.setattr(svc_keyed.manager, "run_one", lambda t, p, passive_only=True: dict(payload))


@pytest.fixture
def case_env(isolated_env, monkeypatch, tmp_path):  # noqa: ANN001
    monkeypatch.setenv("STEALTHOPS_CASES_DB", str(tmp_path / "cases.db"))
    monkeypatch.setenv("STEALTHOPS_EXPORT_DIR", str(tmp_path / "exports"))
    return tmp_path


LOOKUP = {"dns": {"a": ["198.51.100.7"], "ns": ["ns1.host.example."]},
          "mx": {"mx": [{"host": "mx.host.example", "priority": 10}, {"host": ".", "priority": 0}]},
          "enrichment": {"providers": {"virustotal": {"error": "budget_exhausted: day limit"}}}}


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

    def test_every_entity_carries_a_tier(self, netjail, svc_keyed, monkeypatch) -> None:  # noqa: ANN001
        _fake_provider(svc_keyed, monkeypatch, {"source": "virustotal", "reverseip_domains": [f"a.{TARGET_DOMAIN}"]})
        out = svc_keyed.lookup(TARGET_IP, ["virustotal"])
        assert out["entities"] and all(e["tier"] in cases.TIERS for e in out["entities"])


class TestCaseStore:
    def test_flow(self, netjail, svc_keyed, monkeypatch, tmp_path) -> None:  # noqa: ANN001
        assert svc_keyed.case_open("bad/name")["error"]
        opened = svc_keyed.case_open("Op Example", "synthetic")
        assert opened["case"]["created"] is True
        _fake_provider(svc_keyed, monkeypatch, {"source": "virustotal", "reverseip_domains": [
            f"panel.{TARGET_DOMAIN}"]})
        out = svc_keyed.lookup(TARGET_IP, ["virustotal"])
        assert out["case"] == {"name": "Op Example", "added": out["entity_count"]}
        again = svc_keyed.lookup(TARGET_IP, ["virustotal"])  # cached; merged, nothing new
        assert again["case"]["added"] == 0
        assert svc_keyed.case_add([f"hxxps://drop.{TARGET_DOMAIN}/x", "not an indicator"], tier="detect",
                            note="from decoded JS")["added"] == 1
        tag = svc_keyed.case_tag(f"panel.{TARGET_DOMAIN}", "pivot", note="kit panel")
        assert tag["updated"] == 1
        assert svc_keyed.case_tag("nope.example", "pivot")["error"].startswith("value is not in the case")
        assert "tier must be" in svc_keyed.case_tag(f"panel.{TARGET_DOMAIN}", "hot")["error"]
        svc_keyed.lookup(TARGET_IP, ["virustotal"], fresh=True)  # analyst tier survives re-observation
        shown = svc_keyed.case_show(tiers=["pivot", "detect"])
        got = {(e["value"], e["tier"], e.get("tier_source")) for e in shown["entities"]}
        assert (f"panel.{TARGET_DOMAIN}", "pivot", "analyst") in got
        assert (f"https://drop.{TARGET_DOMAIN}/x", "detect", "analyst") in got
        assert shown["entities"][0]["tier"] == "pivot"  # pivot first
        listed = svc_keyed.case_list()
        assert listed["active_case"] == "Op Example" and listed["cases"][0]["tiers"]["pivot"] == 1
        svc_keyed.case_close()
        assert "case" not in svc_keyed.lookup(TARGET_IP, ["virustotal"])
        assert netjail.calls == []

    def test_export_defanged_csv_and_json(self, netjail, svc_keyed, monkeypatch, tmp_path) -> None:  # noqa: ANN001
        svc_keyed.case_open("exp")
        svc_keyed.case_add([f"https://drop.{TARGET_DOMAIN}/x", TARGET_IP], tier="detect")
        svc_keyed.case_add([f"cdn.{TARGET_DOMAIN}"])
        cases.add_entities("exp", [{"type": "domain", "value": f"junk.{TARGET_DOMAIN}", "noise": "known_junk_domain",
                                    "source": "dnsdb", "relation": "x"}])
        out = svc_keyed.export(format="csv", tiers=["detect"])
        path = Path(out["export"]["path"])
        assert path.parent == Path(__import__("os").environ["STEALTHOPS_EXPORT_DIR"])
        rows = list(csv.DictReader(path.open(encoding="utf-8-sig")))
        assert {r["value"] for r in rows} == {f"hxxps://drop[.]{TARGET_DOMAIN.replace('.', '[.]')}/x",
                                               TARGET_IP.replace(".", "[.]")}
        j = svc_keyed.export(format="json", defang=False)
        data = json.loads(Path(j["export"]["path"]).read_text(encoding="utf-8"))
        values = {e["value"] for e in data["entities"]}
        assert f"cdn.{TARGET_DOMAIN}" in values and f"junk.{TARGET_DOMAIN}" not in values  # noise left out
        assert any("NOT defanged" in w for w in j["warnings"])
        assert len(json.loads(Path(svc_keyed.export(include_noise=True)["export"]["path"]).read_text())["entities"]) == 4
        assert svc_keyed.export(format="xml")["error"] and svc_keyed.export(name="missing")["error"]


class TestCaseCapture:
    def test_lookup_entities_and_rendering(self, case_env) -> None:  # noqa: ANN001
        from stealthops.service import StealthService
        svc = StealthService(tor_engine=FakeTor(up=False), load_keystore=False)
        assert svc.case_capture("evil-target.example", LOOKUP) == 0  # no case open: nothing recorded
        svc.case_open("op-test")
        assert svc.case_capture("evil-target.example", LOOKUP) == 4
        assert svc.case_capture("evil-target.example", LOOKUP) == 0  # merged, not duplicated
        svc.case_tag("198.51.100.7", "detect", note="C2 panel")
        text = format_envelope(svc.case_show())
        assert "detect  ip       198.51.100.7" in text and "note: C2 panel" in text
        assert "nameserver of evil-target.example" in text and "case 'op-test': 4 entities (detect 1" in text
        assert "* case 'op-test'" in format_envelope(svc.case_list())
        exported = format_envelope(svc.export(format="csv"))
        assert "saved: " in exported and "(4 entities" in exported
        assert (case_env / "exports").exists()
