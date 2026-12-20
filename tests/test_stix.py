"""Case export as a STIX 2.1 bundle."""

from __future__ import annotations

import json
import re

from stealthops import cases, stix

ENTITIES = [
    {"type": "domain", "value": "evil-target.example", "source": "lookup", "relation": "queried target"},
    {"type": "ip", "value": "198.51.100.7", "source": "dns", "relation": "evil-target.example A",
     "first_seen": "2026-01-02", "last_seen": "2026-03-04"},
    {"type": "ip", "value": "2001:db8::7", "source": "dns", "relation": "AAAA"},
    {"type": "email", "value": "ops@ops-mail.example", "source": "dns", "relation": "receives DMARC reports"},
    {"type": "hash", "value": "ab" * 32, "source": "virustotal", "relation": "communicating file"},
    {"type": "url", "value": "https://evil-target.example/a b", "source": "urlscan", "relation": "page"},
    {"type": "asn", "value": "AS64500", "source": "rdap", "relation": "origin"},
    {"type": "tracker", "value": "G-ABC123", "source": "urlscan", "relation": "ga4"},
    {"type": "domain", "value": "cdn.example", "source": "dns", "relation": "cdn", "noise": "cdn_ip"},
]


def _case(isolated_env, monkeypatch, tmp_path):  # noqa: ANN001, ANN202
    monkeypatch.setenv("STEALTHOPS_CASES_DB", str(tmp_path / "cases.db"))
    monkeypatch.setenv("STEALTHOPS_EXPORT_DIR", str(tmp_path / "out"))
    cases.open_case("demo", "synthetic")
    rows = [dict(e, tier=cases.suggest_tier(e)) for e in ENTITIES]
    cases.add_entities("demo", rows, tool="test", target="evil-target.example")
    cases.set_tier("demo", "ab" * 32, "detect", etype="hash", note="dropper")


class TestObservables:
    def test_types_ids_and_patterns(self) -> None:
        sco, pattern = stix.observable("hash", "AB" * 16)
        assert sco["type"] == "file" and sco["hashes"] == {"MD5": "ab" * 16} and pattern == "[file:hashes.'MD5' = '" + "ab" * 16 + "']"
        assert stix.observable("ip", "2001:db8::1")[0]["type"] == "ipv6-addr"
        assert stix.observable("asn", "AS64500")[0]["number"] == 64500
        assert stix.observable("tracker", "G-1") is None
        # deterministic SCO id per the STIX 2.1 namespace: same value, same id
        assert stix.observable("domain", "Evil-Target.example.")[0]["id"] == stix.observable("domain", "evil-target.example")[0]["id"]
        assert stix.observable("domain", "x'y.example")[1] == "[domain-name:value = 'x\\'y.example']"
        assert stix.observable("url", "https://a.example/a b\\c")[0]["value"] == "https://a.example/a%20b%5Cc"


class TestBundle:
    def test_export_bundle(self, isolated_env, monkeypatch, tmp_path) -> None:  # noqa: ANN001
        _case(isolated_env, monkeypatch, tmp_path)
        info = cases.export("demo", "stix")
        assert info["path"].endswith(".stix.json") and info["stix"]["not_exported"] == {"tracker": 1}
        doc = json.loads(open(info["path"], encoding="utf-8").read())
        assert doc["type"] == "bundle" and doc["id"].startswith("bundle--")
        objs = {o["id"]: o for o in doc["objects"]}
        by_type: dict[str, list] = {}
        for o in doc["objects"]:
            by_type.setdefault(o["type"], []).append(o)
            assert re.fullmatch(r"[a-z0-9-]+--[0-9a-f-]{36}", o["id"])
            if o["type"] not in ("bundle",) and "created" in o:
                assert o["created"].endswith("Z") and o["modified"] >= o["created"]
        assert "cdn.example" not in json.dumps(doc)                     # noise left out by default
        indicators = {o["name"]: o for o in by_type["indicator"]}
        assert indicators["ab" * 32]["indicator_types"] == ["malicious-activity"]   # detect tier
        assert indicators["ops@ops-mail.example"]["indicator_types"] == ["attribution"]  # pivot tier
        assert "198.51.100.7" not in indicators                         # review tier: observable only
        based_on = [r for r in by_type["relationship"] if r["relationship_type"] == "based-on"]
        assert all(objs[r["source_ref"]]["type"] == "indicator" and r["target_ref"] in objs for r in based_on)
        related = [r for r in by_type["relationship"] if r["relationship_type"] == "related-to"]
        target_id = stix.observable("domain", "evil-target.example")[0]["id"]
        assert related and all(r["source_ref"] == target_id for r in related)
        ip_rel = next(r for r in related if objs[r["target_ref"]].get("value") == "198.51.100.7")
        assert ip_rel["start_time"].startswith("2026-01-02") and ip_rel["stop_time"].startswith("2026-03-04")
        assert by_type["note"][0]["content"] == "dropper"
        group = by_type["grouping"][0]
        assert group["name"] == "demo" and set(group["object_refs"]) == set(objs) - {group["id"]}
        assert "198.51.100.7" in json.dumps(doc) and "[.]" not in json.dumps(doc)   # never defanged
        again = json.loads(open(cases.export("demo", "stix")["path"], encoding="utf-8").read())
        assert sorted(o["id"] for o in again["objects"]) == sorted(objs)          # stable ids

    def test_service_and_console(self, svc, isolated_env, monkeypatch, tmp_path) -> None:  # noqa: ANN001
        _case(isolated_env, monkeypatch, tmp_path)
        env = svc.export("demo", format="stix")
        assert env["export"]["path"].endswith(".stix.json")
        assert any("not defanged" in w for w in env["warnings"]) and any("tracker (1)" in w for w in env["warnings"])
        assert svc.export("demo", format="xml")["error"].startswith("format must be")
        from stealthops.console_parse import parse_pivot_command
        assert parse_pivot_command(["export", "stix", "tier=pivot"], None) == (
            "export", {"format": "stix", "include_noise": False, "defang": True, "tiers": ["pivot"]})
