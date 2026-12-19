"""Triage (tria.ge) provider + triage_file, and file_lookup (all file sources side by side).

Triage shapes follow the public API documentation (no key yet to check them against)."""
from __future__ import annotations

from conftest import make_response
from test_hybridanalysis import HASH_SEARCH, OVERVIEW, SUMMARY
from test_new_providers import MB_ROW, YARAIFY_BODY
from stealthops import entities as ent
from stealthops.enrichment import PROVIDER_ALIASES, PROVIDER_SPECS
from stealthops.enrichment.providers import triage

SHA = "b" * 64   # MB_ROW's hash
TG_SEARCH = {"data": [
    {"id": "261201-abcd1234", "status": "reported", "kind": "file", "filename": "invoice.exe",
     "submitted": "2026-12-01T10:00:00Z", "score": 10, "family": ["examplerat"], "sha256": SHA},
    {"id": "261115-old00001", "status": "reported", "kind": "file", "filename": "inv.exe",
     "submitted": "2026-11-15T10:00:00Z"},
], "next": None}
TG_OVERVIEW = {
    "sample": {"id": "261201-abcd1234", "target": "invoice.exe", "size": 1234, "md5": "d" * 32, "sha1": "c" * 40,
               "sha256": SHA, "created": "2026-12-01T10:00:00Z", "completed": "2026-12-01T10:05:00Z", "score": 10},
    "analysis": {"score": 10, "family": ["examplerat"], "tags": ["family:examplerat", "rat"]},
    "targets": [{"target": "invoice.exe", "score": 10, "tags": ["rat"],
                 "signatures": [{"name": "ExampleRAT payload", "score": 10, "ttp": ["T1055"]},
                                {"name": "Reads registry", "score": 3, "ttp": ["T1012"]}],
                 "iocs": {"domains": ["relay.example.com", "www.msftconnecttest.com"], "ips": ["203.0.113.10"],
                          "urls": ["http://relay.example.com/gate.php"]}}],
    "extracted": [{"tasks": ["behavioral1"], "config": {
        "family": "examplerat", "rule": "ExampleRAT", "c2": ["1.0.0.1:4782", "relay.example.com:443", "10.0.0.5:80"],
        "botnet": "camp-7", "version": "1.2", "mutex": ["Global\\ex-mtx"],
        "keys": [{"kind": "aes", "key": "k", "value": "00112233"}]}},
        {"tasks": ["behavioral1"], "credentials": {"protocol": "smtp", "host": "mail.relay.example.com", "port": 587,
                                                   "username": "drop@relay.example.com", "password": "secret!"}}],
}


def _tg(m, url, kw):  # noqa: ANN001
    if url.startswith("https://tria.ge/api/v0/search"):
        return make_response(url, 200, TG_SEARCH)
    if "/samples/261201-abcd1234/overview.json" in url:
        return make_response(url, 200, TG_OVERVIEW)
    return make_response(url, 404, {"error": "NOT_FOUND"})


class TestTriageProvider:
    def test_spec(self) -> None:
        assert PROVIDER_SPECS["triage"].env_vars == ("TRIAGE_API_KEY",)
        assert PROVIDER_ALIASES["tg"] == "triage"

    def test_domain_search(self, netjail) -> None:  # noqa: ANN001
        seen = {}
        netjail.responder = lambda m, url, kw: (seen.update(url=url, h=kw.get("headers")), _tg(m, url, kw))[1]
        out = triage.run("evil-target.example", "tg-key")
        assert "query=domain%3Aevil-target.example" in seen["url"] and seen["h"]["Authorization"] == "Bearer tg-key"
        assert out["sample_count"] == 2 and out["high_score_count"] == 1 and out["families"] == {"examplerat": 1}
        assert out["samples"][0]["link"] == "https://tria.ge/261201-abcd1234" and out["risk"] == "medium"
        assert ("hash", SHA) in {(e["type"], e["value"]) for e in ent.extract("triage", out)}
        assert "1 scored 8+" in triage.summary(out)

    def test_file_report(self, netjail) -> None:  # noqa: ANN001
        netjail.responder = _tg
        out = triage.file_report(SHA, "k")
        assert out["found"] and out["submissions"] == 2 and out["calls_made"] == 2
        rep = out["report"]
        assert rep["score"] == 10 and rep["family"] == ["examplerat"] and rep["attack_techniques"] == ["T1012", "T1055"]
        cfg = rep["malware_configs"][0]
        assert cfg["c2"][0] == "1.0.0.1:4782" and cfg["botnet"] == "camp-7"
        creds = rep["malware_configs"][1]["credentials"]
        assert creds["host"] == "mail.relay.example.com" and "password" not in creds
        assert "secret!" not in str(out)

    def test_not_found_and_bad_hash(self, netjail) -> None:  # noqa: ANN001
        netjail.responder = lambda m, url, kw: make_response(url, 200, {"data": []})
        assert triage.file_report("a" * 64, "k") == {"source": "triage", "calls_made": 1, "found": False}
        assert "error" in triage.file_report("xyz", "k")


class TestTriageFile:
    def test_entities_from_config(self, netjail, svc_keyed, monkeypatch) -> None:  # noqa: ANN001
        monkeypatch.setenv("TRIAGE_API_KEY", "FAKETRIAGEkey0123456789abcdef")
        netjail.responder = _tg
        out = svc_keyed.triage_file(SHA)
        rels = {(e["type"], e["value"]): e for e in out["entities"]}
        assert "C2 in extracted examplerat config (Triage)" in rels[("ip", "1.0.0.1")]["relations"]
        assert rels[("ip", "1.0.0.1")]["port_seen"] == "4782"
        assert ("ip", "10.0.0.5") not in rels                         # private C2 address dropped
        assert ("domain", "mail.relay.example.com") in rels
        assert rels[("domain", "www.msftconnecttest.com")].get("noise") == "sandbox_background"
        assert out["entities"][-1].get("noise")                       # background last
        assert any("not yet checked" in w for w in out["warnings"])
        assert "FAKETRIAGEkey" not in str(out)
        calls = len(netjail.calls)
        svc_keyed.triage_file(SHA)
        assert len(netjail.calls) == calls                            # cached


def _all_sources(m, url, kw):  # noqa: ANN001
    if "tria.ge" in url:
        return _tg(m, url, kw)
    if "hybrid-analysis.com" in url:
        if "/search/hash" in url:
            return make_response(url, 200, dict(HASH_SEARCH, sha256s=[SHA]))
        if "/overview/" in url:
            return make_response(url, 200, dict(OVERVIEW, sha256=SHA))
        if "/report/j1/summary" in url:
            return make_response(url, 200, dict(SUMMARY, sha256=SHA))
    if "yaraify" in url:
        return make_response(url, 200, YARAIFY_BODY)
    if "mb-api.abuse.ch" in url:
        return make_response(url, 200, {"query_status": "ok", "data": [MB_ROW]})
    if "virustotal.com/api/v3/files/" in url and "/behaviour" not in url:
        return make_response(url, 200, {"data": {"id": SHA, "attributes": {
            "sha256": SHA, "meaningful_name": "invoice.exe", "first_submission_date": 1700000000,
            "last_analysis_stats": {"malicious": 50, "suspicious": 2, "undetected": 20},
            "popular_threat_classification": {"suggested_threat_label": "trojan.examplerat"}}}})
    return make_response(url, 404, {})


class TestFileLookup:
    def _keys(self, monkeypatch) -> None:  # noqa: ANN001
        for name in ("TRIAGE_API_KEY", "HYBRIDANALYSIS_API_KEY", "ABUSECH_API_KEY"):
            monkeypatch.setenv(name, f"FAKE{name.split('_')[0]}key0123456789abcdef")

    def test_all_sources_side_by_side(self, netjail, svc_keyed, monkeypatch) -> None:  # noqa: ANN001
        self._keys(monkeypatch)
        netjail.responder = _all_sources
        out = svc_keyed.file_lookup(SHA.upper())
        s = out["results"]["file_summary"]["data"]
        assert s["found_in"] == ["virustotal", "malwarebazaar", "hybridanalysis", "triage"]
        assert s["verdicts"]["virustotal"].startswith("50/72 engines malicious")
        assert s["verdicts"]["triage"] == "score 10/10, 2 malware config(s) extracted"
        assert {"trojan.examplerat", "ExampleRAT", "examplerat"} <= {f for f in s["family_names"]} | {"examplerat"}
        assert s["first_seen"]["source"] == "virustotal first submission"
        assert "Example Signer Ltd" in s["signers"]
        assert {"virustotal", "malwarebazaar", "hybridanalysis", "triage"} <= set(out["results"])
        assert any(e["source"] == "triage" for e in out["entities"]) and any(
            e["source"] == "hybridanalysis" for e in out["entities"])
        assert out["skipped"] == [] and "FAKETRIAGEkey" not in str(out)

    def test_missing_keys_skipped_and_lookup_routes_here(self, netjail, svc_keyed, monkeypatch) -> None:  # noqa: ANN001
        netjail.responder = _all_sources
        out = svc_keyed.lookup(SHA)
        assert out["tool"] == "file_lookup"
        assert {s["source"] for s in out["skipped"]} == {"malwarebazaar", "hybridanalysis", "triage"}
        assert out["results"]["file_summary"]["data"]["found_in"] == ["virustotal"]

    def test_nowhere(self, netjail, svc_keyed, monkeypatch) -> None:  # noqa: ANN001
        self._keys(monkeypatch)
        netjail.responder = lambda m, url, kw: (make_response(url, 200, {"data": []}) if "tria.ge" in url else
                                                make_response(url, 200, {"query_status": "hash_not_found"})
                                                if "abuse.ch" in url else make_response(url, 404, {}))
        out = svc_keyed.file_lookup("a" * 64)
        assert out["results"]["file_summary"]["data"].get("found_in") is None
        assert out["warnings"][0].startswith("no source has this file")


class TestConsoleRouting:
    def test_commands(self) -> None:
        from stealthops.console_parse import parse_pivot_command
        assert parse_pivot_command(["tg", SHA]) == ("triage_file", {"file_hash": SHA})
        assert parse_pivot_command(["tg", "evil-target.example"]) is None     # provider lookup
        assert parse_pivot_command(["file", SHA]) == ("file_lookup", {"file_hash": SHA})
        assert parse_pivot_command(["file", "nothex"]).startswith("usage")
