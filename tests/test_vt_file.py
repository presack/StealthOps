"""VirusTotal passive DNS relationships (resolutions / subdomains), vt_file, lookup refusing hashes."""

from __future__ import annotations

import argparse
import asyncio
import json

from conftest import FakeTor, make_response
from helpers import assert_no_secrets, TARGET_DOMAIN, TARGET_IP
from stealthops import cache, console


SHA = "c" * 64
RESOLVED_IP = "198.51.100.20"
SIBLING = f"cdn.{TARGET_DOMAIN}"


def _resolution(host: str, ip: str, date: int = 1765000000) -> dict:
    return {"type": "resolution", "id": f"{ip}{host}", "attributes": {
        "date": date, "host_name": host, "ip_address": ip, "resolver": "VirusTotal",
        "host_name_last_analysis_stats": {"malicious": 2, "suspicious": 0, "undetected": 60, "harmless": 0},
        "ip_address_last_analysis_stats": {"malicious": 0, "suspicious": 0, "undetected": 62, "harmless": 0}}}


def _file_body(**extra) -> dict:  # noqa: ANN003
    attrs = {
        "sha256": SHA, "sha1": "d" * 40, "md5": "e" * 32, "size": 4096, "type_description": "Windows Installer",
        "type_tag": "msi", "meaningful_name": "setup.msi", "names": ["setup.msi", "Client.msi", "invoice.msi"],
        "tags": ["msi", "signed"], "times_submitted": 3, "first_submission_date": 1764000000,
        "last_submission_date": 1765000000, "last_analysis_date": 1765000100,
        "last_analysis_stats": {"malicious": 12, "suspicious": 1, "undetected": 50, "harmless": 0},
        "last_analysis_results": {"EngineA": {"category": "malicious", "result": "RemoteAdmin.Generic"},
                                  "EngineB": {"category": "undetected", "result": None}},
        "popular_threat_classification": {"suggested_threat_label": "remoteadmin.example",
                                          "popular_threat_category": [{"value": "pua", "count": 5}]},
        "pe_info": {"imphash": "f" * 32, "timestamp": 1700000000, "sections": [{}, {}, {}]},
        "signature_info": {
            "verified": "Signed", "signers": "Example Software Ltd; Example CA",
            "product": "Remote Support", "description": "Connects to relay.example.com:8041",
            "copyright": "(c) Example CA http://ca-certs.example.com/policy",
            "signers details": [{"name": "Example Software Ltd", "status": "Valid", "thumbprint": "AB" * 20,
                                 "serial number": "01 02", "cert issuer": "http://crl.ca-certs.example.com"}]},
        "exiftool": {"Title": "Installer", "Comments": "see https://help.evil-target.example/start",
                     "Template": "Intel;1033", "Subject": "uses ASP.NET runtime and Client.app helper",
                     "Keywords": "Installer, MSI, 203.0.113.9"},
    }
    attrs.update(extra)
    return {"data": {"type": "file", "id": SHA, "attributes": attrs}}


class TestPassiveDnsRelations:
    def test_not_in_defaults(self) -> None:
        from stealthops.enrichment.providers import virustotal as vt
        assert "resolutions" in vt.RELATIONSHIPS["domain"] and "subdomains" in vt.RELATIONSHIPS["domain"]
        assert "resolutions" in vt.RELATIONSHIPS["ip"] and "subdomains" not in vt.RELATIONSHIPS["ip"]
        assert "resolutions" not in vt.DEFAULT_RELATIONSHIPS["domain"] + vt.DEFAULT_RELATIONSHIPS["ip"]

    def test_domain_resolutions_give_ip_entities_with_last_seen_only(self, netjail, svc_keyed) -> None:  # noqa: ANN001
        def responder(m, url, kw):  # noqa: ANN001
            assert url.split("?")[0] == f"https://www.virustotal.com/api/v3/domains/{TARGET_DOMAIN}/resolutions"
            return make_response(url, 200, {"data": [_resolution(TARGET_DOMAIN, RESOLVED_IP)],
                                            "meta": {"count": 7, "cursor": "N"}})
        netjail.responder = responder
        out = svc_keyed.vt_relations(TARGET_DOMAIN, ["resolutions"])
        item = out["results"]["resolutions"]["data"]["items"][0]
        assert item["type"] == "resolution" and item["ip"] == RESOLVED_IP and item["domain"] == TARGET_DOMAIN
        assert item["last_resolved"].startswith("2025-") and item["domain_detections"] == "2/62"
        ips = [e for e in out["entities"] if e["type"] == "ip"]
        assert [e["value"] for e in ips] == [RESOLVED_IP]
        assert ips[0]["last_seen"] == item["last_resolved"] and "first_seen" not in ips[0]
        assert ips[0]["link"] == f"https://www.virustotal.com/gui/ip-address/{RESOLVED_IP}"
        assert "passive DNS" in ips[0]["relation"]
        assert not any(e["value"] == TARGET_DOMAIN for e in out["entities"])  # never the target itself
        assert any("cursor='N'" in w for w in out["warnings"])
        assert_no_secrets(json.dumps(out))

    def test_ip_resolutions_give_domains(self, netjail, svc_keyed) -> None:  # noqa: ANN001
        netjail.responder = lambda m, url, kw: make_response(url, 200, {"data": [_resolution(SIBLING + ".", TARGET_IP)]})
        out = svc_keyed.vt_relations(TARGET_IP, ["resolutions"])
        assert "/ip_addresses/" + TARGET_IP + "/resolutions" in netjail.calls[0].url
        assert [(e["type"], e["value"]) for e in out["entities"]] == [("domain", SIBLING)]
        assert "noise" not in out["entities"][0]

    def test_cdn_ip_resolutions_are_shared_infrastructure(self, netjail, svc_keyed, monkeypatch) -> None:  # noqa: ANN001
        from stealthops import noise
        monkeypatch.setattr(noise, "cdn_for_ip", lambda ip, *a, **k: "ExampleCDN" if ip == TARGET_IP else None)
        netjail.responder = lambda m, url, kw: make_response(url, 200, {"data": [_resolution(SIBLING, TARGET_IP)]})
        out = svc_keyed.vt_relations(TARGET_IP, ["resolutions"])
        assert out["entities"][0]["noise"] == "shared_infrastructure"
        assert any("names that resolve to it" in w for w in out["warnings"])

    def test_subdomains(self, netjail, svc_keyed) -> None:  # noqa: ANN001
        netjail.responder = lambda m, url, kw: make_response(
            url, 200, {"data": [{"type": "domain", "id": SIBLING, "attributes": {}}], "meta": {"count": 1}})
        out = svc_keyed.vt_relations(TARGET_DOMAIN, "subdomains")
        assert netjail.calls[0].url.split("?")[0].endswith(f"/domains/{TARGET_DOMAIN}/subdomains")
        assert out["entities"][0]["value"] == SIBLING and "subdomain" in out["entities"][0]["relation"]

    def test_subdomains_refused_for_ip(self, netjail, svc_keyed) -> None:  # noqa: ANN001
        assert svc_keyed.vt_relations(TARGET_IP, ["subdomains"])["error"].startswith("unknown_relationship")
        assert netjail.calls == []

    def test_formatter_shows_other_side(self) -> None:
        from stealthops.formatter import format_vt_relations
        result = {"tool": "vt_relations", "target": TARGET_DOMAIN, "results": {"resolutions": {"ok": True, "data": {
            "target_kind": "domain", "relation": "IP this domain resolved to", "total": 1, "returned": 1,
            "items": [{"type": "resolution", "domain": TARGET_DOMAIN, "ip": RESOLVED_IP, "ip_detections": "0/62",
                       "last_resolved": "2025-12-06T00:00:00Z"}]}}}}
        text = format_vt_relations(result)
        assert f"0/62 {RESOLVED_IP}  last resolved 2025-12-06" in text


class TestVtFile:
    def test_report_and_metadata_entities(self, netjail, svc_keyed) -> None:  # noqa: ANN001
        netjail.responder = lambda m, url, kw: make_response(url, 200, _file_body())
        out = svc_keyed.vt_file(SHA.upper())
        assert netjail.calls[0].url == f"https://www.virustotal.com/api/v3/files/{SHA}"
        assert out["target"] == SHA and out["target_type"] == "file" and not out.get("error")
        data = out["results"]["virustotal"]["data"]
        assert data["detections"] == "12/63" and data["malicious"] == 12
        assert data["threat_label"] == "remoteadmin.example" and data["threat_categories"] == ["pua"]
        assert data["names"] == ["setup.msi", "Client.msi", "invoice.msi"] and data["names_total"] == 3
        assert data["pe_info"]["imphash"] == "f" * 32 and data["pe_info"]["compiled"].startswith("2023-")
        assert data["pe_info"]["section_count"] == 3
        assert data["signature"]["signers_details"][0]["thumbprint"] == "AB" * 20
        assert data["malicious_or_suspicious_findings"] == [
            {"engine": "EngineA", "category": "malicious", "result": "RemoteAdmin.Generic"}]
        assert data["first_submission"].startswith("2025-") and data["link"].endswith(SHA)
        values = {(e["type"], e["value"]): e for e in out["entities"]}
        assert values[("hash", SHA)]["first_seen"] == data["first_submission"]
        assert ("domain", "relay.example.com") in values  # host:port in a version-info string
        assert ("url", "https://help.evil-target.example/start") in values
        assert ("ip", "203.0.113.9") not in values  # TEST-NET: find_indicators keeps global IPs only
        assert "exiftool.Comments" in values[("url", "https://help.evil-target.example/start")]["relation"]
        # signer certificate fields, product names and file names are not hosts
        for junk in ("ca-certs.example.com", "crl.ca-certs.example.com", "asp.net", "client.app", "setup.msi"):
            assert ("domain", junk) not in values
        assert_no_secrets(json.dumps(out))

    def test_cached_second_call_no_network(self, netjail, svc_keyed) -> None:  # noqa: ANN001
        netjail.responder = lambda m, url, kw: make_response(url, 200, _file_body())
        svc_keyed.vt_file(SHA)
        again = svc_keyed.vt_file(SHA)
        assert len(netjail.calls) == 1 and again["results"]["virustotal"]["cached_at"]
        assert svc_keyed.vt_file(SHA, fresh=True) and len(netjail.calls) == 2

    def test_not_found_is_not_cached(self, netjail, svc_keyed) -> None:  # noqa: ANN001
        netjail.responder = lambda m, url, kw: make_response(url, 404, {"error": {"code": "NotFoundError"}})
        out = svc_keyed.vt_file("a" * 32)
        assert out["error"].startswith("not_found") and cache.get("a" * 32, "vt:file") is None

    def test_invalid_hash_no_call(self, netjail, svc_keyed) -> None:  # noqa: ANN001
        assert svc_keyed.vt_file("not-a-hash")["error"].startswith("invalid_hash")
        assert svc_keyed.vt_file("a" * 63)["error"].startswith("invalid_hash")
        assert netjail.calls == []

    def test_installer_keys_passed_through(self, netjail, svc_keyed) -> None:  # noqa: ANN001
        body = _file_body(msi_info={"Property": {"RelayHost": "relay2.example.com"}})
        netjail.responder = lambda m, url, kw: make_response(url, 200, body)
        out = svc_keyed.vt_file(SHA)
        data = out["results"]["virustotal"]["data"]
        assert data["installer_info"]["msi_info"]["Property"]["RelayHost"] == "relay2.example.com"
        assert any(e["value"] == "relay2.example.com" and "installer_info.msi_info" in e["relation"]
                   for e in out["entities"])
        assert not any("no MSI property data" in w for w in out.get("warnings") or [])

    def test_msi_without_installer_data_points_to_relations(self, netjail, svc_keyed) -> None:  # noqa: ANN001
        netjail.responder = lambda m, url, kw: make_response(url, 200, _file_body())
        out = svc_keyed.vt_file(SHA)
        assert any("contacted_domains" in w for w in out["warnings"])

    def test_formatter(self, netjail, svc_keyed) -> None:  # noqa: ANN001
        from stealthops.formatter import format_vt_relations
        netjail.responder = lambda m, url, kw: make_response(url, 200, _file_body())
        text = format_vt_relations(svc_keyed.vt_file(SHA))
        assert "=== VIRUSTOTAL VT FILE ===" in text and "detections: 12/63  remoteadmin.example" in text
        assert "imphash " + "f" * 32 in text and "first signer thumbprint " + "AB" * 20 in text
        assert "relay.example.com" in text


class TestLookupRefusesHashes:
    def test_hash_is_not_a_domain(self, netjail, svc_keyed) -> None:  # noqa: ANN001
        for value in ("a" * 32, "B" * 40, SHA):
            out = svc_keyed.lookup(value)
            assert out["error"].startswith("file_hash") and "vt_file" in out["error"]
            assert out["target_type"] == "file"
        assert netjail.calls == []
        assert not svc_keyed.lookup("deadbeef.example").get("error", "").startswith("file_hash")


class TestMcpAndConsole:
    def test_mcp_tool_listed_passive(self, svc_keyed) -> None:  # noqa: ANN001
        from mcp import Client
        from stealthops.mcp_server import build_server

        async def tools():  # noqa: ANN202
            async with Client(build_server(svc_keyed)) as client:
                return {t.name: t for t in (await client.list_tools()).tools}
        listed = asyncio.run(tools())
        assert listed["vt_file"].annotations.read_only_hint
        assert "resolutions" in listed["vt_relations"].description

    def test_stable_method(self) -> None:
        from stealthops.service import STABLE_METHODS
        assert "vt_file" in STABLE_METHODS

    def _run(self, monkeypatch, capsys, lines):  # noqa: ANN001
        from stealthops import service
        seen: list[str] = []

        def fake_vt_file(self, file_hash, defang=False, fresh=False):  # noqa: ANN001
            seen.append(file_hash)
            return {"tool": "vt_file", "target": file_hash.lower(), "results": {}, "error": "not_found: test"}
        monkeypatch.setattr(service.StealthService, "vt_file", fake_vt_file)
        monkeypatch.setattr(console, "execute_query", lambda *a, **k: (_ for _ in ()).throw(AssertionError("query")))
        feed = iter(lines)
        monkeypatch.setattr("builtins.input", lambda prompt="": next(feed))
        monkeypatch.setattr(console.os, "system", lambda cmd: 0)
        args = argparse.Namespace(mode="public", json=False, block_non_tor=False, headers=False, enrich="off",
                                  no_color=True, install_tor=False)
        assert console.run_console(args, FakeTor(up=False)) == 0
        return seen, capsys.readouterr().out

    def test_bare_hash_vt_hash_and_vtfile(self, isolated_env, monkeypatch, capsys) -> None:  # noqa: ANN001
        seen, out = self._run(monkeypatch, capsys, [SHA, f"vt {'a' * 32}", f"vtfile {'b' * 40}", "vtfile", "exit"])
        assert seen == [SHA, "a" * 32, "b" * 40]
        assert out.count("=== VIRUSTOTAL VT FILE ===") == 3 and "usage: vtfile" in out
