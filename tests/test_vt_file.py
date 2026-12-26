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


class TestLookupRoutesHashes:
    def test_hash_goes_to_file_lookup_never_dns(self, netjail, svc_keyed) -> None:  # noqa: ANN001
        netjail.responder = lambda m, url, kw: make_response(url, 404, {"error": {"code": "NotFoundError"}})
        for value in ("a" * 32, "B" * 40, SHA):
            out = svc_keyed.lookup(value)
            assert out["tool"] == "file_lookup" and out["target_type"] == "hash"
        assert not any("dns" in c.url or "rdap" in c.url for c in netjail.calls if c.kind == "http")
        assert not svc_keyed.lookup("deadbeef.example").get("tool") == "file_lookup"
        # other tools built on lookup still refuse a hash
        assert svc_keyed.lookup(SHA, _tool="dns_history")["error"].startswith("file_hash")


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

        def fake_vt_file(self, file_hash, defang=False, fresh=False, behaviour=False):  # noqa: ANN001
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
        monkeypatch.setenv("VIRUSTOTAL_API_KEY", "FAKEVIRUSTOTALkey0123456789a")
        seen, out = self._run(monkeypatch, capsys, [SHA, f"vt {'a' * 32}", f"vtfile {'b' * 40}", "vtfile", "exit"])
        assert seen == [SHA, "a" * 32, "b" * 40]   # the bare hash reaches VT through file_lookup
        assert out.count("=== VIRUSTOTAL VT FILE ===") == 2 and "usage: vtfile" in out
        assert "FILE LOOKUP" in out.upper()


# ---------------------------------------------------------------------------
# v1.1.55: sandbox behaviour summary, remote-access configs, version-string IPs
# ---------------------------------------------------------------------------
SC_THUMB = "0123456789abcdef"
# a synthetic RSA-2048 PUBLICKEYBLOB (header + exponent + a fake 256-byte modulus), URL-encoded as in k=
SC_KEY_BYTES = (bytes([6, 2, 0, 0, 0, 0xA4, 0, 0]) + b"RSA1" + (2048).to_bytes(4, "little")
                + (65537).to_bytes(4, "little") + bytes((i * 7 + 3) % 256 for i in range(256)))
SC_KEY = __import__("urllib.parse").parse.quote(__import__("base64").b64encode(SC_KEY_BYTES).decode(), safe="")
SC_KEY_SHA = __import__("hashlib").sha256(SC_KEY_BYTES).hexdigest()
SC_KEY_SECRET = SC_KEY[20:60]  # any middle stretch of the key text must never be returned
SC_GUID = "00000000-1111-2222-3333-444444444444"
SC_CMD = (f'"C:\\Program Files (x86)\\ScreenConnect Client ({SC_THUMB})\\ScreenConnect.ClientService.exe" '
          f'"?e=Access&y=Guest&h=relay.example.com&p=8041&s={SC_GUID}&k={SC_KEY}&t=&c=&c="')
TRMM_CMD = ('"C:\\Program Files\\TacticalAgent\\tacticalrmm.exe" -m install --api https://api.example.com '
            '--client-id 3 --site-id 7 --agent-type workstation --auth SYNTHETICSECRETTOKEN')
MESH_TEXT = "meshagent.exe MeshServer=wss://mesh.example.com:4443/agent.ashx ServerID=AABBCCDD MeshID=0xSYNTHETICMESH"


def _behaviour_body() -> dict:
    return {"data": {
        "command_executions": [SC_CMD, "C:\\Windows\\system32\\msiexec.exe /V", "dotnet Version=4.0.0.0 run"],
        "processes_created": ["C:\\Windows\\system32\\msiexec.exe /V"],
        "services_created": [f"ScreenConnect Client ({SC_THUMB})"],
        "services_started": [f"ScreenConnect Client ({SC_THUMB})"],
        "dns_lookups": [{"hostname": "relay.example.com", "resolved_ips": [TARGET_IP]},
                        {"hostname": "ctldl.windowsupdate.com", "resolved_ips": ["1.0.0.1"]}],
        "ip_traffic": [{"destination_ip": TARGET_IP, "destination_port": 8041, "transport_layer_protocol": "TCP"},
                       {"destination_ip": "1.0.0.1", "destination_port": 80, "transport_layer_protocol": "TCP"},
                       {"destination_ip": "10.0.0.5", "destination_port": 445, "transport_layer_protocol": "TCP"}],
        "http_conversations": [{"url": "http://ctldl.windowsupdate.com/msdownload/x.cab", "request_method": "GET",
                                "response_status_code": 200}],
        "registry_keys_set": [{"key": "HKLM\\SYSTEM\\CurrentControlSet\\Services\\ScreenConnect", "value": "x"}],
        "mutexes_created": ["Global\\synthetic-mutex"],
        "mitre_attack_techniques": [{"id": "T1543.003"}, {"id": "T1543.003"}, {"id": "T1219"}],
    }}


class TestRemoteAccessParser:
    def test_screenconnect(self) -> None:
        from stealthops import remote_access
        configs = remote_access.parse([SC_CMD, f"ScreenConnect Client ({SC_THUMB})"])
        assert len(configs) == 1 and len(configs[0].pop("evidence")) == 2
        assert configs == [{"tool": "screenconnect", "relay_host": "relay.example.com", "relay_port": 8041,
                            "session_id": SC_GUID, "session_type": "Access",
                            "instance_key_sha256": SC_KEY_SHA, "instance_key_bits": 2048,
                            "instance_key_hash_def": remote_access.INSTANCE_KEY_HASH_DEF,
                            "instance_thumbprint": SC_THUMB}]

    def test_thumbprint_from_service_name_folds_in(self) -> None:
        from stealthops import remote_access
        cmd = SC_CMD.replace(f"ScreenConnect Client ({SC_THUMB})", "SC")
        configs = remote_access.parse([cmd, f"ScreenConnect Client ({SC_THUMB.upper()})"])
        assert len(configs) == 1 and configs[0]["instance_thumbprint"] == SC_THUMB

    def test_two_instances_stay_apart(self) -> None:
        from stealthops import remote_access
        other = SC_CMD.replace("relay.example.com", "relay2.example.com").replace(SC_THUMB, "f" * 16)
        assert [c["relay_host"] for c in remote_access.parse([SC_CMD, other])] == ["relay.example.com",
                                                                                  "relay2.example.com"]

    def test_tacticalrmm_and_meshcentral(self) -> None:
        from stealthops import remote_access
        trmm, mesh = remote_access.parse([TRMM_CMD, MESH_TEXT])
        assert trmm["api_url"] == "https://api.example.com" and trmm["relay_host"] == "api.example.com"
        assert trmm["client_id"] == "3" and trmm["site_id"] == "7" and len(trmm["auth_token_sha256"]) == 64
        assert trmm["auth_token_hash_def"] == remote_access.TEXT_HASH_DEF
        assert mesh.pop("evidence")[0]["text"].endswith("MeshID=[sha256:" + mesh["mesh_id_sha256"][:16] + "]")
        assert mesh == {"tool": "meshcentral", "server_url": "wss://mesh.example.com:4443/agent.ashx",
                        "relay_host": "mesh.example.com", "relay_port": 4443, "server_id": "aabbccdd",
                        "mesh_id_sha256": mesh["mesh_id_sha256"], "mesh_id_hash_def": remote_access.TEXT_HASH_DEF}
        assert "SYNTHETIC" not in json.dumps([trmm, mesh])

    def test_unrelated_query_strings_ignored(self) -> None:
        from stealthops import remote_access
        assert remote_access.parse(["curl https://example.com/?h=1&k=2", "setup.exe /S", ""]) == []

    def test_mask(self) -> None:
        from stealthops import remote_access
        masked = remote_access.mask(SC_CMD) + remote_access.mask(TRMM_CMD) + remote_access.mask(MESH_TEXT)
        for secret in (SC_KEY_SECRET, "SYNTHETICSECRETTOKEN", "SYNTHETICMESH"):
            assert secret not in masked
        assert "h=relay.example.com" in masked and masked.count("sha256:") == 3
        assert f"k=[key sha256:{SC_KEY_SHA[:16]}]" in masked


class TestVersionStrings:
    def test_version_fields_and_values_not_ips(self, netjail, svc_keyed) -> None:  # noqa: ANN001
        body = _file_body(exiftool={"FileVersionNumber": "1.0.0.0", "ProductVersion": "8.8.8.8",
                                    "Comments": "build v1.0.0.1 talks to 149.112.112.112"})
        netjail.responder = lambda m, url, kw: make_response(url, 200, body)
        ips = {e["value"] for e in svc_keyed.vt_file(SHA)["entities"] if e["type"] == "ip"}
        assert ips == {"149.112.112.112"}


class TestBehaviour:
    def _responder(self, behaviour_status: int = 200, behaviour_body: dict | None = None):  # noqa: ANN202
        def responder(m, url, kw):  # noqa: ANN001
            if url.endswith("/behaviour_summary"):
                return make_response(url, behaviour_status, behaviour_body if behaviour_body is not None
                                     else _behaviour_body())
            return make_response(url, 200, _file_body(sandbox_verdicts={
                "Zenbox": {"category": "malicious", "malware_names": []}, "CAPE": {"category": "harmless"}}))
        return responder

    def test_off_by_default(self, netjail, svc_keyed) -> None:  # noqa: ANN001
        netjail.responder = self._responder()
        out = svc_keyed.vt_file(SHA)
        assert len(netjail.calls) == 1 and "remote_access" not in out and "virustotal_behaviour" not in out["results"]
        assert any("behaviour=true" in w for w in out["warnings"])

    def test_summary_entities_and_config(self, netjail, svc_keyed) -> None:  # noqa: ANN001
        netjail.responder = self._responder()
        out = svc_keyed.vt_file(SHA, behaviour=True)
        assert netjail.calls[1].url == f"https://www.virustotal.com/api/v3/files/{SHA}/behaviour_summary"
        data = out["results"]["virustotal_behaviour"]["data"]
        assert data["sandboxes"] == ["CAPE", "Zenbox"] and data["mitre_attack_techniques"] == ["T1219", "T1543.003"]
        assert data["registry_keys_set"] == ["HKLM\\SYSTEM\\CurrentControlSet\\Services\\ScreenConnect"]
        assert data["ip_traffic"][0] == {"ip": TARGET_IP, "port": 8041, "protocol": "TCP"}
        dumped = json.dumps(out)
        assert SC_KEY_SECRET not in dumped and "[key sha256:" in data["command_executions"][0]
        assert out["remote_access"][0]["relay_host"] == "relay.example.com"
        assert out["remote_access"][0]["instance_thumbprint"] == SC_THUMB
        by = {(e["type"], e["value"]): e for e in out["entities"]}
        relay = by[("domain", "relay.example.com")]
        assert "noise" not in relay and "screenconnect relay (sandbox command line)" in relay["relations"]
        assert "sandbox DNS lookup" in relay["relations"]
        assert "noise" not in by[("ip", TARGET_IP)]
        assert by[("domain", "ctldl.windowsupdate.com")]["noise"] == "sandbox_background"
        assert by[("ip", "1.0.0.1")]["noise"] == "sandbox_background"
        assert by[("url", "http://ctldl.windowsupdate.com/msdownload/x.cab")]["noise"] == "sandbox_background"
        assert ("ip", "10.0.0.5") not in by and ("ip", "4.0.0.0") not in by
        assert out["entities"][-1].get("noise")  # background sorted last
        assert_no_secrets(dumped)

    def test_cached(self, netjail, svc_keyed) -> None:  # noqa: ANN001
        netjail.responder = self._responder()
        svc_keyed.vt_file(SHA, behaviour=True)
        again = svc_keyed.vt_file(SHA, behaviour=True)
        assert len(netjail.calls) == 2 and again["results"]["virustotal_behaviour"]["cached_at"]
        assert again["remote_access"][0]["relay_port"] == 8041

    def test_no_reports(self, netjail, svc_keyed) -> None:  # noqa: ANN001
        netjail.responder = self._responder(behaviour_body={"data": {}})
        out = svc_keyed.vt_file(SHA, behaviour=True)
        assert out["remote_access"] == [] and any("no sandbox reports" in w for w in out["warnings"])
        assert cache.get(SHA, "vt:behaviour") is None and not out.get("error")

    def test_behaviour_error_keeps_file_report(self, netjail, svc_keyed) -> None:  # noqa: ANN001
        netjail.responder = self._responder(behaviour_status=500, behaviour_body={})
        out = svc_keyed.vt_file(SHA, behaviour=True)
        assert not out.get("error") and out["results"]["virustotal"]["ok"]
        assert out["results"]["virustotal_behaviour"]["ok"] is False
        assert any(w.startswith("behaviour:") for w in out["warnings"])

    def test_not_found_file_skips_behaviour_call(self, netjail, svc_keyed) -> None:  # noqa: ANN001
        netjail.responder = lambda m, url, kw: make_response(url, 404, {"error": {"code": "NotFoundError"}})
        svc_keyed.vt_file(SHA, behaviour=True)
        assert len(netjail.calls) == 1

    def test_formatter(self, netjail, svc_keyed) -> None:  # noqa: ANN001
        from stealthops.formatter import format_vt_relations
        netjail.responder = self._responder()
        text = format_vt_relations(svc_keyed.vt_file(SHA, behaviour=True))
        assert "=== SANDBOX BEHAVIOUR (VirusTotal, merged) ===" in text
        assert "REMOTE ACCESS screenconnect: relay_host relay.example.com, relay_port 8041" in text
        assert "relay.example.com -> " + TARGET_IP in text and SC_KEY_SECRET not in text

    def test_console_flag(self, isolated_env, monkeypatch, capsys) -> None:  # noqa: ANN001
        from stealthops import service
        seen: list[bool] = []
        monkeypatch.setattr(service.StealthService, "vt_file",
                            lambda self, h, defang=False, fresh=False, behaviour=False:
                            seen.append(behaviour) or {"tool": "vt_file", "target": h, "results": {}})
        feed = iter([f"vtfile {SHA} behaviour", f"vtfile {SHA}", f"vtfile {SHA} b", "exit"])
        monkeypatch.setattr("builtins.input", lambda prompt="": next(feed))
        monkeypatch.setattr(console.os, "system", lambda cmd: 0)
        args = argparse.Namespace(mode="public", json=False, block_non_tor=False, headers=False, enrich="off",
                                  no_color=True, install_tor=False)
        assert console.run_console(args, FakeTor(up=False)) == 0
        assert seen == [True, False, True]


# ---------------------------------------------------------------------------
# v1.1.56: per-sandbox fallback, thumbprint in any field, MeshAgent inference, noise rules
# ---------------------------------------------------------------------------
SC_THUMB2 = "fedcba9876543210"
SC_ARGS_NO_PATH = f'"?e=Access&y=Guest&h=relay.example.com&p=8041&s={SC_GUID}&k={SC_KEY}"'


def _report(sandbox: str, **attrs) -> dict:  # noqa: ANN003
    return {"type": "file_behaviour", "id": f"{SHA}_{sandbox}", "attributes": {"sandbox_name": sandbox, **attrs}}


class _Responder:
    def __init__(self, summary: dict, reports: list | None = None, file_extra: dict | None = None,
                 reports_status: int = 200) -> None:
        self.summary, self.reports, self.file_extra, self.reports_status = summary, reports or [], file_extra or {}, reports_status

    def __call__(self, m, url, kw):  # noqa: ANN001, ANN204
        path = url.split("?")[0]
        if path.endswith("/behaviour_summary"):
            return make_response(url, 200, {"data": self.summary})
        if path.endswith("/behaviours"):
            return make_response(url, self.reports_status, {"data": self.reports, "meta": {}})
        return make_response(url, 200, _file_body(**self.file_extra))


class TestParserV56:
    def test_partial_record_and_any_path_form(self) -> None:
        from stealthops import remote_access
        configs = remote_access.parse([
            f"%ProgramFiles(x86)%\\ScreenConnect Client ({SC_THUMB})\\ScreenConnect.WindowsClient.exe",
            f"HKLM\\SYSTEM\\CurrentControlSet\\Control\\SafeBoot\\Network\\ScreenConnect Client ({SC_THUMB})"])
        assert [e["text"][:5] for e in configs[0].pop("evidence")] == ["%Prog", "HKLM\\"]
        assert configs == [{"tool": "screenconnect", "instance_thumbprint": SC_THUMB, "relay_host": None}]

    def test_thumbprint_only_not_guessed_between_two_instances(self) -> None:
        from stealthops import remote_access
        other = SC_ARGS_NO_PATH.replace("relay.example.com", "relay2.example.com").replace(SC_GUID, "x")
        configs = remote_access.parse([SC_ARGS_NO_PATH, other, f"ScreenConnect Client ({SC_THUMB})"])
        assert len(configs) == 3 and not any(c.get("instance_thumbprint") and c.get("relay_host") for c in configs)

    def test_sources(self) -> None:
        from stealthops import remote_access
        configs = remote_access.parse([("sandbox:A", f"ScreenConnect Client ({SC_THUMB})"),
                                       ("sandbox:B", SC_ARGS_NO_PATH)])
        assert configs[0]["sources"] == ["sandbox:B", "sandbox:A"] or configs[0]["sources"] == ["sandbox:A", "sandbox:B"]
        assert configs[0]["relay_host"] == "relay.example.com" and configs[0]["instance_thumbprint"] == SC_THUMB


class TestPerSandboxFallback:
    def test_summary_gaps_filled_from_sandbox_reports(self, netjail, svc_keyed) -> None:  # noqa: ANN001
        summary = {"registry_keys_set": [{"key": f"HKLM\\SYSTEM\\SafeBoot\\Network\\ScreenConnect Client ({SC_THUMB})"}],
                   "dns_lookups": [{"hostname": "relay.example.com", "resolved_ips": [TARGET_IP]}]}
        reports = [_report("SandboxA", command_executions=[f"ScreenConnect.ClientService.exe {SC_ARGS_NO_PATH}"]),
                   _report("SandboxB", processes_tree=[{"name": "msiexec.exe", "children": [
                       {"name": f"C:\\Program Files (x86)\\ScreenConnect Client ({SC_THUMB})\\x.exe"}]}])]
        netjail.responder = _Responder(summary, reports)
        out = svc_keyed.vt_file(SHA, behaviour=True)
        assert [c.url.split("?")[0].rsplit("/", 1)[-1] for c in netjail.calls] == [SHA, "behaviour_summary", "behaviours"]
        assert "limit=40" in netjail.calls[2].url
        (config,) = out["remote_access"]
        assert config["relay_host"] == "relay.example.com" and config["instance_thumbprint"] == SC_THUMB
        assert config["relay_port"] == 8041 and "summary" in config["sources"] and "sandbox:SandboxA" in config["sources"]
        reports_view = out["results"]["virustotal_behaviour"]["data"]["sandbox_reports"]
        assert reports_view["fetched"] and reports_view["sandboxes"] == ["SandboxA", "SandboxB"]
        assert "SandboxA" in reports_view["contributed_remote_access"]
        dumped = json.dumps(out)
        assert SC_KEY_SECRET not in dumped and "candidate_strings" not in dumped

    def test_complete_summary_skips_reports_unless_full(self, netjail, svc_keyed) -> None:  # noqa: ANN001
        netjail.responder = _Responder(_behaviour_body()["data"], [_report("SandboxA", command_executions=["x"])])
        svc_keyed.vt_file(SHA, behaviour=True)
        assert len(netjail.calls) == 2
        out = svc_keyed.vt_file(SHA, behaviour="full")
        assert len(netjail.calls) == 3 and out["results"]["virustotal_behaviour"]["data"]["sandbox_reports"]["fetched"]
        svc_keyed.vt_file(SHA, behaviour="full")
        assert len(netjail.calls) == 3  # file, summary and reports all cached

    def test_partial_record_gets_relay_candidates(self, netjail, svc_keyed) -> None:  # noqa: ANN001
        summary = {"services_created": [f"ScreenConnect Client ({SC_THUMB2})"],
                   "dns_lookups": [{"hostname": "relay.example.com", "resolved_ips": [TARGET_IP]},
                                   {"hostname": "quiet.example.com", "resolved_ips": ["149.112.112.10"]},
                                   {"hostname": "www.msn.com", "resolved_ips": ["1.0.0.1"]}],
                   "ip_traffic": [{"destination_ip": TARGET_IP, "destination_port": 8041},
                                  {"destination_ip": "1.0.0.1", "destination_port": 443}]}
        netjail.responder = _Responder(summary, [])
        out = svc_keyed.vt_file(SHA, behaviour=True)
        (config,) = out["remote_access"]
        assert config["relay_host"] is None and config["instance_thumbprint"] == SC_THUMB2
        assert config["relay_candidates"] == ["relay.example.com"] and config["relay_candidates_basis"] == "sandbox DNS + traffic"

    def test_reports_error_keeps_summary(self, netjail, svc_keyed) -> None:  # noqa: ANN001
        netjail.responder = _Responder({"services_created": [f"ScreenConnect Client ({SC_THUMB})"]}, reports_status=500)
        out = svc_keyed.vt_file(SHA, behaviour=True)
        assert out["remote_access"][0]["instance_thumbprint"] == SC_THUMB
        assert out["results"]["virustotal_behaviour"]["data"]["sandbox_reports"]["fetched"] is False
        assert any("per-sandbox reports" in w for w in out["warnings"])


class TestMeshInference:
    def _summary(self, extra_host: str | None = None) -> dict:
        dns = [{"hostname": "mesh.example.com", "resolved_ips": [TARGET_IP]},
               {"hostname": "ctldl.windowsupdate.com", "resolved_ips": ["1.0.0.1"]}]
        traffic = [{"destination_ip": TARGET_IP, "destination_port": 443}, {"destination_ip": "1.0.0.1", "destination_port": 80}]
        if extra_host:
            dns.append({"hostname": extra_host, "resolved_ips": ["149.112.112.10"]})
            traffic.append({"destination_ip": "149.112.112.10", "destination_port": 443})
        return {"dns_lookups": dns, "ip_traffic": traffic}

    def test_single_candidate(self, netjail, svc_keyed) -> None:  # noqa: ANN001
        netjail.responder = _Responder(self._summary(), [], file_extra={"meaningful_name": "MeshAgent.exe"})
        out = svc_keyed.vt_file(SHA, behaviour=True)
        assert out["remote_access"] == [{"tool": "meshcentral", "inferred": True, "basis": "sandbox DNS + traffic",
                                         "server_host": "mesh.example.com"}]
        relay = next(e for e in out["entities"] if e["value"] == "mesh.example.com")
        assert "meshcentral relay (inferred from sandbox DNS + traffic)" in relay["relations"]

    def test_two_candidates_and_yara_detection(self, netjail, svc_keyed) -> None:  # noqa: ANN001
        netjail.responder = _Responder(self._summary("other.example.com"), [],
                                       file_extra={"crowdsourced_yara_results": [{"rule_name": "INDICATOR_RMM_MeshAgent"}]})
        (config,) = svc_keyed.vt_file(SHA, behaviour=True)["remote_access"]
        assert config["server_candidates"] == ["mesh.example.com", "other.example.com"] and "server_host" not in config

    def test_not_a_mesh_file(self, netjail, svc_keyed) -> None:  # noqa: ANN001
        netjail.responder = _Responder(self._summary(), [])
        assert svc_keyed.vt_file(SHA, behaviour=True)["remote_access"] == []


class TestNoiseRulesV56:
    def test_microsoft_cdn_names_and_github(self, netjail, svc_keyed) -> None:  # noqa: ANN001
        summary = {
            "dns_lookups": [{"hostname": "img-s-msn-com.akamaized.net", "resolved_ips": ["1.0.0.1"]},
                            {"hostname": "bg.microsoft.map.fastly.net", "resolved_ips": []},
                            {"hostname": "ecs-office.s-0005.dual-s-msedge.net", "resolved_ips": []},
                            {"hostname": "cdn-files.akamaized.net", "resolved_ips": []},
                            {"hostname": "github.com", "resolved_ips": []},
                            {"hostname": "objects.githubusercontent.com", "resolved_ips": []}],
            "command_executions": ["curl https://api.msn.com/v1/x",
                                   "curl -o a.exe https://github.com/someone/agent/releases/download/v1/a.exe"]}
        netjail.responder = _Responder(summary, [])
        out = svc_keyed.vt_file(SHA, behaviour=True)
        tags = {e["value"]: e.get("noise") for e in out["entities"]}
        for host in ("img-s-msn-com.akamaized.net", "bg.microsoft.map.fastly.net",
                     "ecs-office.s-0005.dual-s-msedge.net", "1.0.0.1", "https://api.msn.com/v1/x"):
            assert tags[host] == "sandbox_background", host
        assert tags["cdn-files.akamaized.net"] is None  # a bare CDN name can be anyone's
        assert tags["github.com"] == "shared_infrastructure" and tags["objects.githubusercontent.com"] == "shared_infrastructure"
        assert tags["https://github.com/someone/agent/releases/download/v1/a.exe"] is None
        rows = {r["hostname"]: r for r in out["results"]["virustotal_behaviour"]["data"]["dns_lookups"]}
        assert rows["img-s-msn-com.akamaized.net"]["background"] and "background" not in rows["cdn-files.akamaized.net"]

    def test_console_full(self, isolated_env, monkeypatch, capsys) -> None:  # noqa: ANN001
        from stealthops import service
        seen: list = []
        monkeypatch.setattr(service.StealthService, "vt_file",
                            lambda self, h, defang=False, fresh=False, behaviour=False:
                            seen.append(behaviour) or {"tool": "vt_file", "target": h, "results": {}})
        feed = iter([f"vtfile {SHA} full", "exit"])
        monkeypatch.setattr("builtins.input", lambda prompt="": next(feed))
        monkeypatch.setattr(console.os, "system", lambda cmd: 0)
        args = argparse.Namespace(mode="public", json=False, block_non_tor=False, headers=False, enrich="off",
                                  no_color=True, install_tor=False)
        assert console.run_console(args, FakeTor(up=False)) == 0
        assert seen == ["full"]


# ---------------------------------------------------------------------------
# key canonicalization, thumbprint merge, evidence, MeshAgent warning, known-noise IPs
# ---------------------------------------------------------------------------
def _sc_line(key: str, thumb: str = SC_THUMB) -> str:
    return (f'"C:\\Program Files (x86)\\ScreenConnect Client ({thumb})\\ScreenConnect.ClientService.exe" '
            f'"?e=Access&y=Guest&h=relay.example.com&p=8041&s={SC_GUID}&k={key}"')


class TestKeyCanonical:
    def test_double_encoded_and_cut_keys_are_one_instance(self) -> None:
        from urllib.parse import quote
        from stealthops import remote_access
        double = quote(SC_KEY, safe="")          # %2B -> %252B
        cut = SC_KEY[:200]                        # sandbox cut the value
        tiny = SC_KEY[:59]
        configs = remote_access.parse([("sandbox:A", _sc_line(double), "command_executions"),
                                       ("sandbox:B", _sc_line(cut), "command_executions"),
                                       ("sandbox:C", _sc_line(tiny), "processes_tree"),
                                       ("summary", _sc_line(SC_KEY), "command_executions")])
        assert len(configs) == 1
        (config,) = configs
        assert config["instance_key_sha256"] == SC_KEY_SHA and config["instance_key_bits"] == 2048
        assert "instance_key_truncated" not in config and "instance_key_sha256_variants" not in config
        assert config["sources"] == ["sandbox:A", "sandbox:B", "sandbox:C", "summary"]
        assert len(config["evidence"]) == 3 and config["evidence"][0] == {
            "source": "sandbox:A", "field": "command_executions", "text": config["evidence"][0]["text"]}
        assert f"[key sha256:{SC_KEY_SHA[:16]}]" in config["evidence"][0]["text"]
        assert "[key, cut by the sandbox]" in config["evidence"][1]["text"]

    def test_only_cut_key_is_flagged_not_hashed(self) -> None:
        from stealthops import remote_access
        (config,) = remote_access.parse([_sc_line(SC_KEY[:120])])
        assert config["instance_key_truncated"] is True and "instance_key_sha256" not in config

    def test_raw_plus_signs_survive(self) -> None:
        from urllib.parse import unquote
        from stealthops import remote_access
        (config,) = remote_access.parse([_sc_line(unquote(SC_KEY))])  # '+' and '/' unencoded in the query
        assert config["instance_key_sha256"] == SC_KEY_SHA

    def test_same_thumbprint_different_keys_become_variants(self) -> None:
        import base64
        from urllib.parse import quote
        from stealthops import remote_access
        other = SC_KEY_BYTES[:-1] + b"\x00"
        other_key = quote(base64.b64encode(other).decode(), safe="")
        (config,) = remote_access.parse([_sc_line(SC_KEY), _sc_line(other_key)])
        assert config["instance_key_sha256"] == SC_KEY_SHA
        assert config["instance_key_sha256_variants"] == [__import__("hashlib").sha256(other).hexdigest()]

    def test_different_thumbprints_stay_apart(self) -> None:
        from stealthops import remote_access
        assert len(remote_access.parse([_sc_line(SC_KEY), _sc_line(SC_KEY, SC_THUMB2)])) == 2


class TestEvidenceAndWarnings:
    def test_evidence_names_the_field(self, netjail, svc_keyed) -> None:  # noqa: ANN001
        summary = {"registry_keys_set": [{"key": f"HKLM\\SYSTEM\\SafeBoot\\Network\\ScreenConnect Client ({SC_THUMB})"}]}
        reports = [_report("SandboxA", files_written=[f"C:\\Program Files (x86)\\ScreenConnect Client ({SC_THUMB})\\a.dll"])]
        netjail.responder = _Responder(summary, reports)
        (config,) = svc_keyed.vt_file(SHA, behaviour=True)["remote_access"]
        where = {(e.get("source"), e.get("field")) for e in config["evidence"]}
        assert ("summary", "registry_keys_set") in where and ("sandbox:SandboxA", "files_written") in where

    def test_mesh_agent_without_server_lookup_warns(self, netjail, svc_keyed) -> None:  # noqa: ANN001
        netjail.responder = _Responder({"command_executions": ["MeshAgent.exe -install"]}, [],
                                       file_extra={"meaningful_name": "MeshAgent.exe"})
        out = svc_keyed.vt_file(SHA, behaviour=True)
        assert out["remote_access"] == [] and any("no server lookup" in w for w in out["warnings"])

    def test_local_known_noise_ip(self, netjail, svc_keyed, monkeypatch, tmp_path) -> None:  # noqa: ANN001
        from stealthops import noise
        listing = tmp_path / "known_noise.txt"
        listing.write_text("149.112.112.0/28   # always contacted by the sandbox\n203.0.113.0/24\n", encoding="utf-8")
        monkeypatch.setenv("STEALTHOPS_KNOWN_NOISE", str(listing))
        noise.load_known_noise(refresh=True)
        try:
            summary = {"ip_traffic": [{"destination_ip": "149.112.112.10", "destination_port": 443},
                                      {"destination_ip": TARGET_IP, "destination_port": 443}]}
            netjail.responder = _Responder(summary, [])
            tags = {e["value"]: e for e in svc_keyed.vt_file(SHA, behaviour=True)["entities"] if e["type"] == "ip"}
            assert tags["149.112.112.10"]["noise"] == "known_noise_ip"
            assert "always contacted" in tags["149.112.112.10"]["noise_reason"]
            assert "noise" not in tags[TARGET_IP]
        finally:
            monkeypatch.delenv("STEALTHOPS_KNOWN_NOISE")
            noise.load_known_noise(refresh=True)
