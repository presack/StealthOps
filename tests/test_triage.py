"""Triage (tria.ge) provider + triage_file, and file_lookup (all file sources side by side).

Fixtures follow the shapes seen live on 2026-12-24 (synthetic values): search rows carry no score /
family / tags (they come from /summary), behavioral reports carry the network."""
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
     "submitted": "2026-12-01T10:00:00Z", "completed": "2026-12-01T10:05:00Z", "sha256": SHA},
    {"id": "261115-old00001", "status": "reported", "kind": "file", "filename": "inv.exe",
     "submitted": "2026-11-15T10:00:00Z"},
], "next": "2026-11-15T10:00:00Z"}            # set even on a short page (live)
TG_SUMMARIES = {
    "261201-abcd1234": {"sample": "261201-abcd1234", "status": "reported", "score": 10, "tasks": {
        "261201-abcd1234-behavioral1": {"kind": "behavioral", "status": "reported", "score": 10,
                                        "tags": ["family:examplerat", "rat"]},
        "261201-abcd1234-static1": {"kind": "static", "status": "reported", "score": 3, "tags": ["upx"]}}},
    "261115-old00001": {"sample": "261115-old00001", "status": "reported", "score": 1, "tasks": {}},
}
TG_REPORT = {
    "analysis": {"score": 10, "ttp": ["T1071"]},
    "processes": [{"procid": 1, "image": "C:\\Users\\Admin\\invoice.exe", "cmd": "\"C:\\Users\\Admin\\invoice.exe\"",
                   "orig": True},
                  {"procid": 2, "image": "/bin/sh", "cmd": ["/bin/sh", "-c", "id"]}],
    "network": {
        "flows": [
            {"id": 1, "src": "10.127.0.5:5000", "dst": "8.8.8.8:53", "proto": "udp", "procid": 1,
             "protocols": ["dns"], "domain": "relay.example.com", "tx_bytes": 70, "rx_bytes": 90},
            {"id": 2, "src": "10.127.0.5:5001", "dst": "203.0.113.10:443", "proto": "tcp", "procid": 1,
             "protocols": ["tls"], "domain": "relay.example.com", "tx_bytes": 900, "rx_bytes": 4000},
            {"id": 3, "src": "10.127.0.5:5002", "dst": "1.0.0.1:80", "proto": "tcp", "procid": 1,
             "protocols": ["http"], "domain": "c.pki.goog", "tx_bytes": 100, "rx_bytes": 800}],
        "requests": [
            {"flow": 1, "index": 1, "dns_request": {"domains": ["relay.example.com"]}},
            {"flow": 1, "index": 1, "dns_response": {"domains": ["relay.example.com"], "answers": [
                {"name": "relay.example.com", "type": "IN A", "value": "203.0.113.10"}]}},
            {"flow": 4, "index": 1, "dns_response": {"domains": ["www.msftconnecttest.com", "edge.example.net"],
             "answers": [{"name": "www.msftconnecttest.com", "type": "IN CNAME", "value": "edge.example.net"},
                         {"name": "edge.example.net", "type": "IN A", "value": "1.0.0.2"}]}},
            {"flow": 2, "index": 1, "http_request": {"method": "POST", "url": "http://relay.example.com/gate.php",
                                                       "request": "POST /gate.php HTTP/1.1", "headers": []}},
            {"flow": 2, "index": 1, "http_response": {"status": "200"}},
            {"flow": 3, "index": 1, "http_request": {"method": "GET", "url": "http://c.pki.goog/r/r1.crl"}}]},
}
TG_OVERVIEW = {
    "sample": {"id": "261201-abcd1234", "target": "invoice.exe", "size": 1234, "md5": "d" * 32, "sha1": "c" * 40,
               "sha256": SHA, "created": "2026-12-01T10:00:00Z", "completed": "2026-12-01T10:05:00Z", "score": 10},
    "analysis": {"score": 10, "family": ["examplerat"], "tags": ["family:examplerat", "rat"]},
    "targets": [{"target": "invoice.exe", "score": 10, "tags": ["rat"],
                 "signatures": [{"name": "ExampleRAT payload", "score": 10, "ttp": ["T1055"]},
                                {"name": "Reads registry", "score": 3, "ttp": ["T1012"]}],
                 "iocs": {"domains": ["relay.example.com", "www.msftconnecttest.com"], "ips": ["203.0.113.10", "8.8.8.8", "1.0.0.2", "127.0.0.1"],
                          "urls": ["http://relay.example.com/gate.php"]}}],
    "tasks": {"261201-abcd1234-behavioral1": {"kind": "behavioral", "status": "reported", "score": 10},
              "261201-abcd1234-static1": {"kind": "static", "status": "reported", "score": 3}},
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
    if "/samples/261201-abcd1234/behavioral1/report_triage.json" in url:
        return make_response(url, 200, TG_REPORT)
    for sid, body in TG_SUMMARIES.items():
        if f"/samples/{sid}/summary" in url:
            return make_response(url, 200, body)
    return make_response(url, 404, {"error": "NOT_FOUND"})


class TestTriageProvider:
    def test_spec(self) -> None:
        assert PROVIDER_SPECS["triage"].env_vars == ("TRIAGE_API_KEY",)
        assert PROVIDER_ALIASES["tg"] == "triage"

    def test_domain_search(self, netjail) -> None:  # noqa: ANN001
        seen = []
        netjail.responder = lambda m, url, kw: (seen.append((url, kw.get("headers"))), _tg(m, url, kw))[1]
        out = triage.run("evil-target.example", "tg-key")
        assert "query=domain%3Aevil-target.example" in seen[0][0] and seen[0][1]["Authorization"] == "Bearer tg-key"
        assert out["sample_count"] == 2 and out["high_score_count"] == 1 and out["families"] == {"examplerat": 1}
        assert out["calls_made"] == 3 and out["samples"][0]["score"] == 10      # score / family from /summary
        assert out["samples"][0]["family"] == "examplerat" and "more than" not in str(out.get("note"))
        assert out["samples"][0]["link"] == "https://tria.ge/261201-abcd1234" and "risk" not in out
        assert ("hash", SHA) in {(e["type"], e["value"]) for e in ent.extract("triage", out)}
        assert "1 of 2 scored 8+" in triage.summary(out)

    def test_file_report(self, netjail) -> None:  # noqa: ANN001
        netjail.responder = _tg
        out = triage.file_report(SHA, "k")
        assert out["found"] and out["submissions"] == 2 and out["calls_made"] == 3   # search, overview, 1 report
        rep = out["report"]
        assert rep["score"] == 10 and rep["family"] == ["examplerat"]
        assert rep["attack_techniques"] == ["T1012", "T1055", "T1071"]               # + the report's ttp
        net = rep["network"]
        assert net["resolvers"] == ["8.8.8.8"] and net["tasks_read"] == ["behavioral1"]
        conn = net["connections"][0]
        assert conn["dst"] == "203.0.113.10:443" and conn["domain"] == "relay.example.com"
        assert conn["process"].endswith("invoice.exe") and conn["tx_bytes"] == 900
        assert {"name": "www.msftconnecttest.com", "answers": ["1.0.0.2"], "chain": ["edge.example.net"]} in net["dns"]
        assert net["http_requests"][0] == {"method": "POST", "url": "http://relay.example.com/gate.php", "status": "200"}
        assert net["processes"][1]["cmd"] == "/bin/sh -c id"                         # Linux argv lists joined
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
        assert rels[("ip", "8.8.8.8")].get("noise") == "sandbox_background"   # the sandbox's resolver
        assert rels[("ip", "1.0.0.2")].get("noise") == "sandbox_background"   # behind a background CNAME chain
        assert rels[("ip", "1.0.0.1")].get("noise") is None                     # C2 stays a lead (also a CRL host)
        assert ("ip", "127.0.0.1") not in rels                                  # loopback never a lead
        assert rels[("url", "http://c.pki.goog/r/r1.crl")].get("noise") == "sandbox_background"
        assert ("hash", SHA) not in rels                                        # the queried hash itself
        assert not any("not yet checked" in w for w in out["warnings"])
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


class TestTriageLiveShapes:
    """Behaviour found with a live key (2026-12-24)."""

    def test_url_target_searches_its_host(self, netjail) -> None:  # noqa: ANN001
        seen = []
        netjail.responder = lambda m, url, kw: (seen.append(url), _tg(m, url, kw))[1]
        out = triage.run("http://evil-target.example/gate.php?x=1", "k")
        assert "query=domain%3Aevil-target.example" in seen[0] and "url%3A" not in seen[0]
        assert "url: search is too slow" in out["note"]

    def test_ip_without_hits_explains_index(self, netjail) -> None:  # noqa: ANN001
        netjail.responder = lambda m, url, kw: make_response(url, 200, {"data": [], "next": "x"})
        out = triage.run("1.0.0.1", "k")
        assert out["sample_count"] == 0 and "no hits says little" in out["note"]

    def test_full_page_means_more(self, netjail) -> None:  # noqa: ANN001
        rows = [dict(TG_SEARCH["data"][1], id=f"261115-x{i:07d}") for i in range(triage.SEARCH_LIMIT)]
        netjail.responder = lambda m, url, kw: make_response(url, 200, {"data": rows, "next": "cursor"}) \
            if "/search" in url else make_response(url, 404, {})
        out = triage.search("family:examplerat", "k")
        assert out["more"] and out["next"] == "cursor"

    def test_scanning_sample_keeps_named_destinations_only(self, netjail, svc_keyed, monkeypatch) -> None:  # noqa: ANN001
        monkeypatch.setenv("TRIAGE_API_KEY", "FAKETRIAGEkey0123456789abcdef")
        flows = [{"id": i, "dst": f"198.51.100.{i % 250}:{23 + i // 250}", "proto": "tcp", "domain": f"198.51.100.{i % 250}",
                  "protocols": ["telnet"]} for i in range(300)]
        flows.append({"id": 999, "dst": "1.0.0.1:443", "proto": "tcp", "domain": "relay.example.com", "protocols": ["tls"]})
        scan_report = {"network": {"flows": flows, "requests": [
            {"flow": 5, "index": 1, "http_request": {"method": "GET", "url": "http://198.51.100.5/shell?cd+/tmp"}}]}}
        overview = dict(TG_OVERVIEW, extracted=[], targets=[{"iocs": {
            "ips": [f"198.51.100.{i}" for i in range(40)] + ["1.0.0.1"],
            "urls": ["http://198.51.100.7/setup.cgi"], "domains": ["relay.example.com"]}}])

        def responder(m, url, kw):  # noqa: ANN001, ANN202
            if "overview.json" in url:
                return make_response(url, 200, overview)
            if "report_triage.json" in url:
                return make_response(url, 200, scan_report)
            return _tg(m, url, kw)
        netjail.responder = responder
        out = svc_keyed.triage_file(SHA, fresh=True)
        net = out["results"]["triage"]["data"]["report"]["network"]
        assert net["scanning"] and net["connection_count"] == 301
        assert net["connections"][0]["domain"] == "relay.example.com"        # named destinations first
        assert all(c.get("domain") != c.get("ip") for c in net["connections"])  # scans carry no domain
        values = {e["value"] for e in out["entities"]}
        assert "1.0.0.1" in values and "relay.example.com" in values
        assert not any(v.startswith(("198.51.100.", "http://198.51.100.")) for v in values)
        assert any("scanning or spreading" in w for w in out["warnings"])

    def test_console_rendering(self, netjail, svc_keyed, monkeypatch) -> None:  # noqa: ANN001
        from stealthops import formatter
        monkeypatch.setenv("TRIAGE_API_KEY", "FAKETRIAGEkey0123456789abcdef")
        netjail.responder = _tg
        text = formatter.format_envelope(svc_keyed.triage_file(SHA, fresh=True))
        assert "score 10/10  family: examplerat" in text and "c2: 1.0.0.1:4782" in text
        assert "203.0.113.10:443  relay.example.com  tls" in text and "POST http://relay.example.com/gate.php 200" in text
        assert "relay.example.com -> 203.0.113.10" in text and "/bin/sh -c id" in text
        assert "None" not in text.split("=== ENTITIES")[0]
