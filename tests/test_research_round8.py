"""Research round 8 (after v1.1.80): Microsoft brand TLDs as sandbox background and the user's noise list on
Triage / HA entities, bare silent IPs noted; hash definitions on remote-access identifiers; likely
re-registration from passive DNS; Shodan per-port current/history fields; RIR check before "deleted from
RIPE"; job result shape; comove names_from / case.  Synthetic values only."""
from __future__ import annotations

from conftest import make_response
from test_triage import SHA, TG_OVERVIEW, _tg
from stealthops.console_parse import parse_pivot_command
from stealthops.enrichment.providers import ripedb, shodan
from stealthops.service import batch_tools
from stealthops.service.abuse_tools import SILENT_IP_NOTE
from stealthops.service.vt_tools import _is_background_host


class TestMicrosoftBrandTlds:
    def test_brand_tlds_are_background_open_tlds_are_not(self) -> None:
        assert _is_background_host("res.public.onecdn.static.microsoft")
        assert _is_background_host("img.example.xbox") and _is_background_host("a.b.office")
        assert not _is_background_host("panel.example.live")      # .live: anyone can register
        assert not _is_background_host("microsoft.example.com")


class TestTriageNoise:
    REPORT = {"network": {
        "flows": [
            {"id": 1, "dst": "1.0.0.4:443", "proto": "tcp", "domain": "res.public.onecdn.static.microsoft",
             "protocols": ["tls"], "tx_bytes": 500, "rx_bytes": 9000},
            {"id": 2, "dst": "1.0.0.3:80", "proto": "tcp", "tx_bytes": 0, "rx_bytes": 0},
            {"id": 3, "dst": "1.0.0.1:443", "proto": "tcp", "domain": "relay.example.com", "protocols": ["tls"],
             "tx_bytes": 900, "rx_bytes": 4000}],
        "requests": [
            {"flow": 9, "index": 1, "dns_response": {"domains": ["res.public.onecdn.static.microsoft"], "answers": [
                {"name": "res.public.onecdn.static.microsoft", "type": "IN A", "value": "1.0.0.5"}]}},
            {"flow": 1, "index": 1, "http_request": {
                "method": "GET", "url": "https://res.public.onecdn.static.microsoft/creativeservice/image.jpg"}}]}}

    def _run(self, netjail, svc_keyed, monkeypatch):  # noqa: ANN001, ANN202
        monkeypatch.setenv("TRIAGE_API_KEY", "FAKETRIAGEkey0123456789abcdef")
        overview = dict(TG_OVERVIEW, extracted=[], targets=[{"iocs": {"ips": ["1.0.0.3", "1.0.0.1"]}}])

        def responder(m, url, kw):  # noqa: ANN001, ANN202
            if "overview.json" in url:
                return make_response(url, 200, overview)
            if "report_triage.json" in url:
                return make_response(url, 200, self.REPORT)
            return _tg(m, url, kw)
        netjail.responder = responder
        out = svc_keyed.triage_file(SHA, fresh=True)
        return {(e["type"], e["value"]): e for e in out["entities"]}

    def test_brand_tld_host_its_ips_and_urls_tagged(self, netjail, svc_keyed, monkeypatch) -> None:  # noqa: ANN001
        ents = self._run(netjail, svc_keyed, monkeypatch)
        assert ents[("domain", "res.public.onecdn.static.microsoft")]["noise"] == "sandbox_background"
        assert ents[("ip", "1.0.0.4")]["noise"] == "sandbox_background"      # connection behind the name
        assert ents[("ip", "1.0.0.5")]["noise"] == "sandbox_background"      # DNS answer of the name
        url = "https://res.public.onecdn.static.microsoft/creativeservice/image.jpg"
        assert ents[("url", url)]["noise"] == "sandbox_background"
        assert not ents[("ip", "1.0.0.1")].get("noise")                       # the sample's own contact

    def test_silent_bare_ip_noted_not_tagged(self, netjail, svc_keyed, monkeypatch) -> None:  # noqa: ANN001
        ents = self._run(netjail, svc_keyed, monkeypatch)
        silent = ents[("ip", "1.0.0.3")]
        assert silent["note"] == SILENT_IP_NOTE and not silent.get("noise")
        assert "note" not in ents[("ip", "1.0.0.1")]

    def test_user_noise_list_reaches_triage(self, netjail, svc_keyed, monkeypatch, tmp_path) -> None:  # noqa: ANN001
        listing = tmp_path / "known_noise.txt"
        listing.write_text("ip 1.0.0.3\n", encoding="utf-8")
        monkeypatch.setenv("STEALTHOPS_KNOWN_NOISE", str(listing))
        ents = self._run(netjail, svc_keyed, monkeypatch)
        assert ents[("ip", "1.0.0.3")]["noise"] == "known_noise_ip"


class TestHashDefinitions:
    def test_text_hash_definition_constant(self) -> None:
        from stealthops import remote_access
        cfg = remote_access.parse(["meshagent.exe MeshServer=wss://mesh.example.com:443/agent.ashx MeshID=0xABCDEF"])
        assert cfg and cfg[0].get("mesh_id_hash_def") == remote_access.TEXT_HASH_DEF


class TestLikelyReRegistration:
    def test_dns_years_before_creation(self) -> None:
        row = {"target": "a.example.com", "created": "2026-05-15", "dns_first_seen": "2017-02-01"}
        batch_tools._mark_likely_re_registration(row)
        assert row["re_registered_likely"] is True and "days before the current creation" in row["re_registered_basis"]

    def test_close_dates_and_known_re_registration_left_alone(self) -> None:
        near = {"created": "2026-05-15", "dns_first_seen": "2026-04-01"}
        known = {"created": "2026-05-15", "dns_first_seen": "2017-02-01", "re_registered": True}
        for row in (near, known):
            batch_tools._mark_likely_re_registration(row)
            assert "re_registered_likely" not in row

    def test_sibling_dns_gap_carries_note(self) -> None:
        a = {"target": "a.example.com", "created": "2026-05-15", "dns_first_seen": "2017-02-01",
             "re_registered_likely": True, "registrar": "R"}
        b = {"target": "b.example.com", "created": "2026-05-16", "dns_first_seen": "2026-05-20", "registrar": "R"}
        out = batch_tools._compare(a, b, 3)
        assert out["grade"] == "batch" and "earlier owner" in out["dns_timing_note"]
        assert batch_tools._compare(b, a, 3)["re_registered_likely"] is True


class TestShodanPortSummary:
    def _body(self, n443: int) -> dict:
        data = [{"port": 443, "transport": "tcp", "timestamp": f"2026-12-{10 + i:02d}T00:00:00", "ip_str": "1.0.0.1"}
                for i in range(n443)]
        data.append({"port": 8443, "transport": "tcp", "timestamp": "2026-12-05T00:00:00", "ip_str": "1.0.0.1"})
        return {"ip_str": "1.0.0.1", "ports": [443], "last_update": "2026-12-20T00:00:00", "data": data}

    def test_current_and_history_only_ports(self, netjail, monkeypatch) -> None:  # noqa: ANN001
        netjail.responder = lambda m, url, kw: make_response(url, 200, self._body(3))
        out = shodan.history("1.0.0.1", "FAKEshodanKEY")
        assert out["current_ports"] == [443] and out["history_window_start"] == "2026-12-05T00:00:00"
        assert out["port_summary"]["443/tcp"]["in_current_data"] is True
        assert out["port_summary"]["443/tcp"]["last_seen"] == "2026-12-12T00:00:00"
        assert out["port_summary"]["8443/tcp"] == {"first_seen": "2026-12-05T00:00:00",
                                                   "last_seen": "2026-12-05T00:00:00", "observations": 1,
                                                   "in_current_data": False}
        assert out["banner_cap_hit"] is False and "history_note" not in out

    def test_cap_hit_warns(self, netjail, svc_keyed, monkeypatch) -> None:  # noqa: ANN001
        monkeypatch.setattr(shodan, "HISTORY_BANNER_CAP", 4)
        netjail.responder = lambda m, url, kw: make_response(url, 200, self._body(3))
        out = svc_keyed.shodan_history("1.0.0.1", fresh=True)
        assert out["results"]["shodan"]["data"]["banner_cap_hit"] is True
        assert any("history cap" in w for w in out["warnings"])
        assert any("not in Shodan's current data" in w and "8443/tcp" in w for w in out["warnings"])


IANA_BOOTSTRAP = {"services": [
    [["64496-64511"], ["https://rdap.arin.net/registry/", "http://rdap.arin.net/registry/"]],
    [["64512-65534"], ["https://rdap.db.ripe.net/"]]]}


class TestRegistryBeforeDeleted:
    def test_bootstrap_parse_and_lookup(self, netjail) -> None:  # noqa: ANN001
        netjail.responder = lambda m, url, kw: make_response(url, 200, IANA_BOOTSTRAP)
        assert ripedb.registry_for(64500) == ("ARIN", None)
        assert ripedb.registry_for(64600) == ("RIPE", None)
        assert ripedb.registry_for(100) == (None, None)

    def _stub(self, monkeypatch, rir):  # noqa: ANN001, ANN202
        monkeypatch.setattr(ripedb, "registry_for", lambda asn: (rir, None))
        monkeypatch.setattr(ripedb, "get_object", lambda *a, **k: (None, None))
        monkeypatch.setattr(ripedb, "versions", lambda *a, **k: ([], None))
        monkeypatch.setattr(ripedb, "fulltext", lambda *a, **k: ([], None))
        monkeypatch.setattr(ripedb, "peers", lambda *a, **k: ([], None))
        asked: list[int] = []
        return asked, (lambda: asked.append(1) or [{"value": "LEADEXAMPLE-MNT", "basis": "route maintainer"}])

    def test_arin_asn_is_not_deleted_and_skips_automatic_leads(self, isolated_env, monkeypatch) -> None:  # noqa: ANN001
        asked, lead_fn = self._stub(monkeypatch, "ARIN")
        out = ripedb.holder_hints(64500, fresh=True, lead_fn=lead_fn)
        assert out["registry"] == "ARIN" and out["aut_num_elsewhere"] is True and not out.get("aut_num_deleted")
        assert "registered at ARIN" in out["aut_num_note"] and asked == []
        assert out["note"] == ripedb.ELSEWHERE_NOTE
        assert ripedb.no_hint_text(out).startswith("registered at ARIN")

    def test_ripe_asn_without_object_is_still_deleted(self, isolated_env, monkeypatch) -> None:  # noqa: ANN001
        asked, lead_fn = self._stub(monkeypatch, "RIPE")
        monkeypatch.setattr(ripedb, "_check_leads", lambda *a, **k: None)
        out = ripedb.holder_hints(64600, fresh=True, lead_fn=lead_fn)
        assert out["aut_num_deleted"] is True and asked == [1]


class TestComoveExpansion:
    def _history(self, name, **kw):  # noqa: ANN001, ANN202
        if kw.get("scope") == "subdomains":
            rows = [{"rrname": f"{s}.example.com.", "rrtype": "A", "rdata": ["192.0.2.1"],
                     "last_seen": f"2026-0{i + 1}-01"} for i, s in enumerate(("old", "mail", "app"))]
            rows.append({"rrname": "*.example.com.", "rrtype": "A", "rdata": ["192.0.2.1"], "last_seen": "2026-09-01"})
            return {"results": {"dnsdb": {"ok": True, "data": {"subdomain_rrsets": rows,
                                                               "subdomains": ["cdn.example.com"]}}}}
        return {"results": {"dnsdb": {"ok": True, "data": {"rrsets": []}}}}

    def test_names_from_expands_most_recent_first(self, svc_keyed, monkeypatch) -> None:  # noqa: ANN001
        monkeypatch.setattr(svc_keyed, "dns_history", self._history)
        out = svc_keyed.comove(names_from=["example.com"], per_apex=2, wait_seconds=10)
        assert [r["target"] for r in out["rows"]] == ["example.com", "app.example.com", "mail.example.com"]
        assert any("2 of 4 host names used" in w for w in out["warnings"])
        assert out["results"] == {} and out["result_shape"].startswith("job result: data at the top level")

    def test_case_names_and_their_apex(self, svc_keyed, monkeypatch) -> None:  # noqa: ANN001
        from stealthops import cases
        monkeypatch.setattr(svc_keyed, "dns_history", self._history)
        monkeypatch.setattr(cases, "get_entities", lambda name, **kw: [{"value": "login.example.com"}])
        out = svc_keyed.comove(case="demo", per_apex=1, wait_seconds=10)
        assert [r["target"] for r in out["rows"]] == ["login.example.com", "example.com", "app.example.com"]

    def test_without_dnsdb_uses_apex_names(self, svc, monkeypatch) -> None:  # noqa: ANN001
        monkeypatch.setattr(svc, "dns_history", self._history)
        out = svc.comove(names=["one.example.org"], names_from=["example.com"], wait_seconds=10)
        assert [r["target"] for r in out["rows"]] == ["one.example.org", "example.com"]
        assert any("no DNSDB key" in w for w in out["warnings"])

    def test_console(self) -> None:
        method, kw = parse_pivot_command(["comove", "from=example.com,example.net", "per=5"])
        assert method == "comove" and kw["names_from"] == "example.com,example.net" and kw["per_apex"] == 5
        assert parse_pivot_command(["comove", "case=demo"])[1]["case"] == "demo"
