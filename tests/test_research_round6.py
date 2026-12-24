"""Research round 6: otx_pulse focus + URL hosts, ViewDNS EPP statuses, RIPE database hints for
deleted ASNs, long-lived WHOIS history pages.  Synthetic values only."""

from __future__ import annotations

import time
from urllib.parse import parse_qs, urlparse

from conftest import make_response

PID = "0123456789abcdef01234567"
FOCUS = "198.51.100.7"


def _otx(netjail, rows: list[dict]) -> None:  # noqa: ANN001
    def responder(method, url, kw):  # noqa: ANN001, ANN202
        parsed = urlparse(url)
        if "otx.alienvault.com" not in url:
            return make_response(url, 404, {})
        if parsed.path.endswith("/indicators"):
            q = parse_qs(parsed.query)
            page, limit = int(q["page"][0]), int(q["limit"][0])
            part = rows[(page - 1) * limit: page * limit]
            return make_response(url, 200, {"count": len(rows), "results": part,
                                            "next": "x" if page * limit < len(rows) else None})
        return make_response(url, 200, {"id": PID, "name": "synthetic", "author": {"username": "a"},
                                        "indicators": []})   # no indicator_count / subscriber_count
    netjail.responder = responder


def _row(value: str, kind: str) -> dict:
    return {"indicator": value, "type": kind, "created": "2026-01-02T00:00:00"}


class TestOtxFocus:
    def test_not_listed_gives_dns_candidates(self, svc_keyed, netjail):  # noqa: ANN001
        _otx(netjail, [_row("c2.evil-target.example", "hostname"), _row("evil-target.example", "domain"),
                       _row("a" * 64, "FileHash-SHA256")])
        out = svc_keyed.otx_pulse(PID, focus=FOCUS)
        focus = out["results"]["otx"]["data"]["focus"]
        assert focus["focus_match"] == "not_listed" and focus["complete"]
        assert "c2.evil-target.example" in focus["dns_candidates"] and "passive DNS" in focus["hint"]

    def test_direct_and_url_host(self, svc_keyed, netjail):  # noqa: ANN001
        _otx(netjail, [_row(FOCUS, "IPv4")])
        assert svc_keyed.otx_pulse(PID, focus=FOCUS)["results"]["otx"]["data"]["focus"]["focus_match"] == "direct"
        _otx(netjail, [_row(f"http://{FOCUS}:443/path", "URL")])
        focus = svc_keyed.otx_pulse(PID, focus="198[.]51.100.7", fresh=True)["results"]["otx"]["data"]["focus"]
        assert focus["focus_match"] == "url_host"

    def test_candidates_are_paged(self, svc_keyed, netjail):  # noqa: ANN001
        _otx(netjail, [_row(f"h{i}.evil-target.example", "hostname") for i in range(70)])
        out = svc_keyed.otx_pulse(PID, focus=FOCUS)
        focus = out["results"]["otx"]["data"]["focus"]
        assert len(focus["dns_candidates"]) == 50 and focus["dns_candidates_total"] == 70
        assert out["next_candidate_offset"] == 50
        second = svc_keyed.otx_pulse(PID, focus=FOCUS, candidate_offset=50)
        assert len(second["results"]["otx"]["data"]["focus"]["dns_candidates"]) == 20

    def test_confirm_checks_passive_dns(self, svc_keyed, netjail, monkeypatch):  # noqa: ANN001
        _otx(netjail, [_row("c2.evil-target.example", "hostname"), _row("old.evil-target.example", "hostname")])

        def fake_history(self, name, **kw):  # noqa: ANN001, ANN202
            ip = FOCUS if name.startswith("c2.") else "203.0.113.9"
            return {"results": {"dnsdb": {"ok": True, "data": {"rrsets": [
                {"rrname": name, "rrtype": "A", "rdata": [ip], "first_seen": "2021-03-01T00:00:00Z",
                 "last_seen": "2021-06-01T00:00:00Z"}]}}}}
        from stealthops.service import StealthService
        monkeypatch.setattr(StealthService, "dns_history", fake_history)
        focus = svc_keyed.otx_pulse(PID, focus=FOCUS, confirm=True)["results"]["otx"]["data"]["focus"]
        rows = {r["name"]: r for r in focus["confirmed"]}
        assert rows["c2.evil-target.example"]["resolved_to_focus"] is True
        assert rows["c2.evil-target.example"]["first_seen"].startswith("2021-03-01")
        assert rows["old.evil-target.example"]["resolved_to_focus"] is False

    def test_console_focus_option(self) -> None:
        from stealthops.console_parse import parse_pivot_command
        assert parse_pivot_command(["otx", "pulse", PID, "focus=198[.]51.100.7", "confirm"]) == (
            "otx_pulse", {"pulse_id": PID, "focus": FOCUS, "confirm": True})


class TestOtxUrlHosts:
    def test_url_hosts_become_entities_and_empty_counts_go(self, svc_keyed, netjail):  # noqa: ANN001
        _otx(netjail, [_row(f"http://{FOCUS}:443", "URL"), _row(f"https://{FOCUS}/js/x.js", "URL"),
                       _row("https://[2001:db8::5]:8443/a", "URL"), _row("https://evil-target.example/a", "URL")])
        out = svc_keyed.otx_pulse(PID)
        hosts = [(e["type"], e["value"]) for e in out["entities"]
                 if any("host of URL in OTX pulse" in r for r in [e.get("relation", "")] + list(e.get("relations") or []))]
        assert hosts.count(("ip", FOCUS)) == 1 and ("domain", "evil-target.example") in hosts
        pulse = out["results"]["otx"]["data"]["pulse"]
        assert "indicator_count" not in pulse and "subscriber_count" not in pulse
        assert out["results"]["otx"]["data"]["indicator_total"] == 4

    def test_url_host_helper(self) -> None:
        from stealthops.service.otx_tools import url_host
        assert url_host("http://198.51.100.7:443") == FOCUS
        assert url_host("https://[2001:db8::5]:8443/a") == "2001:db8::5"
        assert url_host("Evil-Target.EXAMPLE./x") == "evil-target.example"


class TestViewdnsStatus:
    def test_epp_forms(self) -> None:
        from stealthops.enrichment.providers.viewdns import epp_statuses
        assert epp_statuses("clientTransferProhibited https://icann.org/epp#clientTransferProhibited, "
                            "clientUpdateProhibited https://icann.org/epp#clientUpdateProhibited") == [
            "clientTransferProhibited", "clientUpdateProhibited"]
        assert epp_statuses("client Transfer Prohibited\nclient Update Prohibited\nclient Transfer Prohibited") == [
            "clientTransferProhibited", "clientUpdateProhibited"]
        assert epp_statuses("ok (https://icann.org/epp#ok)") == ["ok"]
        assert epp_statuses(["serverHold", "serverHold"]) == ["serverHold"] and epp_statuses(None) == []


# -- RIPE database hints ----------------------------------------------------------------------------

def _attrs(*pairs: tuple[str, str]) -> dict:
    return {"objects": {"object": [{"attributes": {"attribute": [{"name": n, "value": v} for n, v in pairs]}}]}}


def _doc(otype: str, key: str) -> dict:
    return {"doc": {"strs": [{"str": {"name": "object-type", "value": otype}},
                             {"str": {"name": "lookup-key", "value": key}}, {"str": {"name": "descr"}}]}}


def _ripe(netjail, holder: str = "") -> None:  # noqa: ANN001
    revisions = {
        1: _attrs(("as-set", "AS-EXAMPLE"), ("members", "AS64510, AS64511"), ("mnt-by", "EXAMPLE-MNT"),
                  ("admin-c", "EX1-RIPE"), ("org", "ORG-EX1-RIPE")),
        2: _attrs(("as-set", "AS-EXAMPLE"), ("members", "AS64510"), ("mnt-by", "EXAMPLE-MNT")),
        3: _attrs(("as-set", "AS-EXAMPLE"), ("descr", "empty now"), ("mnt-by", "EXAMPLE-MNT"),
                  ("admin-c", "EX1-RIPE"), ("org", "ORG-EX1-RIPE")),
    }

    def responder(method, url, kw):  # noqa: ANN001, ANN202
        parsed = urlparse(url)
        if "fulltextsearch" in url:
            q = parse_qs(parsed.query)["q"][0]
            docs = [_doc("as-set", "AS-EXAMPLE")] if "as-set" in q else [_doc("aut-num", "AS64520"),
                                                                       _doc("aut-num", "AS64521")]
            return make_response(url, 200, {"result": {"numFound": len(docs), "docs": docs}})
        if parsed.hostname == "rest.db.ripe.net":
            path = parsed.path
            if path.endswith("/aut-num/AS64510") or path.endswith("/aut-num/AS64510/versions"):
                return make_response(url, 404, {"errormessages": {}})
            if path.endswith("/as-set/AS-EXAMPLE/versions"):
                return make_response(url, 200, {"versions": {"version": [
                    {"revision": 1, "date": "2022-05-19T10:00:00Z", "operation": "ADD/UPD", "deleted": None},
                    {"revision": 2, "date": "2023-01-02T10:00:00Z", "operation": "ADD/UPD", "deleted": None},
                    {"revision": 3, "date": "2024-09-24T10:00:00Z", "operation": "ADD/UPD", "deleted": None}]}})
            if "/as-set/AS-EXAMPLE/versions/" in path:
                return make_response(url, 200, revisions[int(path.rsplit("/", 1)[1])])
            if path.endswith("/as-set/AS-EXAMPLE"):
                return make_response(url, 200, revisions[3])
            if path.endswith("/aut-num/AS64520"):
                return make_response(url, 200, _attrs(("aut-num", "AS64520"), ("as-name", "PEER-NET"),
                                                      ("import", "from AS64510 accept ANY"), ("mnt-by", "PEER-MNT")))
            if path.endswith("/aut-num/AS64521"):
                return make_response(url, 200, _attrs(("aut-num", "AS64521"), ("import", "from AS645100 accept ANY")))
        if "stat.ripe.net" in url:
            endpoint = url.split("/data/", 1)[1].split("/", 1)[0]
            return make_response(url, 200, {"data": {"holder": holder} if endpoint == "as-overview" else {}})
        return make_response(url, 404, {})
    netjail.responder = responder


class TestFormerHolderHints:
    def test_deleted_asn_gets_as_set_windows_and_peers(self, netjail, isolated_env):  # noqa: ANN001
        from stealthops.enrichment.providers import ripestat
        _ripe(netjail)
        out = ripestat.run("AS64511", None)
        hints = out["former_holder_hints"]
        item = hints["as_sets"][0]
        assert item["as_set"] == "AS-EXAMPLE" and item["mnt_by"] == ["EXAMPLE-MNT"]
        assert item["member_windows"] == [{"from": "2022-05-19", "from_revision": 1, "to": "2023-01-02",
                                           "to_revision": 2}]
        # AS64520 names a different ASN (AS64510), AS64521 only a longer number: neither peers with AS64511
        assert hints["peers"] == []

    def test_current_member_and_peer(self, netjail, isolated_env):  # noqa: ANN001
        from stealthops.enrichment.providers import ripedb
        _ripe(netjail)
        hints = ripedb.holder_hints(64510)
        window = hints["as_sets"][0]["member_windows"][0]
        assert window["from"] == "2022-05-19" and window["to"] == "2024-09-24" and "still_listed" not in window
        assert [p["aut_num"] for p in hints["peers"]] == ["AS64520"] and hints["aut_num_deleted"]
        from stealthops import entities as ent
        found = {(e["type"], e["value"], e.get("kind")) for e in ent.former_holder_entities(hints)}
        assert {("rir_handle", "AS-EXAMPLE", "as-set"), ("rir_handle", "EXAMPLE-MNT", "mntner"),
                ("rir_handle", "ORG-EX1-RIPE", "organisation"), ("asn", "AS64520", None)} <= found
        calls = len(netjail.calls)
        ripedb.holder_hints(64510)
        assert len(netjail.calls) == calls          # everything came from the cache

    def test_holder_present_skips_hints(self, netjail, isolated_env):  # noqa: ANN001
        from stealthops.enrichment.providers import ripestat
        _ripe(netjail, holder="EXAMPLE-NET")
        assert "former_holder_hints" not in ripestat.run("AS64511", None)
        assert not any("db.ripe.net" in c.url for c in netjail.calls)

    def test_origin_rows_get_period_hints(self) -> None:
        from stealthops.enrichment.providers import ripedb
        hints = {"as_sets": [{"as_set": "AS-EXAMPLE", "mnt_by": ["EXAMPLE-MNT"],
                              "member_windows": [{"from": "2022-05-19", "to": "2024-09-24"}]}]}
        assert ripedb.hint_for_period(hints, "2023-03-01T00:00:00", "2023-04-01T00:00:00") == [
            "AS-EXAMPLE (mnt-by EXAMPLE-MNT, 2022-05-19-2024-09-24)"]
        assert ripedb.hint_for_period(hints, "2025-01-01T00:00:00", "2025-02-01T00:00:00") == []

    def test_tool_and_console(self, svc, netjail):  # noqa: ANN001
        _ripe(netjail)
        out = svc.asn_as_sets("AS64510")
        assert out["results"]["ripedb"]["ok"] and any(e["value"] == "EXAMPLE-MNT" for e in out["entities"])
        assert svc.asn_as_sets("nope")["error"]
        from stealthops.console_parse import parse_pivot_command
        assert parse_pivot_command(["as-sets", "AS64510"]) == ("asn_as_sets", {"asn": "AS64510"})


class TestWhoisHistoryTtl:
    def test_week_old_pages_cost_nothing(self, svc_keyed, netjail, monkeypatch):  # noqa: ANN001
        from stealthops import cache
        from stealthops.service import whois_history_tools as wht
        week_ago = time.time() - 7 * 86400
        with monkeypatch.context() as m:
            m.setattr(cache.time, "time", lambda: week_ago)
            cache.put("evil-target.example\x1f40\x1f", wht.WHOIS_HISTORY_SCOPE, {"data": [], "meta": {}})
        out = svc_keyed.whois_history("evil-target.example")
        assert out["results"]["virustotal"]["cached_at"], out
        assert not any("virustotal.com" in c.url for c in netjail.calls), out.get("error")
        monkeypatch.setenv("STEALTHOPS_WHOIS_HISTORY_TTL", "3d")
        assert wht.history_ttl() == 3 * 86400
        monkeypatch.setenv("STEALTHOPS_WHOIS_HISTORY_TTL", "nonsense")
        assert wht.history_ttl() == 30 * 86400

    def test_sweep_keeps_long_lived_scopes(self, isolated_env, monkeypatch):  # noqa: ANN001
        from stealthops import cache
        three_days_ago = time.time() - 3 * 86400
        assert "pytest" in str(cache._db_path()).lower() or "tmp" in str(cache._db_path()).lower()
        with monkeypatch.context() as m:
            m.setattr(cache.time, "time", lambda: three_days_ago)
            cache.put("evil-target.example\x1f40\x1f", "vt:whois_history:raw", {"data": []})
            cache.put("as-set:AS-EXAMPLE:1", "ripedb:revision", {"value": []})
            cache.put("evil-target.example", "core", {"x": 1})
        cache.sweep()
        assert cache.get("evil-target.example\x1f40\x1f", "vt:whois_history:raw", ttl=30 * 86400)
        assert cache.get("as-set:AS-EXAMPLE:1", "ripedb:revision", ttl=30 * 86400)
        assert cache.get("evil-target.example", "core", ttl=30 * 86400) is None
