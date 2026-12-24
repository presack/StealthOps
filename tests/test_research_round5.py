"""Research-instance round 5: reverse CNAME, co-movement, TCI WHOIS (.ru/.su/.рф), DNSDB view."""
from __future__ import annotations

import pytest

from conftest import FakeTor, make_response
from helpers import _row, _saf, FAKE_KEYS
from stealthops import budget, pivots, views
from stealthops import whois_history as wh
from stealthops.console_parse import parse_pivot_command
from stealthops.core_ops import StealthQueryEngine
from stealthops.service import StealthService
from stealthops.service import comove_tools as cm
from stealthops.service.registration import normalize_registration


@pytest.fixture
def svc(isolated_env, monkeypatch):  # noqa: ANN001
    for k, v in FAKE_KEYS.items():
        monkeypatch.setenv(k, v)
    budget._reset_for_tests()
    return StealthService(tor_engine=FakeTor(up=False), load_keystore=False)


# ---------------------------------------------------------------- 1. reverse CNAME

class TestReverseCname:
    def test_record_search_cname_uses_dnsdb_rdata_name(self, netjail, svc) -> None:  # noqa: ANN001
        def responder(m, url, kw):  # noqa: ANN001
            if "/rdata/name/line.provider.example/CNAME" in url:
                return make_response(url, 200, _saf([_row("tv.customer-a.example"), _row("iptv.customer-b.example")]))
            return make_response(url, 404, "")
        netjail.responder = responder
        out = svc.record_search("cname", "line.provider.example")
        values = {e["value"] for e in out["entities"]}
        assert values == {"tv.customer-a.example", "iptv.customer-b.example"}
        assert "CNAME to line.provider.example" in out["entities"][0]["relations"]
        assert out["entities"][0]["first_seen"] and out["entities"][0]["last_seen"]
        assert {c.host for c in netjail.calls} == {"api.dnsdb.info"}
        assert any("sensors' first/last seen" in w for w in out["warnings"])

    def test_platform_entry_host_is_noise(self, netjail, svc) -> None:  # noqa: ANN001
        netjail.responder = lambda m, url, kw: make_response(url, 200, _saf([_row("shop.customer.example")]))
        out = svc.reverse_lookup("cname", "shops.myshopify.com")
        assert any("Shopify" in w for w in out["warnings"])
        assert out["entities"][0]["noise"] == "shared_host"

    def test_per_customer_target_not_flagged(self) -> None:
        assert pivots.shared_host_warning("cname", "d1234abcd.cloudfront.net") is None
        assert "Wix" in pivots.shared_host_warning("cname", "cdn1.wixdns.net")

    def test_one_target_only(self, netjail, svc) -> None:  # noqa: ANN001
        out = svc.reverse_lookup("cname", "a.provider.example, b.provider.example")
        assert "one CNAME target" in out["error"] and netjail.calls == []

    def test_console(self) -> None:
        assert parse_pivot_command(["reverse", "cname", "line.provider.example"]) == (
            "reverse_lookup", {"kind": "cname", "query": "line.provider.example"})
        assert parse_pivot_command(["record", "cname", "line.provider.example"])[0] == "record_search"


# ---------------------------------------------------------------- 2. co-movement

def _pdns(rows):  # noqa: ANN001, ANN202
    return {"results": {"dnsdb": {"ok": True, "data": {"rrsets": rows}}}}


def _a(name, ip, first, last="2026-12-01 00:00:00Z"):  # noqa: ANN001, ANN202
    return {"rrname": name, "rrtype": "A", "rdata": [ip], "first_seen": first, "last_seen": last}


HISTORY = {
    "one.study.example": [_a("one.study.example", "192.0.2.10", "2026-01-01 00:00:00Z"),
                          _a("one.study.example", "198.51.100.20", "2026-06-01 10:00:00Z")],
    "two.study.example": [_a("two.study.example", "192.0.2.11", "2026-02-01 00:00:00Z"),
                          _a("two.study.example", "198.51.100.20", "2026-06-01 13:30:00Z")],
    "three.study.example": [_a("three.study.example", "198.51.100.20", "2026-09-01 00:00:00Z")],
    "ctrl.other.example": [_a("ctrl.other.example", "203.0.113.5", "2026-01-01 00:00:00Z")],
}


class TestCoMove:
    def test_arrivals_keep_previous_ip(self) -> None:
        arr = cm.arrivals_from(_pdns(HISTORY["one.study.example"]), "one.study.example")
        assert [a["ip"] for a in arr] == ["192.0.2.10", "198.51.100.20"]
        assert arr[1]["from"] == "192.0.2.10" and arr[0]["from"] is None

    def test_event_cluster_and_apart(self) -> None:
        rows = [{"target": n, "role": "control" if n.startswith("ctrl") else "study",
                 "arrivals": cm.arrivals_from(_pdns(h), n)} for n, h in HISTORY.items()]
        out = cm.analyze(rows, 6)
        assert len(out["events"]) == 1
        ev = out["events"][0]
        assert ev["ip"] == "198.51.100.20" and ev["names"] == ["one.study.example", "two.study.example"]
        assert ev["strength"] == "coordinated" and ev["spread_hours"] == 3.5
        assert ev["moved_from"]["two.study.example"] == "192.0.2.11"
        assert out["clusters"] == []          # one shared move: below the default min_shared=2
        assert out["pairs"][0]["shared_moves"] == 1 and out["pairs"][0]["linked"] is False
        out1 = cm.analyze(rows, 6, min_shared=1)
        assert out1["clusters"][0]["names"] == ["one.study.example", "two.study.example"]
        assert out["shared_ips_apart"][0]["not_in_any_event"] == ["three.study.example"]
        assert out["control_summary"]["in_any_event_window"] == []

    def test_control_in_window_makes_event_weak(self) -> None:
        hist = dict(HISTORY, **{"ctrl.other.example": [_a("ctrl.other.example", "198.51.100.20", "2026-06-01 12:00:00Z")]})
        rows = [{"target": n, "role": "control" if n.startswith("ctrl") else "study",
                 "arrivals": cm.arrivals_from(_pdns(h), n)} for n, h in hist.items()]
        out = cm.analyze(rows, 6)
        assert out["events"][0]["strength"] == "weak" and out["events"][0]["control_hits"] == ["ctrl.other.example"]
        assert out["clusters"] == []

    def test_job_end_to_end(self, svc, monkeypatch) -> None:  # noqa: ANN001
        monkeypatch.setattr(svc, "dns_history", lambda name, **kw: _pdns(HISTORY.get(name, [])))
        out = svc.comove(["one.study.example", "two.study.example", "three.study.example"],
                         controls=["ctrl.other.example"], window_hours=6, wait_seconds=10)
        assert out["job"]["status"] == "done"
        assert out["event_counts"] == {"coordinated": 1, "weak": 0}
        assert out["rows"][0]["latest"].startswith("198.51.100.20 since 2026-06-01")
        assert any("coordinated move" in w for w in out["warnings"])

    def test_validation_and_console(self, svc) -> None:  # noqa: ANN001
        assert svc.comove(["only.example"])["error"].startswith("give at least two")
        method, kw = parse_pivot_command(["comove", "a.example,b.example", "controls=c.example", "window=12"])
        assert method == "comove" and kw["window_hours"] == 12.0 and kw["controls"] == "c.example"


class TestCoMoveFailuresAndParsing:
    """Research round 6 (#5): a DNSDB failure was reported as "no A/AAAA history"."""

    def test_multi_address_rrsets_end_to_end(self, svc_keyed, netjail, monkeypatch) -> None:  # noqa: ANN001
        import json as _json
        monkeypatch.setenv("DNSDB_API_KEY", "k")
        svc_keyed._refresh_keys()

        def saf(name, rrtype, ips, first, last):  # noqa: ANN001, ANN202
            return {"obj": {"rrname": name + ".", "rrtype": rrtype, "rdata": ips, "count": 5,
                            "time_first": first, "time_last": last, "bailiwick": name + "."}}

        def responder(m, url, kw):  # noqa: ANN001, ANN202
            from conftest import make_response
            name = url.split("/rrset/name/")[1].split("/")[0]
            if url.rstrip("/").endswith("/A") or "/A?" in url:
                lines = [saf(name, "A", ["192.0.2.1", "192.0.2.2", "192.0.2.3"], 1767225600, 1767312000),
                         saf(name, "A", ["198.51.100.1", "198.51.100.2", "198.51.100.3", "198.51.100.4"],
                             1780000000, 1780100000)]
            else:
                lines = []
            body = "\n".join(_json.dumps(x) for x in [{"cond": "begin"}, *lines, {"cond": "succeeded"}])
            resp = make_response(url, 200, {})
            resp._content = body.encode()
            return resp
        netjail.responder = responder
        row = svc_keyed._comove_row("example-a.eu", "study", True)
        assert row["status"] == "ok", row
        assert row["ip_count"] == 7 and row["address_rows"] == 2

    def test_large_history_is_not_summarized_away(self, svc_keyed, netjail, monkeypatch) -> None:  # noqa: ANN001
        """Round 7: names with 100+ A rrsets came back as "no history": the dns_history envelope passed
        40 KB and lookup replaced the provider data with counts, also inside comove's sub-call."""
        import json as _json
        from conftest import make_response
        monkeypatch.setenv("DNSDB_API_KEY", "k")
        svc_keyed._refresh_keys()
        nets = ("192.0.2.", "198.51.100.", "203.0.113.")

        def responder(m, url, kw):  # noqa: ANN001, ANN202
            name = url.split("/rrset/name/")[1].split("/")[0]
            lines = []
            if url.rstrip("/").endswith("/A") or "/A?" in url:
                for i in range(150):   # 150 rrsets, 6 addresses each (round robin)
                    ips = [f"{nets[(i + j) % 3]}{(i * 6 + j) % 250 + 1}" for j in range(6)]
                    lines.append({"obj": {"rrname": name + ".", "rrtype": "A", "rdata": ips, "count": 9,
                                          "time_first": 1700000000 + i * 86400,
                                          "time_last": 1700000000 + i * 86400 + 3600, "bailiwick": name + "."}})
            body = "\n".join(_json.dumps(x) for x in [{"cond": "begin"}, *lines, {"cond": "succeeded"}])
            resp = make_response(url, 200, {})
            resp._content = body.encode()
            return resp
        netjail.responder = responder
        assert svc_keyed.max_result_bytes   # the MCP setting, where the cut happened
        row = svc_keyed._comove_row("example-a.eu", "study", True)
        assert row["status"] == "ok", row
        assert row["address_rows"] == 150 and row["ip_count"] > 100

    def test_summarized_history_is_not_parsed_not_no_history(self, svc, monkeypatch) -> None:  # noqa: ANN001
        monkeypatch.setattr(svc, "dns_history", lambda name, **kw: {
            "results": {"dnsdb": {"ok": True, "data": {"rrsets": 150}}}, "summary": True, "warnings": []})
        row = svc._comove_row("example-a.eu", "study", False)
        assert row["status"] == "not_parsed" and "summarized" in row["note"]

    def test_dnsdb_failure_is_an_error_not_no_history(self, svc_keyed, netjail, monkeypatch) -> None:  # noqa: ANN001
        from conftest import make_response
        monkeypatch.setenv("DNSDB_API_KEY", "k")
        svc_keyed._refresh_keys()
        netjail.responder = lambda m, url, kw: make_response(url, 503, {"error": "busy"})
        out = svc_keyed.dns_history("example-a.eu", scope="name", rrtype="A,AAAA", fresh=True)
        assert out["results"]["dnsdb"]["error"]          # a failure, no longer "ok with no rows"
        assert not out["results"]["dnsdb"].get("partial")
        row = svc_keyed._comove_row("example-a.eu", "study", True)
        assert row["status"] == "lookup_failed" and row.get("errors")
        assert "no A/AAAA history" not in row["note"]

    def test_one_typed_query_failing_is_partial(self, netjail, monkeypatch) -> None:  # noqa: ANN001
        from stealthops.enrichment.providers import dnsdb
        monkeypatch.setattr(dnsdb, "_lookup", lambda section, mode, value, key, limit, calls=None, rrtype="ANY":
                            ([], "timeout", "v2") if rrtype == "A" else
                            ([{"rrname": "example-a.eu.", "rrtype": "AAAA", "rdata": ["2001:db8::1"],
                               "time_first": 1767225600, "time_last": 1767312000}], "", "v2"))
        out = dnsdb.run("example-a.eu", "k", scope="name", rrtypes=["A", "AAAA"])
        assert not out.get("error") and out["rrsets_error"].startswith("partial: A query failed")

    def test_echoed_filter_is_not_data(self) -> None:
        from stealthops.service._common import _has_list_data
        assert not _has_list_data({"error": "x", "rrtype_filter": ["A", "AAAA"]})
        assert _has_list_data({"error": "x", "rrsets": [{"rrtype": "A"}]})

    def test_rows_without_dates_are_not_parsed_not_no_history(self, svc, monkeypatch) -> None:  # noqa: ANN001
        monkeypatch.setattr(svc, "dns_history", lambda name, **kw: _pdns(
            [{"rrname": name, "rrtype": "A", "rdata": ["192.0.2.1"]}]))
        row = svc._comove_row("example-a.eu", "study", False)
        assert row["status"] == "not_parsed" and "1 A/AAAA rows" in row["note"]


def _move(name, ip, when):  # noqa: ANN001, ANN202
    return {"ip": ip, "first_seen": when, "from": None}


class TestCoMoveMinShared:
    """Research round 6 (#6): one bridging name chained two eras into one cluster."""

    def _rows(self):  # noqa: ANN202
        rows = []
        # era 1 (2024): a, b, c move together three times; era 2 (2026): d, e, f three times;
        # "bridge" moved once with a and b (2024) and once with d and e (2026).
        era1 = [("192.0.2.1", "2024-01-01 00:00:00Z"), ("192.0.2.2", "2024-03-01 00:00:00Z"),
                ("192.0.2.3", "2024-05-01 00:00:00Z")]
        era2 = [("198.51.100.1", "2026-01-01 00:00:00Z"), ("198.51.100.2", "2026-03-01 00:00:00Z"),
                ("198.51.100.3", "2026-05-01 00:00:00Z")]
        for n in ("a.example", "b.example", "c.example"):
            rows.append({"target": n, "role": "study", "arrivals": [_move(n, ip, t) for ip, t in era1]})
        for n in ("d.example", "e.example", "f.example"):
            rows.append({"target": n, "role": "study", "arrivals": [_move(n, ip, t) for ip, t in era2]})
        rows.append({"target": "bridge.example", "role": "study",
                     "arrivals": [_move("bridge.example", "192.0.2.1", "2024-01-01 01:00:00Z"),
                                  _move("bridge.example", "198.51.100.1", "2026-01-01 01:00:00Z")]})
        # a control that moved with era 2 once
        rows.append({"target": "ctrl.example", "role": "control",
                     "arrivals": [_move("ctrl.example", "203.0.113.9", "2025-01-01 00:00:00Z")]})
        return rows

    def test_min_shared_separates_eras(self) -> None:
        loose = cm.analyze(self._rows(), 6, min_shared=1)
        assert len(loose["clusters"]) == 1 and loose["clusters"][0]["name_count"] == 7
        assert loose["clusters"][0]["bridge_names"] == ["bridge.example"]
        strict = cm.analyze(self._rows(), 6, min_shared=2)
        assert sorted(c["names"] for c in strict["clusters"]) == [
            ["a.example", "b.example", "c.example"], ["d.example", "e.example", "f.example"]]
        assert all(c["weakest_link"] == 3 for c in strict["clusters"])

    def test_pair_table(self) -> None:
        out = cm.analyze(self._rows(), 6)
        top = out["pairs"][0]
        assert top["shared_moves"] == 3 and top["distinct_ips"] == 3 and top["linked"]
        bridge = [p for p in out["pairs"] if p["names"] == ["a.example", "bridge.example"]][0]
        assert bridge["shared_moves"] == 1 and not bridge["linked"]

    def test_sensitivity_counts_controls(self) -> None:
        rows = self._rows()
        rows[-1]["arrivals"] = [_move("ctrl.example", ip, t.replace("00:00:00", "00:30:00")) for ip, t in
                                [("198.51.100.1", "2026-01-01 00:00:00Z"), ("198.51.100.2", "2026-03-01 00:00:00Z")]]
        cells = {(c["window_hours"], c["min_shared"]): c for c in cm.sensitivity(rows, 6)}
        assert cells[(6, 2)]["controls_joining"] == 1 and cells[(6, 3)]["controls_joining"] == 0
        assert cells[(6, 1)]["largest"] >= cells[(6, 3)]["largest"]
        table = cm.sensitivity_table(cm.sensitivity(rows, 6))
        assert [r["window_hours"] for r in table] == [1, 3, 6, 24]
        assert table[2]["min_shared_2"].endswith("1 controls joining")

    def test_reanalysis_job(self, svc, monkeypatch) -> None:  # noqa: ANN001
        monkeypatch.setattr(svc, "dns_history", lambda name, **kw: _pdns(HISTORY.get(name, [])))
        first = svc.comove(["one.study.example", "two.study.example"], window_hours=6, wait_seconds=10)
        assert first["clusters"] == [] and first["min_shared"] == 2 and first["sensitivity"]
        again = svc.comove(job_id=first["job"]["id"], min_shared=1, window_hours=6)
        assert again["reanalysis_of"] == first["job"]["id"] and again["clusters"][0]["name_count"] == 2
        assert svc.comove(job_id="nope")["error"].startswith("unknown comove job_id")

    def test_console_options(self) -> None:
        method, kw = parse_pivot_command(["comove", "a.example,b.example", "min=3"])
        assert kw["min_shared"] == 3
        method, kw = parse_pivot_command(["comove", "job=abc123", "min=1", "window=2"])
        assert kw == {"job_id": "abc123", "min_shared": 1, "window_hours": 2.0}


# ---------------------------------------------------------------- 3. TCI WHOIS

TCI_PERSON = """% TCI Whois Service. Terms of use:

domain:        EVIL-TARGET.RU
nserver:       ns1.evil-target.ru. 192.0.2.1, 2001:db8::1
nserver:       ns2.dns-host.example.
state:         REGISTERED, DELEGATED, UNVERIFIED
person:        Private Person
registrar:     EXAMPLE-REGISTRAR-RU
admin-contact: https://registrar.example/contact
created:       2026-01-01T00:00:00Z
paid-till:     2027-01-01T21:00:00Z
free-date:     2027-02-01
source:        TCI
"""
TCI_ORG = TCI_PERSON.replace("person:        Private Person", "org:           Example Trading LLC\ntaxpayer-id:   0000000000")


class TestTciWhois:
    def _record(self, raw):  # noqa: ANN001, ANN202
        return {"domain": "evil-target.ru", "domain_name": "EVIL-TARGET.RU", "registrar": "EXAMPLE-REGISTRAR-RU",
                "name_servers": ["ns1.evil-target.ru. 192.0.2.1, 2001:db8::1"],
                "status": "REGISTERED, DELEGATED, UNVERIFIED", "raw_whois": raw}

    def test_private_person_is_registry_default(self) -> None:
        out, _ = normalize_registration(self._record(TCI_PERSON))
        reg = out["registrant"]
        assert reg["name"] == "Private Person" and reg["registry_default"] and reg["privacy_value"]
        assert "not a privacy service" in reg["meaning"] and reg["source"].startswith("whois")
        assert out["status"] == ["REGISTERED", "DELEGATED", "UNVERIFIED"]
        assert out["name_servers"] == ["ns1.evil-target.ru"]
        assert out["registry_whois"]["free_date"] == "2027-02-01"
        assert out["expiration_date"] == "2027-01-01T21:00:00Z"
        assert "https://registrar.example/contact" in out["contact_forms"]

    def test_org_is_a_lead(self) -> None:
        out, _ = normalize_registration(self._record(TCI_ORG))
        assert out["registrant"]["organization"] == "Example Trading LLC"
        assert out["registrant"]["taxpayer_id"] == "0000000000"
        assert not out["registrant"].get("privacy_value")

    def test_core_whois_text_shows_registrant(self) -> None:
        text = StealthQueryEngine._build_domain_whois_record(self._record(TCI_PERSON), "evil-target.ru")
        assert "Registrant:  [source: TCI registry WHOIS]" in text and "Private Person" in text
        assert "Free date (released):" in text and "192.0.2.1" not in text

    def test_not_tci(self) -> None:
        assert wh.parse_tci("Domain Name: EXAMPLE.COM\nRegistrar: X") is None

    def test_vt_snapshot_ns_glue_and_type_change(self) -> None:
        def attrs(seen, extra):  # noqa: ANN001, ANN202
            return {"first_seen_date": seen, "whois_map": {
                "Domain Name": "EVIL-TARGET.RU", "Registrar": "EXAMPLE-REGISTRAR-RU", "Source": "TCI",
                "Name Server": "ns1.evil-target.ru. 192.0.2.1, 2001:db8::1 | ns2.dns-host.example.",
                "Expiry Date": "2027-01-01T21:00:00Z", **extra}}
        a = wh.from_vt(attrs(1767225600, {"person": "Private Person"}))
        b = wh.from_vt(attrs(1780000000, {"org": "Example Trading LLC"}))
        assert a["name_servers"] == ["ns1.evil-target.ru", "ns2.dns-host.example"]
        assert a["expires"].startswith("2027-01-01")
        assert a["contacts"]["registrant"]["name"]["registry_default"] is True
        changes = wh.summarize([a, b])["changes"]
        assert any(c["type"] == "registrant_type" and c["from"] == "individual" and c["to"] == "organization"
                   for c in changes)


# ---------------------------------------------------------------- 4. DNSDB view

class TestDnsdbView:
    PAYLOAD = {"source": "dnsdb", "target_type": "domain", "domain": "line.evil-target.example", "scope": "both",
               "rrset_count": 2, "rrset_limit": 25, "subdomain_count": 2, "subdomain_limit": 60,
               "subdomain_limit_hit": True,
               "rrsets": [{"rrname": "line.evil-target.example", "rrtype": "CNAME", "rdata": ["svc.example.net."],
                           "rdata_text": "svc.example.net.", "bailiwick": "evil-target.example."}],
               "subdomain_rrsets": [{"rrname": "a.line.evil-target.example", "rrtype": "A", "rdata": ["192.0.2.5"],
                                     "rdata_text": "192.0.2.5"},
                                    {"rrname": "b.line.evil-target.example", "rrtype": "CNAME",
                                     "rdata": ["x.example."], "rdata_text": "x.example."},
                                    {"rrname": "b.line.evil-target.example", "rrtype": "A", "rdata": ["192.0.2.6"],
                                     "rdata_text": "192.0.2.6"}],
               "subdomains": ["a.line.evil-target.example", "b.line.evil-target.example"]}

    def test_scope_counts_labels(self) -> None:
        items = views.build("dnsdb", self.PAYLOAD)
        texts = {i["label"]: i.get("text") for i in items if "text" in i}
        assert texts["Summary"] == "2 record sets, 2 names under it (3 history rows)"
        assert "queried line.evil-target.example" in texts["Scope"]
        assert "look up evil-target.example" in texts["Apex"]
        labels = [i["label"] for i in items]
        assert "Records of line.evil-target.example" in labels
        assert "Record history of names under it (A, CNAME)" in labels
        assert not any("address history" in str(lbl).lower() for lbl in labels)
        table = next(i for i in items if i["label"] == "Records of line.evil-target.example")
        assert "Answered by zone" in table["headers"]
        assert any("row limit" in str(i.get("text")) for i in items)

    def test_cdn_values_tagged(self, monkeypatch) -> None:  # noqa: ANN001
        from stealthops import noise
        monkeypatch.setattr(noise, "cdn_for_ip", lambda ip, *a, **k: "Cloudflare (published ranges)"
                            if ip == "192.0.2.5" else None)
        items = views.build("dnsdb", self.PAYLOAD)
        table = next(i for i in items if str(i["label"]).startswith("Record history of names"))
        cells = [r.get("hosting") for r in table["rows"]]
        assert "Cloudflare" in cells and any(i["label"] == "Hosting" for i in items)

    def test_console_pdns(self) -> None:
        assert parse_pivot_command(["pdns", "line.evil-target.example", "scope=name", "types=A,CNAME"]) == (
            "dns_history", {"name": "line.evil-target.example", "scope": "name", "rrtype": "A,CNAME"})
        assert "usage" in parse_pivot_command(["pdns", "x.example", "scope=wrong"])
