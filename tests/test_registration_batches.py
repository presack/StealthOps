"""registration_batches: grading domains registered together (all data stubbed)."""
from __future__ import annotations

from stealthops.service import batch_tools as bt

PAIR = ["ns1.dns-host.example.net", "ns2.dns-host.example.net"]
OTHER = ["ns1.other.example.org", "ns2.other.example.org"]


def _view(created, ns, registrar="Example Registrar", iana="9999", re_registered=False):  # noqa: ANN001, ANN202
    period = {"from": created, "to": "2026-12-01", "created": created, "name_servers": ns,
              "registrar": registrar, "iana_id": iana, "snapshots": 2}
    return {"summary": {"created": created, "snapshots": 2, "current_name_servers": ns,
                        "re_registered": re_registered, "registrar_at_creation": {"registrar": registrar}},
            "periods": [period] if created else [], "snapshots": []}


FACTS = {
    "alpha-batch.example": _view("2026-03-01", PAIR),
    "bravo-batch.example": _view("2026-03-03", PAIR),
    "charlie-late.example": _view("2026-07-01", PAIR),
    "delta-other-reg.example": _view("2026-03-02", PAIR, registrar="Other Registrar", iana="8888"),
    "echo-nodate.example": {"summary": {"snapshots": 0, "current_name_servers": PAIR}, "periods": []},
    "foxtrot-alone.example": _view("2026-03-01", OTHER, re_registered=True),
}
DNS = {"echo-nodate.example": "2026-03-02", "alpha-batch.example": "2026-03-01"}


def _stub(svc, monkeypatch, pair_count=12, complete=True):  # noqa: ANN001, ANN202
    calls = {"reverse": []}
    monkeypatch.setattr(svc, "_whois_history_view", lambda d, *a, **k: FACTS[d])

    def dns_history(name, **kw):  # noqa: ANN001, ANN202
        first = DNS.get(name)
        rows = [{"rrname": name, "rrtype": "NS", "first_seen": first + "T00:00:00Z"}] if first else []
        return {"results": {"dnsdb": {"ok": True, "data": {"rrsets": rows}}}}

    def reverse_lookup(kind, hosts, **kw):  # noqa: ANN001, ANN202
        calls["reverse"].append(sorted(hosts))
        return {"domain_count": pair_count, "complete": complete}
    monkeypatch.setattr(svc, "dns_history", dns_history)
    monkeypatch.setattr(svc, "reverse_lookup", reverse_lookup)
    return calls


class TestBatches:
    def test_grades_batches_and_pair_size(self, svc_keyed, monkeypatch):  # noqa: ANN001
        calls = _stub(svc_keyed, monkeypatch)
        out = svc_keyed.registration_batches(["bravo-batch.example", "charlie-late.example", "delta-other-reg.example",
                                              "echo-nodate.example", "foxtrot-alone.example"],
                                             known=["alpha-batch.example"], wait_seconds=10)
        assert out["job"]["status"] == "done"
        rows = {r["target"]: r for r in out["rows"]}
        assert rows["alpha-batch.example"]["role"] == "known"
        assert rows["bravo-batch.example"]["grade"] == "batch"
        sib = rows["bravo-batch.example"]["siblings"][0]
        assert sib["domain"] == "alpha-batch.example" and sib["created_days_apart"] == 2
        assert rows["charlie-late.example"]["grade"] == "same_registrar"
        assert rows["delta-other-reg.example"]["grade"] == "pair_only"
        assert rows["echo-nodate.example"]["grade"] == "dns_timing_batch"   # no WHOIS date, DNS 1 day from alpha
        assert rows["foxtrot-alone.example"]["grade"] == "none"
        assert out["re_registered"] == ["foxtrot-alone.example"]
        assert rows["bravo-batch.example"]["pair_small"] is True and rows["bravo-batch.example"]["pair_domain_count"] == 12
        assert calls["reverse"] == [sorted(PAIR)]                          # only shared pairs are sized
        batch = out["batches"][0]
        assert set(batch["domains"]) == {"alpha-batch.example", "bravo-batch.example", "echo-nodate.example"}
        assert batch["known_members"] == ["alpha-batch.example"] and batch["grade"] == "batch"
        assert batch["created_from"] == "2026-03-01" and batch["created_to"] == "2026-03-03"
        assert out["grade_counts"]["batch"] == 2 and "grade_note" in out
        assert any("re-registered" in w for w in out["warnings"])

    def test_big_pair_is_flagged(self, svc_keyed, monkeypatch):  # noqa: ANN001
        _stub(svc_keyed, monkeypatch, pair_count=900, complete=False)
        out = svc_keyed.registration_batches(["alpha-batch.example", "bravo-batch.example"], wait_seconds=10)
        row = out["rows"][0]
        assert row["grade"] == "batch" and row["pair_small"] is False and "says little" in row["pair_note"]

    def test_window_and_threshold(self, svc_keyed, monkeypatch):  # noqa: ANN001
        _stub(svc_keyed, monkeypatch, pair_count=12)
        out = svc_keyed.registration_batches("alpha-batch.example, bravo-batch.example", window_days=1,
                                             small_pair_max=10, pair_check=True, wait_seconds=10)
        rows = {r["target"]: r for r in out["rows"]}
        assert rows["alpha-batch.example"]["grade"] == "same_registrar"     # 2 days apart > window 1
        assert rows["alpha-batch.example"]["pair_small"] is False

    def test_input_checks(self, svc_keyed):  # noqa: ANN001
        assert svc_keyed.registration_batches(["only-one.example"])["error"].startswith("give at least two")
        assert svc_keyed.registration_batches(["a.example", "b.example"], on_budget="x")["error"].startswith("on_budget")

    def test_console_parse(self):
        from stealthops.console_parse import parse_pivot_command
        method, kw = parse_pivot_command(["batches", "a.example,b.example", "known=c.example", "window=5", "small=20"])
        assert method == "registration_batches" and kw == {"domains": "a.example,b.example", "wait_seconds": 120,
                                                           "known": "c.example", "window_days": 5, "small_pair_max": 20}
        assert parse_pivot_command(["batches"]).startswith("usage")


class TestGradeRows:
    def test_registrar_unknown_dns_timing(self):
        rows = [{"target": "a.example", "name_servers": PAIR, "dns_first_seen": "2026-01-01"},
                {"target": "b.example", "name_servers": PAIR, "dns_first_seen": "2026-01-04"}]
        graded = bt.grade_rows(rows, 3, {}, 50)
        assert graded["grades"]["a.example"]["grade"] == "dns_timing_batch"
        assert bt.grade_rows(rows, 2, {}, 50)["grades"]["a.example"]["grade"] == "pair_only"


class TestCctldAndPairSize:
    """B1/B2 (v1.1.74): no NS in the WHOIS history -> pair from passive DNS; unknown pair size is null."""

    def _stub_cctld(self, svc, monkeypatch, provider="dnsdb", complete=True, count=7):  # noqa: ANN001, ANN202
        empty = {"summary": {"snapshots": 3}, "periods": []}     # VT history without registrar/dates/NS
        monkeypatch.setattr(svc, "_whois_history_view", lambda d, *a, **k: empty)
        first = {"one-cc.example": "2026-09-25", "two-cc.example": "2026-09-26", "three-cc.example": "2026-09-25"}

        def dns_history(name, **kw):  # noqa: ANN001, ANN202
            day = first[name] + "T08:00:00Z"
            if provider == "dnsdb":
                rows = [{"rrname": name + ".", "rrtype": "NS", "rdata": [PAIR[1] + ".", PAIR[0] + "."], "first_seen": day},
                        {"rrname": name + ".", "rrtype": "NS", "rdata": OTHER, "first_seen": "2026-11-01T00:00:00Z"}]
                if name == "three-cc.example":
                    rows = [dict(rows[0], rdata=OTHER)]
                return {"results": {"dnsdb": {"ok": True, "data": {"rrsets": rows}}}}
            rows = [{"query": name, "rrtype": "NS", "answer": ns, "first_seen": day} for ns in PAIR]
            return {"results": {"mnemonic": {"ok": True, "data": {"records": rows}}}}
        monkeypatch.setattr(svc, "dns_history", dns_history)
        monkeypatch.setattr(svc, "reverse_lookup", lambda kind, hosts, **kw: {"domain_count": count, "complete": complete})

    def test_pair_from_passive_dns_grades_dns_timing(self, svc_keyed, monkeypatch):  # noqa: ANN001
        self._stub_cctld(svc_keyed, monkeypatch)
        out = svc_keyed.registration_batches(["one-cc.example", "two-cc.example", "three-cc.example"], wait_seconds=10)
        rows = {r["target"]: r for r in out["rows"]}
        assert rows["one-cc.example"]["grade"] == "dns_timing_batch"
        assert rows["one-cc.example"]["name_servers"] == sorted(PAIR)
        assert "passive DNS" in rows["one-cc.example"]["ns_source"] and "ccTLD" in rows["one-cc.example"]["note"]
        assert rows["three-cc.example"]["grade"] == "none"          # a different first pair
        assert any("ns_from_passive_dns" in w for w in out["warnings"])

    def test_mnemonic_rows_one_ns_each(self, svc_keyed, monkeypatch):  # noqa: ANN001
        self._stub_cctld(svc_keyed, monkeypatch, provider="mnemonic")
        out = svc_keyed.registration_batches(["one-cc.example", "two-cc.example"], wait_seconds=10)
        assert {r["grade"] for r in out["rows"]} == {"dns_timing_batch"}

    def test_unsettled_pair_size_is_null_not_zero(self, svc_keyed, monkeypatch):  # noqa: ANN001
        self._stub_cctld(svc_keyed, monkeypatch, complete=False, count=0)
        out = svc_keyed.registration_batches(["one-cc.example", "two-cc.example"], wait_seconds=10)
        row = out["rows"][0]
        assert row["pair_domain_count"] is None and row["pair_small"] is None
        assert "lower bound" in row["pair_note"]

    def test_unsettled_pair_size_keeps_lower_bound(self, svc_keyed, monkeypatch):  # noqa: ANN001
        self._stub_cctld(svc_keyed, monkeypatch, complete=False, count=9)
        out = svc_keyed.registration_batches(["one-cc.example", "two-cc.example"], wait_seconds=10)
        row = out["rows"][0]
        assert row["pair_domain_count"] is None and row["pair_domain_count_at_least"] == 9

    def test_no_ns_anywhere_says_so(self, svc_keyed, monkeypatch):  # noqa: ANN001
        monkeypatch.setattr(svc_keyed, "_whois_history_view", lambda d, *a, **k: {"summary": {}, "periods": []})
        monkeypatch.setattr(svc_keyed, "dns_history", lambda name, **kw: {"results": {}})
        out = svc_keyed.registration_batches(["one-cc.example", "two-cc.example"], wait_seconds=10)
        assert "can't be grouped" in out["rows"][0]["note"]
        assert any("no_name_servers" in w for w in out["warnings"])
