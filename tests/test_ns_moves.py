"""reverse_lookup time windows (first_seen_before / last_seen_before) and ns_comove (pair-to-pair moves)."""

from __future__ import annotations

from datetime import datetime, timezone
from urllib.parse import parse_qs, urlparse

import pytest

from conftest import FakeTor, make_response
from helpers import _row, _saf
from stealthops.console_parse import parse_pivot_command
from stealthops.service import StealthService
from stealthops.service.ns_comove_tools import ns_rrsets, verify_move

OLD = ["old1.ns.host.example", "old2.ns.host.example"]
NEW = ["new1.ns.host.example", "new2.ns.host.example"]
CENTER = int(datetime(2026, 3, 10, 12, tzinfo=timezone.utc).timestamp())
H = 3600


def _q(url: str) -> dict[str, int]:
    return {k: int(v[0]) for k, v in parse_qs(urlparse(url).query).items() if k.startswith("time_")}


class TestReverseWindow:
    def test_first_seen_before_sent(self, netjail, svc_keyed) -> None:  # noqa: ANN001
        netjail.responder = lambda m, url, kw: make_response(url, 200, _saf([_row("a.example")]))
        out = svc_keyed.reverse_lookup("ns", "ns1.host.example, ns2.host.example",
                                       first_seen_after="2026-03-09", first_seen_before="2026-03-11T06:30Z")
        params = [_q(c.url) for c in netjail.calls]
        assert params and all(p.get("time_first_after") == CENTER - 36 * H for p in params)
        assert all(p.get("time_first_before") == CENTER + 18 * H + 1800 for p in params)
        assert out["strategy"].startswith("window: ") and "first seen before 2026-03-11T06:30Z" in out["strategy"]

    def test_last_seen_before_and_cache_key(self, netjail, svc_keyed) -> None:  # noqa: ANN001
        netjail.responder = lambda m, url, kw: make_response(url, 200, _saf([_row("a.example")]))
        svc_keyed.reverse_lookup("ns", "ns1.host.example", seen_after="2026-03-01", last_seen_before="2026-03-05")
        n = len(netjail.calls)
        assert _q(netjail.calls[-1].url)["time_last_before"] == int(
            datetime(2026, 3, 5, tzinfo=timezone.utc).timestamp())
        # a different window is a different query, not a cache hit
        svc_keyed.reverse_lookup("ns", "ns1.host.example", seen_after="2026-03-01", last_seen_before="2026-03-06")
        assert len(netjail.calls) == n + 1

    @pytest.mark.parametrize("kw,needle", [
        ({"first_seen_after": "2026-03-10", "first_seen_before": "2026-03-09"}, "first_seen_before must be later"),
        ({"seen_after": "2026-03-10", "last_seen_before": "2026-03-10"}, "last_seen_before must be later"),
        ({"first_seen_before": "10/03/2026"}, "first_seen_before must be an ISO date"),
    ])
    def test_refusals_send_nothing(self, netjail, svc_keyed, kw, needle) -> None:  # noqa: ANN001
        out = svc_keyed.reverse_lookup("ns", "ns1.host.example", **kw)
        assert needle in out["error"] and not netjail.calls

    def test_console_options(self) -> None:
        method, kwargs = parse_pivot_command("reverse ns a.ns.example b.ns.example first=2026-03-09 "
                                             "before=2026-03-11 lastbefore=2026-03-12".split())
        assert method == "reverse_lookup"
        assert kwargs["first_seen_before"] == "2026-03-11" and kwargs["last_seen_before"] == "2026-03-12"


def _mover_responder(center_movers, baseline_movers=(), limit_hit_host=None):  # noqa: ANN001
    """DNSDB stand-in: arrivals on NEW hosts / departures from OLD hosts, per window centre."""
    def responder(m, url, kw):  # noqa: ANN001
        q = _q(url)
        host = urlparse(url).path.split("/name/")[1].split("/")[0]
        if "time_first_after" in q:   # arrival search on a new-pair host
            mid = (q["time_first_after"] + q["time_first_before"]) // 2
            names = center_movers + ["arrived-only.example"] if mid == CENTER else list(baseline_movers)
            rows = [_row(n, first=mid - H + i * 600, last=mid + 90 * 86400) for i, n in enumerate(names)]
        else:                          # departure search on an old-pair host
            mid = (q["time_last_after"] + q["time_last_before"]) // 2
            names = center_movers + ["left-only.example"] if mid == CENTER else list(baseline_movers)
            rows = [_row(n, first=mid - 400 * 86400, last=mid + 2 * H) for n in names]
        if host == limit_hit_host:
            rows = rows + [_row(f"pad{i}.example") for i in range(3)]
        return make_response(url, 200, _saf(rows))
    return responder


class TestNsComove:
    def test_coordinated_move(self, netjail, svc_keyed) -> None:  # noqa: ANN001
        netjail.responder = _mover_responder(["one.example", "two.example"])
        out = svc_keyed.ns_comove(",".join(OLD), ",".join(NEW), "2026-03-10T12:00Z")
        assert out["strength"] == "coordinated" and out["mover_count"] == 2
        assert [r["domain"] for r in out["movers"]] == ["one.example", "two.example"]
        assert out["arrived_on_new_pair"] == 3 and out["left_old_pair"] == 3
        assert out["movers"][0]["overlap_hours"] == 3.0       # still seen on the old pair after the move
        assert out["baseline"]["average_movers"] == 0 and out["complete"] is True
        assert len(netjail.calls) == 12 and out["results"]["dnsdb"]["data"]["calls"] == 12
        assert {e["value"] for e in out["entities"]} == {"one.example", "two.example"}
        assert out["arrival_window"] == {"from": "2026-03-09T12:00:00Z", "to": "2026-03-11T12:00:00Z"}
        assert out["departure_window"]["from"] == "2026-03-08T12:00:00Z"     # default max(2 x 24, 48) h

    def test_routine_churn_is_weak(self, netjail, svc_keyed) -> None:  # noqa: ANN001
        netjail.responder = _mover_responder(["one.example", "two.example"],
                                             baseline_movers=["b1.example", "b2.example", "b3.example"])
        out = svc_keyed.ns_comove(OLD, NEW, "2026-03-10T12:00Z", window_hours=24)
        assert out["strength"] == "weak" and "routine churn" in out["strength_reasons"][0]

    def test_no_controls_and_single(self, netjail, svc_keyed) -> None:  # noqa: ANN001
        netjail.responder = _mover_responder(["one.example"])
        out = svc_keyed.ns_comove(OLD, NEW, "2026-03-10T12:00Z", controls=False)
        assert out["strength"] == "single" and out["baseline"] is None and len(netjail.calls) == 4

    def test_limit_hit_is_incomplete(self, netjail, svc_keyed) -> None:  # noqa: ANN001
        netjail.responder = _mover_responder(["one.example", "two.example"], limit_hit_host=NEW[0])
        out = svc_keyed.ns_comove(OLD, NEW, "2026-03-10T12:00Z", controls=False, max_results=4)
        assert out["complete"] is False and out["warnings"][0].startswith("INCOMPLETE")

    @pytest.mark.parametrize("args,needle", [
        ((OLD, OLD, "2026-03-10"), "same set"),
        ((OLD, NEW, "next tuesday"), "around must be"),
        ((OLD, NEW, "2026-03-10", 0), "window_hours must be"),
        ((["not a host!"], NEW, "2026-03-10"), "from_pair"),
    ])
    def test_refusals(self, netjail, svc_keyed, args, needle) -> None:  # noqa: ANN001
        out = svc_keyed.ns_comove(*args)
        assert needle in out["error"] and not netjail.calls

    def test_needs_dnsdb(self, netjail, isolated_env) -> None:  # noqa: ANN001
        svc = StealthService(tor_engine=FakeTor(up=False), load_keystore=False)
        out = svc.ns_comove(OLD, NEW, "2026-03-10")
        assert out["error"] == "no_source_available" and not netjail.calls

    def test_verify(self, netjail, svc_keyed, monkeypatch) -> None:  # noqa: ANN001
        netjail.responder = _mover_responder(["one.example", "two.example"])
        hist = {
            "one.example": [(OLD, "2025-01-01T00:00:00Z", "2026-03-10T14:00:00Z"),
                            (NEW, "2026-03-10T11:00:00Z", "2026-06-01T00:00:00Z")],
            "two.example": [(OLD, "2025-01-01T00:00:00Z", "2025-12-01T00:00:00Z"),
                            (["other1.ns.example", "other2.ns.example"], "2025-12-02T00:00:00Z", "2026-03-10T10:00:00Z"),
                            (NEW, "2026-03-10T11:10:00Z", "2026-06-01T00:00:00Z")],
        }

        def fake_history(name, **kw):  # noqa: ANN001
            assert kw["rrtype"] == "NS" and kw["scope"] == "name"
            rows = [{"rrname": name, "rrtype": "NS", "rdata": ns, "first_seen": f, "last_seen": la}
                    for ns, f, la in hist[name]]
            return {"results": {"dnsdb": {"ok": True, "data": {"rrsets": rows}}}}
        monkeypatch.setattr(svc_keyed, "dns_history", fake_history)
        out = svc_keyed.ns_comove(OLD, NEW, "2026-03-10T12:00Z", controls=False, verify=5)
        by = {r["domain"]: r for r in out["movers"]}
        assert by["one.example"]["verified"] is True
        assert by["two.example"]["verified"] is False and by["two.example"]["previous_ns"] == [
            "other1.ns.example", "other2.ns.example"]

    def test_rrset_helpers(self) -> None:
        rows = {"x": [{"rrname": "a.example.", "rrtype": "NS", "rdata": ["B.ns.example.", "a.ns.example"],
                       "first_seen": "2026-01-01T00:00:00Z", "last_seen": "2026-02-01T00:00:00Z"},
                      {"rrname": "a.example", "rrtype": "NS", "rdata": ["a.ns.example", "b.ns.example"],
                       "first_seen": "2025-12-01T00:00:00Z", "last_seen": "2026-01-15T00:00:00Z"},
                      {"rrname": "sub.a.example", "rrtype": "NS", "rdata": ["z.ns.example"], "first_seen": "2026-01-01"}]}
        sets = ns_rrsets(rows, "a.example")
        assert sets == [{"ns": ["a.ns.example", "b.ns.example"], "first_seen": "2025-12-01T00:00:00Z",
                         "last_seen": "2026-02-01T00:00:00Z"}]
        assert verify_move(sets, ["x.ns.example"], ["a.ns.example", "b.ns.example"])["verified"] is None

    def test_console(self) -> None:
        method, kwargs = parse_pivot_command(
            "nsmove old1.ns.example,old2.ns.example new1.ns.example,new2.ns.example at=2026-03-10T12:00Z "
            "window=12 verify=3 controls=off".split())
        assert method == "ns_comove" and kwargs["window_hours"] == 12 and kwargs["verify"] == 3
        assert kwargs["controls"] is False and kwargs["around"] == "2026-03-10T12:00Z"
        assert parse_pivot_command(["nsmove", "a,b"]).startswith("usage: nsmove")
