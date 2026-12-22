"""vt_relations_sweep: stored lists, 1-call unchanged check, deltas."""
from __future__ import annotations

import json
import re

from conftest import make_response

SHA = "c" * 64


def _vt_pages(urls: list[str]):  # noqa: ANN202
    """A fake VT itw_urls endpoint: 40 per page, cursor = next offset."""
    def responder(m, url, kw):  # noqa: ANN001, ANN202
        match = re.search(r"cursor=(\d+)", url)
        start = int(match.group(1)) if match else 0
        page = urls[start:start + 40]
        meta = {"count": len(urls)}
        if start + 40 < len(urls):
            meta["cursor"] = str(start + 40)
        return make_response(url, 200, {"meta": meta, "data": [
            {"type": "url", "id": f"id{start + i}", "attributes": {"url": u, "first_submission_date": 1764547200}}
            for i, u in enumerate(page)]})
    return responder


def _keyed(monkeypatch, svc):  # noqa: ANN001, ANN202
    monkeypatch.setenv("VIRUSTOTAL_API_KEY", "FAKEVTkey0123456789abcdef")
    monkeypatch.setenv("STEALTHOPS_BUDGET_VIRUSTOTAL", "day=10000,minute=1000")
    svc.manager.reload_keys()
    return svc


class TestSweep:
    def test_baseline_unchanged_and_delta(self, netjail, svc_keyed, monkeypatch, tmp_path):  # noqa: ANN001
        monkeypatch.setenv("STEALTHOPS_RELATIONS_DIR", str(tmp_path / "rel"))
        svc = _keyed(monkeypatch, svc_keyed)
        urls = [f"http://relay.example.com/k/{i}" for i in range(95)]
        netjail.responder = _vt_pages(urls)
        first = svc.vt_relations_sweep(SHA, wait_seconds=10)
        row = first["rows"][0]
        assert row["status"] == "first_sweep" and row["pages"] == 3 and row["stored"] == 95
        assert first["new_item_count"] == 0 and "baseline" in row["note"]
        stored = list((tmp_path / "rel").glob("*.json"))
        assert len(stored) == 1 and json.loads(stored[0].read_text())["ever_complete"] is True

        calls = len(netjail.calls)
        again = svc.vt_relations_sweep(SHA, wait_seconds=10)
        row = again["rows"][0]
        assert row["status"] == "unchanged" and row["calls_made"] == 1 and len(netjail.calls) == calls + 1

        urls2 = urls[1:] + ["http://relay.example.com/k/new"]   # one added, one gone: same total
        netjail.responder = _vt_pages(urls2)
        quiet = svc.vt_relations_sweep(SHA, wait_seconds=10)
        assert quiet["rows"][0]["status"] == "unchanged"         # the documented blind spot
        forced = svc.vt_relations_sweep(SHA, force=True, wait_seconds=10)
        row = forced["rows"][0]
        assert row["status"] == "swept" and row["new"] == 1 and row["no_longer_listed"] == 1
        assert forced["new_items"][0]["url"] == "http://relay.example.com/k/new"
        assert {e["value"] for e in forced["entities"]} == {"http://relay.example.com/k/new"}

        urls3 = urls2 + ["http://relay.example.com/k/newer"]   # total grows: a full sweep runs by itself
        netjail.responder = _vt_pages(urls3)
        grown = svc.vt_relations_sweep(SHA, wait_seconds=10)
        assert grown["rows"][0]["new"] == 1 and grown["new_items"][0]["url"].endswith("/newer")

    def test_partial_baseline_reports_nothing_new(self, netjail, svc_keyed, monkeypatch, tmp_path):  # noqa: ANN001
        monkeypatch.setenv("STEALTHOPS_RELATIONS_DIR", str(tmp_path / "rel"))
        svc = _keyed(monkeypatch, svc_keyed)
        urls = [f"http://relay.example.com/p/{i}" for i in range(120)]
        netjail.responder = _vt_pages(urls)
        part = svc.vt_relations_sweep(SHA, max_pages=1, wait_seconds=10)
        assert part["rows"][0]["status"] == "first_sweep" and "partly" in part["rows"][0]["note"]
        done = svc.vt_relations_sweep(SHA, wait_seconds=10)
        assert done["rows"][0]["new"] == 80 and done["new_item_count"] == 0   # still the baseline
        assert svc.vt_relations_sweep(SHA, wait_seconds=10)["rows"][0]["status"] == "unchanged"

    def test_bad_targets_and_console(self, svc_keyed, monkeypatch):  # noqa: ANN001
        from stealthops.console_parse import parse_pivot_command
        svc = _keyed(monkeypatch, svc_keyed)
        assert svc.vt_relations_sweep("not a target")["error"] == "no usable targets"
        assert parse_pivot_command(["vtsweep", SHA, "force"]) == (
            "vt_relations_sweep", {"targets": SHA, "relationship": "itw_urls", "force": True, "wait_seconds": 120})
        assert parse_pivot_command(["job", "abc123"]) == ("bulk_status", {"job_id": "abc123"})


class TestFirstSweepPlan:
    def test_unknown_size_is_an_upper_bound_then_measured(self, netjail, svc_keyed, monkeypatch, tmp_path):  # noqa: ANN001
        monkeypatch.setenv("STEALTHOPS_RELATIONS_DIR", str(tmp_path / "rel"))
        svc = _keyed(monkeypatch, svc_keyed)
        netjail.responder = _vt_pages([f"http://relay.example.com/k/{i}" for i in range(95)])
        out = svc.vt_relations_sweep(SHA, max_pages=20, wait_seconds=10)
        plan = out["plan"]["virustotal"]
        assert plan["calls_needed_if_changed"] is None and plan["calls_needed_max"] == 20
        assert plan["size_unknown_targets"] == 1 and plan["estimated_minutes_max"] is not None
        assert any("cost unknown until page 1" in w for w in out["warnings"])
        assert out["rows"][0]["calls_planned"] == 3 and out["rows"][0]["calls_made"] == 3
        again = svc.vt_relations_sweep(SHA, wait_seconds=10)["plan"]["virustotal"]
        assert again["calls_needed_if_changed"] == 3 and again["estimated_minutes_full"] is not None

    def test_refuse_mode_stops_after_page_one(self, netjail, svc_keyed, monkeypatch, tmp_path):  # noqa: ANN001
        monkeypatch.setenv("STEALTHOPS_RELATIONS_DIR", str(tmp_path / "rel"))
        svc = _keyed(monkeypatch, svc_keyed)
        monkeypatch.setenv("STEALTHOPS_BUDGET_VIRUSTOTAL", "day=3,minute=1000")
        netjail.responder = _vt_pages([f"http://relay.example.com/k/{i}" for i in range(400)])
        out = svc.vt_relations_sweep(SHA, wait_seconds=10)
        row = out["rows"][0]
        assert row["status"] == "budget_insufficient" and row["calls_made"] == 1 and row["calls_planned"] == 10
        assert not list((tmp_path / "rel").glob("*.json"))
