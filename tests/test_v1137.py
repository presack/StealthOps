"""v1.1.37: budgets in every mode, CLI cache, CLI bulk, cached enrichment."""

from __future__ import annotations

import argparse
import csv
import json

import pytest

import budget
import cache
import runner
from conftest import make_response
from enrichment.manager import EnrichmentManager
from test_safety_phase1 import FAKE_KEYS, TARGET_DOMAIN, TARGET_IP


@pytest.fixture
def keyed(isolated_env, monkeypatch):  # noqa: ANN001
    for k, v in FAKE_KEYS.items():
        monkeypatch.setenv(k, v)
    budget._reset_for_tests()


class FakeEngine:
    def __init__(self, passive: bool = False) -> None:
        self.config = argparse.Namespace(passive_only=passive)
        self.calls = 0

    def run_all(self, target: str, include_headers: bool = False) -> dict:
        self.calls += 1
        return {"target": target, "dns": {"A": ["192.0.2.10"]}}


def _vt_ok(netjail):  # noqa: ANN001
    netjail.responder = lambda m, url, kw: make_response(url, 200, {"data": {"attributes": {"last_analysis_stats": {}}}})


class TestBudgets:
    def test_minute_window_waits_instead_of_failing(self, keyed, monkeypatch) -> None:  # noqa: ANN001
        monkeypatch.setenv("STEALTHOPS_BUDGET_VIRUSTOTAL", "minute=1")
        budget.record("virustotal")
        slept: list[float] = []

        def fake_sleep(seconds: float) -> None:
            slept.append(seconds)
            budget._reset_for_tests()  # the minute rolls over
        monkeypatch.setattr(budget.time, "sleep", fake_sleep)
        budget.wait_for_minute("virustotal")
        assert slept and budget.check("virustotal").allowed

    def test_day_window_does_not_wait(self, keyed, monkeypatch) -> None:  # noqa: ANN001
        monkeypatch.setenv("STEALTHOPS_BUDGET_VIRUSTOTAL", "day=1")
        budget.record("virustotal")
        monkeypatch.setattr(budget.time, "sleep", lambda s: pytest.fail("must not wait for a day window"))
        budget.wait_for_minute("virustotal")
        payload = budget.exhausted_payload("virustotal", budget.check("virustotal"))
        assert "STEALTHOPS_BUDGET_VIRUSTOTAL" in payload["error"] and payload["budget"]["limit"] == 1


class TestRunCached:
    def test_errors_are_not_cached(self, netjail, keyed, monkeypatch) -> None:  # noqa: ANN001
        monkeypatch.setenv("STEALTHOPS_BUDGET_VIRUSTOTAL", "day=1")
        budget.record("virustotal")
        manager = EnrichmentManager()
        first = manager.run_cached(TARGET_IP, "virustotal")
        assert first["providers"]["virustotal"]["error"].startswith("budget_exhausted")
        assert cache.get(TARGET_IP, "virustotal") is None  # a blocked lookup never sticks
        monkeypatch.setenv("STEALTHOPS_BUDGET_VIRUSTOTAL", "off")
        _vt_ok(netjail)
        assert not manager.run_cached(TARGET_IP, "virustotal")["providers"]["virustotal"].get("error")
        again = manager.run_cached(TARGET_IP, "virustotal")
        assert "_cached_at" in again["providers"]["virustotal"] and len(netjail.calls) == 1
        assert "_cached_at" not in manager.run_cached(TARGET_IP, "virustotal", fresh=True)["providers"]["virustotal"]


class TestCliCache:
    def test_core_and_enrichment_from_cache(self, netjail, keyed, monkeypatch, capsys) -> None:  # noqa: ANN001
        monkeypatch.setattr(runner, "internet_available", lambda timeout=1.0: True)
        _vt_ok(netjail)
        engine, manager = FakeEngine(), EnrichmentManager()
        rc, first = runner.execute_query(engine, TARGET_IP, True, enrichment_manager=manager,
                                         enrichment_selection="virustotal", use_cache=True)
        assert rc == 0 and engine.calls == 1 and len(netjail.calls) == 1
        out = capsys.readouterr()
        assert json.loads(out.out)["target"] == TARGET_IP and "cached" not in out.err
        rc, second = runner.execute_query(engine, TARGET_IP, True, enrichment_manager=manager,
                                          enrichment_selection="virustotal", use_cache=True)
        out = capsys.readouterr()
        assert engine.calls == 1 and len(netjail.calls) == 1
        assert "core cached" in out.err and "1 provider(s) from cache" in out.err
        assert "_cached_at" not in json.dumps(second)  # moved into the stderr note
        runner.execute_query(engine, TARGET_IP, True, enrichment_manager=manager,
                             enrichment_selection="virustotal", use_cache=True, fresh=True)
        assert engine.calls == 2 and len(netjail.calls) == 2

    def test_headers_and_passive_bypass_or_separate(self, keyed, monkeypatch, capsys) -> None:  # noqa: ANN001
        monkeypatch.setattr(runner, "internet_available", lambda timeout=1.0: True)
        engine = FakeEngine()
        runner.execute_query(engine, TARGET_DOMAIN, True, use_cache=True)
        runner.execute_query(engine, TARGET_DOMAIN, True, use_cache=True, include_headers=True)
        assert engine.calls == 2  # a headers run always goes live
        passive = FakeEngine(passive=True)
        runner.execute_query(passive, TARGET_DOMAIN, True, use_cache=True)
        assert passive.calls == 1  # the full cached result never stands in for a passive one
        assert cache.get(TARGET_DOMAIN, "core-passive") and cache.get(TARGET_DOMAIN, "core")


class TestCliBulk:
    def test_file_to_csv(self, netjail, keyed, monkeypatch, tmp_path, capsys) -> None:  # noqa: ANN001
        import main
        src = tmp_path / "iocs.txt"
        src.write_text(f"# triage list\n{TARGET_IP}\n198.51.100[.]9, {TARGET_IP}\n\n", encoding="utf-8")
        out = tmp_path / "rows.csv"
        engine = FakeEngine()
        monkeypatch.setattr(main, "StealthQueryEngine", lambda tor, cfg: engine)
        monkeypatch.setattr(main, "create_tor_engine", lambda args, status_callback=None: None)
        monkeypatch.setattr("sys.argv", ["stealthops", "--bulk", str(src), "--out", str(out), "--mode", "public"])
        args = main.parse_args()[1]
        assert main.run_bulk(args) == 0
        rows = list(csv.DictReader(out.open(encoding="utf-8-sig")))
        assert [r["Target"] for r in rows] == [TARGET_IP, "198.51.100.9"] and engine.calls == 2
        assert f"saved: {out}" in capsys.readouterr().out

    def test_missing_file(self, keyed, monkeypatch, capsys) -> None:  # noqa: ANN001
        import main
        monkeypatch.setattr("sys.argv", ["stealthops", "--bulk", "no-such-file.txt"])
        args = main.parse_args()[1]
        assert main.run_bulk(args) == 1 and "cannot read" in capsys.readouterr().out
