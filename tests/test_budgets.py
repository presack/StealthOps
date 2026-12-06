"""Provider budgets in every mode and the cached-enrichment path."""

from __future__ import annotations

import pytest

from conftest import make_response
from helpers import FAKE_KEYS, TARGET_IP
from stealthops import budget, cache
from stealthops.enrichment.manager import EnrichmentManager


@pytest.fixture
def keyed(isolated_env, monkeypatch):  # noqa: ANN001
    for k, v in FAKE_KEYS.items():
        monkeypatch.setenv(k, v)
    budget._reset_for_tests()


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
