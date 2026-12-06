"""v1.1.33: bulk_lookup / bulk_status."""

from __future__ import annotations

import json

import pytest

import budget
from conftest import FakeTor
from service import StealthService
from test_safety_phase1 import FAKE_KEYS, TARGET_DOMAIN, assert_no_secrets

IPS = ["192.0.2.10", "192.0.2.11", "198.51.100.7"]


@pytest.fixture
def svc(isolated_env, monkeypatch):  # noqa: ANN001
    for k, v in FAKE_KEYS.items():
        monkeypatch.setenv(k, v)
    monkeypatch.setenv("STEALTHOPS_BUDGET_VIRUSTOTAL", "day=500")  # no per-minute waits in tests
    budget._reset_for_tests()
    s = StealthService(tor_engine=FakeTor(up=True), load_keystore=False)
    calls: list[tuple[str, str]] = []

    def fake_run_one(target, provider, passive_only=True):  # noqa: ANN001
        calls.append((target, provider))
        budget.record(provider)
        if provider == "virustotal":
            return {"source": "virustotal", "summary": f"VT 0/90 {target}", "asn": 64500, "as_owner": "Example Net",
                    "country": "NL", "resolutions": [{"host": f"shared.{TARGET_DOMAIN}", "last": "2026-11-01"}]}
        return {"source": provider, "summary": f"{provider} clean"}

    monkeypatch.setattr(s.manager, "run_one", fake_run_one)
    s.calls = calls  # type: ignore[attr-defined]
    return s


def _wait(s, out):  # noqa: ANN001
    import time
    for _ in range(100):
        if out["job"]["status"] == "done":
            return out
        time.sleep(0.05)
        out = s.bulk_status(out["job"]["id"])
    raise AssertionError("job never finished")


class TestBulk:
    def test_rows_networks_and_shared_entities(self, netjail, svc) -> None:  # noqa: ANN001
        out = _wait(svc, svc.bulk_lookup(IPS + ["192.0.2.10", " "], providers=["virustotal", "abuseipdb"]))
        assert out["tool"] == "bulk_lookup" and out["rows_total"] == 3
        assert [r["target"] for r in out["rows"]] == IPS
        row = out["rows"][0]
        assert row["verdicts"]["virustotal"].startswith("VT 0/90") and row["asn"] == "AS64500" and row["org"] == "Example Net"
        assert row["network"] == "192.0.2.0/24" and row["country"] == "NL"
        assert out["networks"] == [{"network": "192.0.2.0/24", "count": 2, "targets": IPS[:2]}]
        assert any("duplicate" in w for w in out["warnings"])
        assert len(svc.calls) == 6 and netjail.calls == []
        assert_no_secrets(json.dumps(out))

    def test_refuse_when_budget_short_runs_nothing(self, netjail, svc, monkeypatch) -> None:  # noqa: ANN001
        monkeypatch.setenv("STEALTHOPS_BUDGET_VIRUSTOTAL", "day=2")
        out = svc.bulk_lookup(IPS, providers="virustotal,abuseipdb")
        assert out["error"] == "budget_insufficient" and svc.calls == []
        assert out["plan"]["virustotal"] == {"targets": 3, "calls_needed": 3, "budget_left": 2, "fits": False}
        assert out["plan"]["abuseipdb"]["fits"] is True

    def test_trim_runs_within_budget(self, netjail, svc, monkeypatch) -> None:  # noqa: ANN001
        monkeypatch.setenv("STEALTHOPS_BUDGET_VIRUSTOTAL", "day=2")
        out = _wait(svc, svc.bulk_lookup(IPS, providers="virustotal,abuseipdb", on_budget="trim"))
        assert sum(1 for t, p in svc.calls if p == "virustotal") == 2 and out["trimmed"] == {"virustotal": 1}
        assert out["rows"][2]["trimmed"] == ["virustotal"] and "virustotal" not in out["rows"][2]["verdicts"]
        assert budget.usage("virustotal")["day"] == 2

    def test_cached_results_cost_no_budget(self, netjail, svc, monkeypatch) -> None:  # noqa: ANN001
        _wait(svc, svc.bulk_lookup(IPS, providers="virustotal"))
        monkeypatch.setenv("STEALTHOPS_BUDGET_VIRUSTOTAL", "day=3")  # all 3 used already
        out = _wait(svc, svc.bulk_lookup(IPS, providers="virustotal"))
        assert not out.get("error") and out["plan"]["virustotal"]["calls_needed"] == 0
        assert len(svc.calls) == 3 and all(r["from_cache"] for r in out["rows"])

    def test_paging_and_unknown_job(self, netjail, svc) -> None:  # noqa: ANN001
        out = _wait(svc, svc.bulk_lookup(IPS, providers="abuseipdb"))
        page = svc.bulk_status(out["job"]["id"], offset=2, limit=2)
        assert [r["target"] for r in page["rows"]] == [IPS[2]] and page["next_rows_offset"] is None and page["entities"] == []
        assert "unknown job" in svc.bulk_status("nope")["error"]

    def test_limits_and_inapplicable(self, netjail, svc) -> None:  # noqa: ANN001
        assert "at most" in svc.bulk_lookup([f"192.0.2.{i % 250}x{i}" for i in range(501)])["error"]
        assert svc.bulk_lookup([])["error"] == "no targets"
        assert "on_budget" in svc.bulk_lookup(IPS, on_budget="yolo")["error"]
        out = _wait(svc, svc.bulk_lookup([TARGET_DOMAIN], providers="abuseipdb"))
        assert "no selected provider" in out["rows"][0]["note"] and svc.calls == []
        assert any(s["provider"] == "abuseipdb" for s in out["skipped"])
