"""Bulk triage: MCP bulk jobs, triage rows, CLI --bulk."""

from __future__ import annotations

import argparse
import csv
import json

import pytest

from conftest import FakeTor, make_response
from helpers import _wait, assert_no_secrets, FAKE_KEYS, TARGET_DOMAIN, TARGET_IP
from stealthops import budget
from stealthops.service import StealthService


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


class TestBulkRows:
    def test_asn_normalized_geo_priority_and_errors(self, netjail, svc_keyed, monkeypatch) -> None:  # noqa: ANN001
        payloads = {
            "otx": {"source": "otx", "otx_asn": "ASNone ", "otx_country_code": "US"},
            "ipinfo": {"source": "ipinfo", "asn": "AS64500", "org": "Example Net", "country": "NL"},
            "virustotal": {"source": "virustotal", "asn": 64500, "country": "DE", "as_owner": "Example Net"},
            "greynoise": {"source": "greynoise", "error": "http 429: monthly limit"},
        }
        monkeypatch.setattr(svc_keyed.manager, "run_one", lambda t, p, passive_only=True: dict(payloads[p]))
        from helpers import _wait
        st = _wait(svc_keyed, svc_keyed.bulk_lookup([TARGET_IP, "198.51.100.9"], providers=list(payloads)))
        row = st["rows"][0]
        assert row["asn"] == "AS64500" and row["country"] == "NL" and row["country_source"] == "ipinfo"
        assert any(w.startswith("greynoise failed on 2 of 2") for w in st["warnings"])

    def test_otx_asnone_dropped(self, netjail) -> None:  # noqa: ANN001
        from stealthops.enrichment.providers import otx
        netjail.responder = lambda m, url, kw: make_response(url, 200, {
            "asn": "ASNone ", "country_code": "US", "pulse_info": {"count": 0, "pulses": []}})
        out = otx.run("198.51.100.9", "k")
        assert "otx_asn" in out and out["otx_asn"] is None


class TestCliBulk:
    def test_file_to_csv(self, netjail, keyed, monkeypatch, tmp_path, capsys) -> None:  # noqa: ANN001
        from stealthops import cli as main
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
        from stealthops import cli as main
        monkeypatch.setattr("sys.argv", ["stealthops", "--bulk", "no-such-file.txt"])
        args = main.parse_args()[1]
        assert main.run_bulk(args) == 1 and "cannot read" in capsys.readouterr().out


def test_ipv4_prefixes_from_ripestat() -> None:
    from stealthops.bulk import flatten_result
    row = flatten_result("AS64500", {"enrichment": {"providers": {"ripestat": {"ipv4_prefix_count": 7}}}})
    assert row["IPv4 Prefixes"] == "7"
