"""MCP result shaping: list caps, paging, summaries, shrink to fit."""

from __future__ import annotations

import json

import pytest

from conftest import make_response
from helpers import FAKE_KEYS, TARGET_DOMAIN, TARGET_IP
from stealthops import entities as ent, service as service_mod
from stealthops.service import _shrink_to_fit


@pytest.fixture
def keyed(monkeypatch, isolated_env):  # noqa: ANN001
    for name, value in FAKE_KEYS.items():
        monkeypatch.setenv(name, value)


def _many_domains_responder(n: int = 120):
    domains = [f"site{i}.example.org" for i in range(n)]
    return lambda m, url, kw: make_response(url, 200, {"response": {"domains": [{"name": d} for d in domains]}})


class TestOutputShape:
    def test_later_pages_return_entities_only(self, netjail, svc, keyed) -> None:  # noqa: ANN001
        netjail.responder = _many_domains_responder()
        first = svc.lookup(TARGET_IP, ["viewdns"], limit=50)
        assert first["results"] and first["next_offset"] == 50
        calls_after_first = len(netjail.calls)
        second = svc.lookup(TARGET_IP, ["viewdns"], limit=50, offset=50)
        assert second["results"] == {} and second["results_omitted"]
        assert len(second["entities"]) == 50
        assert len(netjail.calls) == calls_after_first, "page 2 must come from cache"
        last = svc.lookup(TARGET_IP, ["viewdns"], limit=50, offset=100)
        assert last["next_offset"] is None

    def test_provider_lists_capped_entities_complete(self, netjail, svc, keyed) -> None:  # noqa: ANN001
        netjail.responder = _many_domains_responder()
        out = svc.lookup(TARGET_IP, ["viewdns"], limit=500)
        data = out["results"]["viewdns"]["data"]
        assert all(len(v) <= service_mod.RESULT_LIST_CAP for v in data.values() if isinstance(v, list))
        assert out["entity_count"] >= 120 and len(out["entities"]) == out["entity_count"]

    def test_summary_mode(self, netjail, svc, keyed) -> None:  # noqa: ANN001
        netjail.responder = _many_domains_responder()
        out = svc.lookup(TARGET_IP, ["viewdns"], summary=True)
        data = out["results"]["viewdns"]["data"]
        assert out["summary"] is True
        assert not any(isinstance(v, list) for v in data.values())
        assert any(k.endswith("_count") for k in data)

    def test_unconfigured_providers_listed_as_skipped(self, netjail, svc, monkeypatch) -> None:  # noqa: ANN001
        monkeypatch.setenv("VIRUSTOTAL_API_KEY", FAKE_KEYS["VIRUSTOTAL_API_KEY"])
        svc.manager.reload_keys()
        out = svc.lookup(TARGET_DOMAIN)
        skipped = {s["provider"]: s["reason"] for s in out["skipped"]}
        assert skipped.get("otx") == "missing_api_key"
        assert skipped.get("abuseipdb", "").startswith("unsupported_target_type")
        assert "otx" not in out["results"] and "virustotal" in out["results"]
        assert "validin" not in skipped  # on-demand providers aren't "missing"

    def test_partial_errors_become_warnings(self, monkeypatch, svc, keyed) -> None:  # noqa: ANN001
        monkeypatch.setattr(svc.manager, "run_one", lambda target, provider, passive_only=False:
                            {"ok_part": 1, "reverseip_error": "http 500: upstream"})
        out = svc.lookup(TARGET_IP, ["viewdns"])
        entry = out["results"]["viewdns"]
        assert entry["ok"] is True and entry["partial_errors"] == {"reverseip_error": "http 500: upstream"}
        assert any("reverseip_error" in w for w in out["warnings"])

    def test_soa_and_hinfo_collapsed(self) -> None:
        payload = {"rrsets": [{"rrtype": "A", "rdata": ["1.2.3.4"]}, {"rrtype": "SOA", "rdata": ["x"]},
                              {"rrtype": "SOA", "rdata": ["y"]}, {"rrtype": "HINFO", "rdata": ["RFC8482"]}]}
        out, dropped = service_mod._collapse_low_value_rrsets(payload)
        assert [r["rrtype"] for r in out["rrsets"]] == ["A"] and dropped == {"SOA": 2, "HINFO": 1}

    def test_entities_merged_per_source(self) -> None:
        merged = ent.dedupe([
            {"type": "ip", "value": "1.2.3.4", "source": "dnsdb", "relation": "a A", "first_seen": "2024-03-01"},
            {"type": "ip", "value": "1.2.3.4", "source": "dnsdb", "relation": "b A", "first_seen": "2024-01-01",
             "last_seen": "2024-12-01"},
            {"type": "ip", "value": "1.2.3.4", "source": "urlscan", "relation": "page IP"},
        ])
        assert len(merged) == 2
        dnsdb = next(e for e in merged if e["source"] == "dnsdb")
        assert dnsdb["relations"] == ["a A", "b A"] and dnsdb["relation"] == "a A"
        assert dnsdb["first_seen"] == "2024-01-01" and dnsdb["last_seen"] == "2024-12-01"


class TestShrink:
    def test_big_results_shrink_and_page(self) -> None:
        out = {"tool": "x", "results": {}, "entities": [{"value": f"h{i}.example", "relation": "r" * 400}
                                                         for i in range(200)],
               "entity_count": 200, "warnings": [], "truncated_fields": {}, "next_offset": None,
               "hits": [{"page": "p" * 3000} for _ in range(40)]}
        small = _shrink_to_fit(out, 0)
        size = len(json.dumps(small))
        assert size < 45_000 and len(small["hits"]) == 10 and small["truncated"] is True
        assert small["next_offset"] == len(small["entities"]) and "shrunk" in small["warnings"][-1]

    def test_small_results_untouched(self) -> None:
        out = {"tool": "x", "entities": [], "warnings": []}
        assert _shrink_to_fit(dict(out), 0) == out
