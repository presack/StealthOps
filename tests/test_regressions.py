"""Small regressions from research-instance retests."""

from __future__ import annotations

import csv
import os
import time

import pytest

from conftest import make_response
from helpers import TARGET_DOMAIN
from stealthops import cache, cases, evidence, noise
from stealthops.service import _platform_registrable


class TestLooseEnds:
    def test_tor_preview_is_cached(self) -> None:
        from stealthops.tor_engine import TorEngine
        eng = TorEngine.__new__(TorEngine)
        calls = []

        class Up:
            def preview_update_source(self):  # noqa: ANN201
                calls.append(1)
                return {"version": "15.0", "download_url": "https://dist.torproject.org/x.tar.gz"}
        eng.updater = Up()
        assert "15.0" in eng.preview_update_source() and "15.0" in eng.preview_update_source()
        assert len(calls) == 1
        eng.preview_update_source(refresh=True)
        assert len(calls) == 2

    def test_ripestat_before_port43(self, netjail, monkeypatch) -> None:  # noqa: ANN001
        from stealthops.core_ops import QueryConfig, StealthQueryEngine
        eng = StealthQueryEngine(QueryConfig(route_mode="public"))
        monkeypatch.setattr(eng, "_ip_whois_fallback", lambda ip: pytest.fail("port-43 used"))
        monkeypatch.setattr(eng, "asn_rdap_lookup", lambda asn: {"org_name": "Example Net"})

        def responder(m, url, kw):  # noqa: ANN001
            if "stat.ripe.net" in url:
                return make_response(url, 200, {"data": {"asns": ["64500"], "prefix": "198.51.100.0/24"}})
            return make_response(url, 200, {"handle": "NET-1", "name": "EXAMPLE-NET"})
        netjail.responder = responder
        out = eng.network_whois_lookup({}, ip_override="149.112.112.112")
        assert out["asn"] == "64500" and out["routed_prefix"] == "198.51.100.0/24" and out["asn_org"] == "Example Net"


class TestSmallFixes:
    def test_known_noise_reload_on_change(self, isolated_env, monkeypatch, tmp_path) -> None:  # noqa: ANN001
        path = tmp_path / "noise.txt"
        path.write_text("domain first.example  # a\n", encoding="utf-8")
        monkeypatch.setenv("STEALTHOPS_KNOWN_NOISE", str(path))
        assert noise.known_noise_reason("x.first.example")
        path.write_text("second.example\n", encoding="utf-8")  # bare name = domain entry
        os.utime(path, (time.time() + 5, time.time() + 5))
        assert noise.known_noise_reason("x.second.example") and not noise.known_noise_reason("x.first.example")

    def test_tranco_window(self, netjail, monkeypatch) -> None:  # noqa: ANN001
        from stealthops.enrichment.providers import tranco
        ranks = [{"date": f"2026-{m:02d}-{d:02d}", "rank": 1000 + d} for m in (10, 11) for d in range(1, 29)]
        netjail.responder = lambda m, url, kw: make_response(url, 200, {"ranks": ranks})
        got = tranco.REAL_RANK("rank-test.example")
        assert got["days_ranked_30d"] <= 30 and got["date"] == "2026-11-28"

    def test_export_defangs_text_no_bom_utc(self, netjail, svc_keyed, tmp_path) -> None:  # noqa: ANN001
        svc_keyed.case_open("Op Synthetic")
        svc_keyed.case_add([f"drop.{TARGET_DOMAIN}"], tier="detect", note=f"seen on https://{TARGET_DOMAIN}/x via 192.0.2.5")
        out = svc_keyed.export("Op Synthetic", format="csv", defang=True)
        path = out["export"]["path"]
        raw = open(path, "rb").read()
        assert not raw.startswith(b"\xef\xbb\xbf") and path.endswith("Z.csv")
        text = raw.decode()
        assert f"https://{TARGET_DOMAIN}" not in text and "192.0.2.5" not in text and "192[.]0[.]2[.]5" in text

    def test_local_route_and_registry_flag(self, netjail, svc_keyed) -> None:  # noqa: ANN001
        out = svc_keyed.case_list()
        assert "evidence" in out["route"]["network"] and "cases" in out["route"]["network"]
        assert "registry_via_tor" in out["route"]

    def test_platform_registrable(self) -> None:
        assert _platform_registrable("a.cust.edgeone.dev") == "cust.edgeone.dev"
        assert _platform_registrable("cust.pages.dev") == "cust.pages.dev"
        assert _platform_registrable(f"www.{TARGET_DOMAIN}") is None

    def test_cache_put_reports_failure(self, isolated_env, monkeypatch) -> None:  # noqa: ANN001
        assert cache.put("k", "scope", {"a": 1}) is True
        monkeypatch.setattr(cache, "_open", lambda: (_ for _ in ()).throw(OSError("disk full")))
        assert cache.put("k", "scope", {"a": 1}) is False and "disk full" in cache.last_error


class TestQuietWhois:
    def test_port43_calls_are_quiet(self, netjail, monkeypatch) -> None:  # noqa: ANN001
        """python-whois logs socket errors (TLDs with no port-43 server, e.g. .dev) at ERROR level,
        which printed over the console spinner even when RDAP had already answered."""
        from stealthops import core_ops
        from stealthops.core_ops import QueryConfig, StealthQueryEngine
        seen: list[dict] = []
        monkeypatch.setattr(core_ops.whois, "whois", lambda q, **kw: seen.append(kw) or {})
        eng = StealthQueryEngine(QueryConfig(route_mode="public"))
        eng._whois_lookup_port43(TARGET_DOMAIN, {"domain": TARGET_DOMAIN}, None)
        eng._ip_whois_fallback("192.0.2.10")
        assert len(seen) == 2 and all(kw.get("quiet") is True for kw in seen)
