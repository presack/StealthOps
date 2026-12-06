"""Tranco popularity: provider and core lookup routing/cache."""

from __future__ import annotations

import pytest

from conftest import FakeTor, make_response
from helpers import TARGET_DOMAIN, TARGET_IP


def _fake_provider(svc_keyed, monkeypatch, payload):  # noqa: ANN001
    monkeypatch.setattr(svc_keyed.manager, "run_one", lambda t, p, passive_only=True: dict(payload))


class TestTranco:
    def test_rank_and_popular_warning(self, netjail, svc_keyed, monkeypatch) -> None:  # noqa: ANN001
        from stealthops.enrichment.providers import tranco
        monkeypatch.setattr(tranco, "rank", tranco.REAL_RANK)
        netjail.responder = lambda m, url, kw: make_response(url, 200, {"ranks": [
            {"date": "2026-12-05", "rank": 900}, {"date": "2026-12-04", "rank": 850}]}) \
            if "tranco-list.eu" in url else make_response(url, 404, {})
        _fake_provider(svc_keyed, monkeypatch, {"source": "virustotal"})
        out = svc_keyed.lookup(f"www.{TARGET_DOMAIN}", ["virustotal"])
        assert out["popularity"]["rank"] == 900 and out["popularity"]["best_rank_30d"] == 850
        assert f"/ranks/domain/{TARGET_DOMAIN}" in netjail.calls[0].url  # registrable domain
        assert any("popular domain" in w for w in out["warnings"])
        assert "popularity" not in svc_keyed.lookup(TARGET_IP, ["virustotal"])

    def test_unranked(self, netjail, monkeypatch) -> None:  # noqa: ANN001
        from stealthops.enrichment.providers import tranco
        netjail.responder = lambda m, url, kw: make_response(url, 200, {"ranks": []})
        assert tranco.REAL_RANK(TARGET_DOMAIN) == {"source": "tranco", "domain": TARGET_DOMAIN, "ranked": False}


class TestCorePopularity:
    def test_rank_cached_and_routed(self, isolated_env, monkeypatch) -> None:  # noqa: ANN001
        from stealthops.core_ops import QueryConfig, StealthQueryEngine
        from stealthops.enrichment.providers import tranco
        calls: list = []
        monkeypatch.setattr(tranco, "rank", lambda domain, proxies=None: calls.append((domain, proxies)) or
                            {"source": "tranco", "domain": domain, "ranked": True, "rank": 5000,
                             "best_rank_30d": 4000, "days_ranked_30d": 30})
        strict = StealthQueryEngine(FakeTor(up=True), QueryConfig(route_mode="strict"))
        assert strict.popularity_lookup("a.b.evil-target.example")["rank"] == 5000
        assert calls[0][0] == "evil-target.example" and calls[0][1]  # registrable domain, via Tor
        public = StealthQueryEngine(FakeTor(up=False), QueryConfig(route_mode="public"))
        assert public.popularity_lookup("evil-target.example")["rank"] == 5000 and len(calls) == 1  # cached

    def test_blocked_tor_never_falls_back(self, isolated_env, monkeypatch) -> None:  # noqa: ANN001
        from stealthops.core_ops import QueryConfig, StealthQueryEngine
        from stealthops.enrichment.providers import tranco
        monkeypatch.setattr(tranco, "rank", lambda domain, proxies=None: pytest.fail("must not be called"))
        eng = StealthQueryEngine(FakeTor(up=False), QueryConfig(route_mode="strict", block_non_tor=True))
        assert "error" in eng.popularity_lookup("evil-target.example")
