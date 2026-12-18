"""Enrichment manager: provider fixes, rate safety (concurrency, 429 retry), partial providers."""

from __future__ import annotations

import threading
import time

import pytest

from conftest import make_response
from helpers import FAKE_KEYS, TARGET_DOMAIN, TARGET_IP
from stealthops import noise


@pytest.fixture
def keyed(monkeypatch, isolated_env):  # noqa: ANN001
    for name, value in FAKE_KEYS.items():
        monkeypatch.setenv(name, value)


class TestProviders:
    def test_greynoise_404_is_a_negative_result(self, netjail) -> None:  # noqa: ANN001
        from stealthops.enrichment.providers import greynoise
        netjail.responder = lambda m, url, kw: make_response(url, 404, {"ip": TARGET_IP, "noise": False, "riot": False,
                                                                        "message": "IP not observed scanning the internet or contained in RIOT data set."})
        out = greynoise.run(TARGET_IP, "k")
        assert "error" not in out
        assert out["noise"] is False and out["riot"] is False and out["observed"] is False

    def test_greynoise_other_errors_still_errors(self, netjail) -> None:  # noqa: ANN001
        from stealthops.enrichment.providers import greynoise
        netjail.responder = lambda m, url, kw: make_response(url, 401, {"message": "bad key"})
        assert "error" in greynoise.run(TARGET_IP, "k")

    def test_viewdns_spam_uses_ip_param_and_skips_domains(self, netjail) -> None:  # noqa: ANN001
        from stealthops.enrichment.providers import viewdns
        netjail.responder = lambda m, url, kw: make_response(url, 200, {"response": {}})
        viewdns.run(TARGET_IP, "k")
        spam = [c.url for c in netjail.calls if "/spamdblookup/" in c.url]
        assert spam and all(f"ip={TARGET_IP}" in u and "host=" not in u for u in spam)
        netjail.calls.clear()
        viewdns.run(TARGET_DOMAIN, "k")
        assert not [c for c in netjail.calls if "/spamdblookup/" in c.url]

    def test_spur_organization_relabelled(self, netjail) -> None:  # noqa: ANN001
        from stealthops.enrichment.providers import spur
        netjail.responder = lambda m, url, kw: make_response(url, 200, {"ip": TARGET_IP, "organization": "Jane Customer",
                                                                        "as": {"number": 1, "organization": "Hoster"}})
        out = spur.run(TARGET_IP, "k")
        assert out["whois_organization"] == "Jane Customer" and "organization" not in out
        assert out["as_organization"] == "Hoster"


class TestRateSafety:
    def test_429_retried_then_succeeds(self, monkeypatch, keyed) -> None:  # noqa: ANN001
        from stealthops.enrichment import manager as mgr_mod
        monkeypatch.setattr(mgr_mod, "RATE_LIMIT_RETRY_DELAYS", (0.0, 0.0))
        calls = []

        class Adapter:
            @staticmethod
            def run(target, key):  # noqa: ANN001
                calls.append(1)
                return {"error": "http 429: too many concurrent requests"} if len(calls) < 2 else {"ok": 1}

        monkeypatch.setitem(mgr_mod._PROVIDER_ADAPTERS, "censys", Adapter)
        out = mgr_mod.EnrichmentManager()._run_provider("censys", TARGET_IP, "k")
        assert out == {"ok": 1} and len(calls) == 2

    def test_429_gives_up_marked_rate_limited(self, monkeypatch, keyed) -> None:  # noqa: ANN001
        from stealthops.enrichment import manager as mgr_mod
        monkeypatch.setattr(mgr_mod, "RATE_LIMIT_RETRY_DELAYS", (0.0,))

        class Adapter:
            @staticmethod
            def run(target, key):  # noqa: ANN001
                return {"error": "http 429: rate limit exceeded"}

        monkeypatch.setitem(mgr_mod._PROVIDER_ADAPTERS, "censys", Adapter)
        out = mgr_mod.EnrichmentManager()._run_provider("censys", TARGET_IP, "k")
        assert out.get("rate_limited") is True

    def test_non_429_errors_not_retried(self, monkeypatch, keyed) -> None:  # noqa: ANN001
        from stealthops.enrichment import manager as mgr_mod
        calls = []

        class Adapter:
            @staticmethod
            def run(target, key):  # noqa: ANN001
                calls.append(1)
                return {"error": "http 401: unauthorized"}

        monkeypatch.setitem(mgr_mod._PROVIDER_ADAPTERS, "censys", Adapter)
        mgr_mod.EnrichmentManager()._run_provider("censys", TARGET_IP, "k")
        assert len(calls) == 1

    def test_censys_concurrency_is_capped(self, monkeypatch, keyed) -> None:  # noqa: ANN001
        from stealthops.enrichment import manager as mgr_mod
        active, peak, lock = [0], [0], threading.Lock()

        class Adapter:
            @staticmethod
            def run(target, key):  # noqa: ANN001
                with lock:
                    active[0] += 1
                    peak[0] = max(peak[0], active[0])
                time.sleep(0.05)
                with lock:
                    active[0] -= 1
                return {"ok": 1}

        monkeypatch.setitem(mgr_mod._PROVIDER_ADAPTERS, "censys", Adapter)
        manager = mgr_mod.EnrichmentManager()
        threads = [threading.Thread(target=manager._run_provider, args=("censys", TARGET_IP, "k")) for _ in range(8)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        assert 1 < peak[0] <= mgr_mod.PROVIDER_CONCURRENCY["censys"] == 3


class TestPartialProviders:
    def test_viewdns_whois_timeout_keeps_other_data(self, netjail) -> None:  # noqa: ANN001
        from stealthops.enrichment.providers import viewdns

        def responder(m, url, kw):  # noqa: ANN001
            if "/whois/v2/" in url:
                return make_response(url, 504, "gateway timeout", content_type="text/plain")
            if "/reverseip/" in url:
                return make_response(url, 200, {"response": {"domains": [{"name": "cohost.example"}]}})
            return make_response(url, 200, {"response": {}})
        netjail.responder = responder
        out = viewdns.run(TARGET_DOMAIN, "k")
        assert "error" not in out and out["partial_whois_error"]
        assert out["reverseip_domains"] == [{"domain": "cohost.example"}]

    def test_viewdns_error_when_nothing_worked(self, netjail) -> None:  # noqa: ANN001
        from stealthops.enrichment.providers import viewdns
        netjail.responder = lambda m, url, kw: make_response(url, 500, "down", content_type="text/plain")
        assert "error" in viewdns.run(TARGET_DOMAIN, "k")

    def test_service_treats_error_with_data_as_partial(self, svc_keyed, monkeypatch) -> None:  # noqa: ANN001
        monkeypatch.setattr(svc_keyed.manager, "run_one", lambda t, p, passive_only=False:
                            {"error": "whois/v2: read timeout", "reverseip_domains": ["cohost.example"]})
        out = svc_keyed.lookup(TARGET_DOMAIN, ["viewdns"])
        entry = out["results"]["viewdns"]
        assert entry["ok"] and entry["partial"] and entry["partial_errors"]["error"].startswith("whois/v2")
        assert ("domain", "cohost.example") in {(e["type"], e["value"]) for e in out["entities"]}


class TestParallelProviders:
    def test_providers_run_side_by_side_in_order(self, monkeypatch, keyed) -> None:  # noqa: ANN001
        from stealthops.enrichment import manager as mgr_mod
        from stealthops.enrichment.providers._shared import _PASSIVE_ONLY
        seen_passive: list[bool] = []

        def slow(name: str):  # noqa: ANN202
            class Adapter:
                @staticmethod
                def run(target, key=None):  # noqa: ANN001
                    seen_passive.append(_PASSIVE_ONLY.get())
                    time.sleep(0.2)
                    return {"provider": name}

                @staticmethod
                def summary(payload):  # noqa: ANN001
                    return name
            return Adapter
        for name in ("ripestat", "spamhaus"):
            monkeypatch.setitem(mgr_mod._PROVIDER_ADAPTERS, name, slow(name))
        monkeypatch.setenv("STEALTHOPS_BUDGETS", "off")
        start = time.monotonic()
        out = mgr_mod.EnrichmentManager().run("AS64500", "spamhaus,ripestat", passive_only=True)
        assert time.monotonic() - start < 0.38  # not 0.4 s in sequence
        assert list(out["providers"]) == ["spamhaus", "ripestat"]
        assert seen_passive == [True, True]  # the ContextVar reaches pool threads
