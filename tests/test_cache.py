"""Result cache versioning."""

from __future__ import annotations

from helpers import TARGET_DOMAIN
from stealthops import cache


class TestCacheVersioning:
    def test_entry_from_older_build_not_served(self, isolated_env, monkeypatch) -> None:  # noqa: ANN001
        monkeypatch.setattr(cache, "_version_tag", lambda: "1.1.22+1")
        cache.put("acme.com.de", "mcp:rdap", {"domain": "com.de"})
        assert cache.get("acme.com.de", "mcp:rdap")
        monkeypatch.setattr(cache, "_version_tag", lambda: "1.1.26+1")
        assert cache.get("acme.com.de", "mcp:rdap") is None

    def test_validin_scope_survives_upgrades(self, isolated_env, monkeypatch) -> None:  # noqa: ANN001
        monkeypatch.setattr(cache, "_version_tag", lambda: "1.1.22+1")
        cache.put(TARGET_DOMAIN, "validin:api", {"records": 1})
        monkeypatch.setattr(cache, "_version_tag", lambda: "1.1.26+1")
        assert cache.get(TARGET_DOMAIN, "validin:api")

    def test_rdap_rejects_cached_parent_zone_and_fresh_bypasses(self, svc_keyed, monkeypatch) -> None:  # noqa: ANN001
        from stealthops.core_ops import StealthQueryEngine
        calls = []
        monkeypatch.setattr(StealthQueryEngine, "whois_lookup", lambda self, d, on_retry=None: (
            calls.append(d) or {"domain": "acme.com.de", "registrar": "Real Registrar", "whois_warning": "via RDAP"}))
        cache.put("acme.com.de", "mcp:rdap", {"domain": "com.de", "registrar": "DENIC parent"})
        out = svc_keyed.rdap_domain("acme.com.de")
        assert out["results"]["rdap"]["data"]["registrar"] == "Real Registrar" and len(calls) == 1
        svc_keyed.rdap_domain("acme.com.de")
        assert len(calls) == 1  # now cached
        svc_keyed.rdap_domain("acme.com.de", fresh=True)
        assert len(calls) == 2

    def test_provider_parent_zone_warning(self, svc_keyed, monkeypatch) -> None:  # noqa: ANN001
        monkeypatch.setattr(svc_keyed.manager, "run_one", lambda t, p, passive_only=False:
                            {"domain_name": "com.de", "subdomains": ["a.acme.com.de"]})
        out = svc_keyed.lookup("acme.com.de", ["viewdns"])
        assert "parent zone" in out["results"]["viewdns"]["registration_scope_warning"]
        assert any("parent zone" in w for w in out["warnings"])
