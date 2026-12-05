"""Phase 1 safety tests: key redaction, no-fallback routing, passive-only.

All network access is jailed (see conftest.NetJail); every test asserts on
the recorded attempts, never on live results.
"""

from __future__ import annotations

import contextlib
import io
import json

import pytest
import requests

from conftest import make_response
from core_ops import COLLECTOR_TRAFFIC_CLASSES, QueryConfig, StealthQueryEngine
from enrichment.manager import PROVIDER_SPECS, TRAFFIC_CLASSES, EnrichmentManager
from utils import REDACTED, redact, redact_obj, secret_values_from_env

TARGET_DOMAIN = "evil-target.example"
TARGET_IP = "149.112.112.112"  # ordinary public IP (TEST-NET ranges are short-circuited); never actually contacted

# Fake keys: long and distinctive so a substring hit can't be a coincidence.
FAKE_KEYS = {
    "SHODAN_API_KEY": "FAKESHODANkey0123456789abcdef",
    "VIEWDNS_API_KEY": "FAKEVIEWDNSkey0123456789abcd",
    "MXTOOLBOX_API_KEY": "FAKEMXTOOLBOXkey0123456789ab",
    "IPINFO_API_KEY": "FAKEIPINFOtoken0123456789abc",
    "VIRUSTOTAL_API_KEY": "FAKEVIRUSTOTALkey0123456789a",
    "ABUSEIPDB_API_KEY": "FAKEABUSEIPDBkey0123456789ab",
    "URLSCAN_API_KEY": "FAKEURLSCANkey0123456789abcd",
    "GREYNOISE_API_KEY": "FAKEGREYNOISEkey0123456789ab",
    "OTX_PLACEHOLDER": "unused",
    "ALIENVAULT_API_KEY": "FAKEALIENVAULTkey0123456789a",
    "SPUR_API_KEY": "FAKESPURkey0123456789abcdefg",
    "CENSYS_API_KEY": "FAKECENSYSkey0123456789abcde",
    "DNSDB_API_KEY": "FAKEDNSDBkey0123456789abcdef",
    "SECURITYTRAILS_API_KEY": "FAKESECTRAILSkey0123456789ab",
    "DNSDUMPSTER_API_KEY": "FAKEDNSDUMPSTERkey0123456789",
}
SECRET_VALUES = [v for k, v in FAKE_KEYS.items() if k != "OTX_PLACEHOLDER"]


def assert_no_secrets(blob: str) -> None:
    leaked = [v for v in SECRET_VALUES if v in blob]
    assert not leaked, f"API key(s) leaked into output: {leaked}"


@pytest.fixture
def fake_keys(monkeypatch: pytest.MonkeyPatch, isolated_env) -> None:  # noqa: ANN001
    for name, value in FAKE_KEYS.items():
        monkeypatch.setenv(name, value)


# ---------------------------------------------------------------------------
# Redaction
# ---------------------------------------------------------------------------

class TestRedactHelpers:
    def test_exact_values_replaced(self) -> None:
        text = "boom at https://api.shodan.io/x?key=FAKESHODANkey0123456789abcdef&q=1"
        out = redact(text, {"FAKESHODANkey0123456789abcdef"}, params=False)
        assert "FAKESHODANkey" not in out and REDACTED in out

    def test_url_params_masked_in_error_text(self) -> None:
        out = redact("GET https://h/p?apikey=unknownsecret123&x=1", set())
        assert "unknownsecret123" not in out and "x=1" in out

    def test_ioc_urls_left_intact_outside_error_fields(self) -> None:
        """Observed phishing URLs legitimately carry token=/key= params."""
        data = {"recent_scans": [{"url": "http://phish.example/login?token=victimtoken42"}]}
        assert redact_obj(data, set()) == data

    def test_error_fields_masked(self) -> None:
        data = {"error": "failed: http://h/?token=abcdef123456", "nested": {"key_errors": ["x?key=qwertyuiop"]}}
        out = json.dumps(redact_obj(data, set()))
        assert "abcdef123456" not in out and "qwertyuiop" not in out

    def test_short_values_ignored(self) -> None:
        assert redact("a b c", {"a"}) == "a b c"

    def test_env_secret_collection(self) -> None:
        env = {"SHODAN_API_KEY": "k1aaaaaa,k2bbbbbb", "PATH": "C:/x", "TRAINING_AUTH_PASS": "hunter2hunter2"}
        assert secret_values_from_env(env) == {"k1aaaaaa", "k2bbbbbb", "hunter2hunter2"}


KEYED_IN_URL = ("shodan", "viewdns", "mxtoolbox", "ipinfo")
ALL_KEYED = ("shodan", "viewdns", "mxtoolbox", "ipinfo", "virustotal", "abuseipdb", "urlscan",
             "greynoise", "otx", "spur", "censys", "dnsdb", "securitytrails", "dnsdumpster")


class TestManagerRedaction:
    """Providers fail in the ways that leak keys; output must stay clean."""

    def _run_all(self, target: str) -> str:
        manager = EnrichmentManager()
        selection = ",".join(p for p in ALL_KEYED if target_type_ok(p, target))
        result = manager.run(target, selection)
        return json.dumps(result)

    def test_connection_errors_with_keyed_urls(self, netjail, fake_keys) -> None:  # noqa: ANN001
        # requests embeds the full URL (incl. ?key=...) in connection errors.
        netjail.responder = lambda m, url, kw: requests.ConnectionError(f"Max retries exceeded with url: {url}")
        for target in (TARGET_IP, TARGET_DOMAIN):
            assert_no_secrets(self._run_all(target))
        assert any(c.kind == "http" for c in netjail.calls), "providers should have attempted calls"

    def test_http_error_bodies_echoing_key(self, netjail, fake_keys) -> None:  # noqa: ANN001
        def echo(method, url, kw):  # noqa: ANN001
            headers = " ".join(f"{k}={v}" for k, v in (kw.get("headers") or {}).items())
            return make_response(url, 401, f"invalid key in request {url} {headers}", "text/plain")
        netjail.responder = echo
        for target in (TARGET_IP, TARGET_DOMAIN):
            assert_no_secrets(self._run_all(target))

    def test_unexpected_exception_text(self, netjail, fake_keys) -> None:  # noqa: ANN001
        netjail.responder = lambda m, url, kw: RuntimeError(f"weird failure for {url} headers={kw.get('headers')}")
        for target in (TARGET_IP, TARGET_DOMAIN):
            assert_no_secrets(self._run_all(target))

    def test_run_one_path(self, netjail, fake_keys) -> None:  # noqa: ANN001
        netjail.responder = lambda m, url, kw: requests.ConnectionError(f"failed: {url}")
        manager = EnrichmentManager()
        for provider in KEYED_IN_URL:
            assert_no_secrets(json.dumps(manager.run_one(TARGET_IP, provider)))

    def test_cli_json_output(self, netjail, fake_keys) -> None:  # noqa: ANN001
        from runner import execute_enrichment_only

        netjail.responder = lambda m, url, kw: requests.ConnectionError(f"failed: {url}")
        import runner
        runner.internet_available = lambda timeout=1.0: True  # type: ignore[assignment]
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            execute_enrichment_only(EnrichmentManager(), TARGET_IP, ",".join(KEYED_IN_URL), True)
        assert_no_secrets(buf.getvalue())

    def test_key_overrides_redacted(self, netjail, isolated_env) -> None:  # noqa: ANN001
        """SERVER_MODE per-user keys (key_overrides) are redacted too."""
        netjail.responder = lambda m, url, kw: requests.ConnectionError(f"failed: {url}")
        manager = EnrichmentManager(key_overrides={"shodan": "PERUSERshodankey987654321"})
        out = json.dumps(manager.run_one(TARGET_IP, "shodan"))
        assert "PERUSERshodankey987654321" not in out


def target_type_ok(provider: str, target: str) -> bool:
    kind = "ip" if target[0].isdigit() else "domain"
    return kind in PROVIDER_SPECS[provider].target_types


# ---------------------------------------------------------------------------
# No fallback: Tor down + Block Non-Tor => nothing Tor-routed goes direct
# ---------------------------------------------------------------------------

def _engine(tor, mode: str, block: bool, passive: bool = False) -> StealthQueryEngine:  # noqa: ANN001
    return StealthQueryEngine(tor, QueryConfig(route_mode=mode, block_non_tor=block, passive_only=passive))


class TestNoFallback:
    def test_strict_blocked_sends_nothing_direct(self, netjail, tor_down, isolated_env) -> None:  # noqa: ANN001
        """Strict routes target, DNS, registry and Microsoft via Tor: with Tor
        down and fallback disallowed, not a single request may leave."""
        for target in (TARGET_DOMAIN, TARGET_IP):
            result = _engine(tor_down, "strict", block=True).run_all(target, include_headers=True)
            assert result["headers"].get("header_error"), result["headers"]
        assert netjail.calls == [], f"unexpected traffic: {netjail.calls}"

    def test_stealth_blocked_never_contacts_target(self, netjail, tor_down, isolated_env) -> None:  # noqa: ANN001
        result = _engine(tor_down, "stealth", block=True).run_all(TARGET_DOMAIN, include_headers=True)
        assert "Tor" in result["headers"].get("header_error", "")
        assert TARGET_DOMAIN not in netjail.hosts()
        assert TARGET_DOMAIN not in " ".join(c.url for c in netjail.calls if c.kind == "http" and "dns-query" not in c.url and "rdap" not in c.url and "microsoftonline" not in c.url)

    def test_stealth_fallback_allowed_is_flagged(self, netjail, tor_down, isolated_env) -> None:  # noqa: ANN001
        """Default (block off): the fallback still happens, but is never silent."""
        result = _engine(tor_down, "stealth", block=False).run_all(TARGET_DOMAIN, include_headers=True)
        headers = result["headers"]
        assert "non-tor fallback used" in str(headers.get("header_warning", "")) or headers.get("header_error")

    def test_tor_up_target_traffic_uses_proxy(self, netjail, tor_up, isolated_env) -> None:  # noqa: ANN001
        _engine(tor_up, "stealth", block=True).header_inspect(f"https://{TARGET_DOMAIN}/")
        target_calls = [c for c in netjail.calls if c.kind == "http" and c.host == TARGET_DOMAIN]
        assert target_calls and all(c.proxies and "socks5h" in c.proxies.get("https", "") for c in target_calls)

    def test_fallback_policy_single_point(self) -> None:
        engine = _engine(None, "strict", block=True)
        assert engine._fallback_allowed() is False
        engine.config.block_non_tor = False
        assert engine._fallback_allowed() is True


# ---------------------------------------------------------------------------
# Passive-only
# ---------------------------------------------------------------------------

DNS_HOSTS = {"cloudflare-dns.com", "dns.google", "1.1.1.1", "8.8.8.8"}


class TestPassiveOnly:
    @pytest.mark.parametrize("mode", ["public", "stealth", "strict"])
    def test_core_never_contacts_target_or_resolvers(self, netjail, tor_up, isolated_env, mode) -> None:  # noqa: ANN001
        for target in (TARGET_DOMAIN, f"https://{TARGET_DOMAIN}/login", TARGET_IP):
            result = _engine(tor_up, mode, block=False, passive=True).run_all(target, include_headers=True)
            assert result.get("passive_only") is True
            assert result["headers"].get("skipped") is True
        hosts = netjail.hosts()
        assert TARGET_DOMAIN not in hosts and TARGET_IP not in hosts, hosts
        assert not (hosts & DNS_HOSTS), f"live DNS attempted: {hosts & DNS_HOSTS}"
        # No UDP DNS either (dnspython sends via socket.sendto).
        assert not [c for c in netjail.calls if c.method == "sendto"]

    def test_passive_skips_ptr_lookup(self, netjail, tor_up, isolated_env) -> None:  # noqa: ANN001
        _engine(tor_up, "public", block=False, passive=True).run_all(TARGET_IP)
        assert not any("in-addr.arpa" in c.url for c in netjail.calls)

    def test_passive_still_runs_registry_lookups(self, netjail, tor_up, isolated_env) -> None:  # noqa: ANN001
        _engine(tor_up, "public", block=False, passive=True).run_all(TARGET_IP)
        assert any("rdap" in c.url for c in netjail.calls if c.kind == "http")

    def test_dns_choke_point_refuses(self, netjail, tor_up, isolated_env) -> None:  # noqa: ANN001
        from core_ops import PassiveOnlySkip

        engine = _engine(tor_up, "public", block=False, passive=True)
        with pytest.raises(PassiveOnlySkip):
            engine._dns(TARGET_DOMAIN, "A")
        assert engine.header_inspect(TARGET_DOMAIN).get("skipped") is True
        assert netjail.calls == []

    def test_enrichment_skips_resolver_class(self, netjail, fake_keys) -> None:  # noqa: ANN001
        result = EnrichmentManager().run(TARGET_DOMAIN, "mxtoolbox,viewdns", passive_only=True)
        assert {"provider": "mxtoolbox", "reason": "not_passive"} in result["skipped"]
        assert not any("mxtoolbox.com" in c.host for c in netjail.calls)
        assert not any("/dnsrecord/" in c.url or "/reversedns/" in c.url for c in netjail.calls)
        assert any("viewdns.info" in c.host for c in netjail.calls), "viewdns passive endpoints should still run"

    def test_viewdns_ip_skips_reverse_dns(self, netjail, fake_keys) -> None:  # noqa: ANN001
        EnrichmentManager().run(TARGET_IP, "viewdns", passive_only=True)
        assert not any("/reversedns/" in c.url for c in netjail.calls)

    def test_run_one_refuses_resolver_class(self, netjail, fake_keys) -> None:  # noqa: ANN001
        assert "not_passive" in EnrichmentManager().run_one(TARGET_DOMAIN, "mxtoolbox", passive_only=True)["error"]
        assert netjail.calls == []

    def test_urlscan_never_submits_when_passive(self, netjail, fake_keys, monkeypatch) -> None:  # noqa: ANN001
        monkeypatch.setenv("URLSCAN_SUBMIT_ON_MISS", "1")
        netjail.responder = lambda m, url, kw: make_response(url, 200, {"results": [], "total": 0})
        EnrichmentManager().run(f"https://{TARGET_DOMAIN}/x", "urlscan", passive_only=True)
        assert not [c for c in netjail.calls if c.method == "POST"]

    def test_urlscan_submit_unchanged_when_not_passive(self, netjail, fake_keys, monkeypatch) -> None:  # noqa: ANN001
        """Existing opt-in behaviour is preserved outside passive-only runs."""
        monkeypatch.setenv("URLSCAN_SUBMIT_ON_MISS", "1")
        netjail.responder = lambda m, url, kw: make_response(url, 200, {"results": [], "total": 0})
        EnrichmentManager().run(f"https://{TARGET_DOMAIN}/x", "urlscan")
        assert [c for c in netjail.calls if c.method == "POST"]


# ---------------------------------------------------------------------------
# Traffic-class tags
# ---------------------------------------------------------------------------

def test_every_provider_has_a_known_traffic_class() -> None:
    for name, spec in PROVIDER_SPECS.items():
        assert spec.traffic_class in TRAFFIC_CLASSES, name


def test_collector_classes_cover_core_sections() -> None:
    assert set(COLLECTOR_TRAFFIC_CLASSES.values()) <= set(TRAFFIC_CLASSES)
    assert COLLECTOR_TRAFFIC_CLASSES["headers"] == "active-target"
    assert COLLECTOR_TRAFFIC_CLASSES["dns"] == "resolver"


def test_provider_status_exposes_class_but_never_keys(fake_keys) -> None:  # noqa: ANN001
    manager = EnrichmentManager()
    status = manager.provider_status()
    assert status["mxtoolbox"]["traffic_class"] == "resolver"
    assert status["shodan"]["traffic_class"] == "passive-third-party"
    blob = json.dumps(status) + "\n".join(manager.format_provider_status_lines(use_color=False))
    assert_no_secrets(blob)
