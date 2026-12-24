"""Readable provider errors (2026-12-23 review): HTTP bodies, network failures, used-up quotas."""
from __future__ import annotations

import pytest
import requests

from conftest import make_response
from helpers import FAKE_KEYS, TARGET_IP
from stealthops.enrichment.providers._shared import is_quota_error, request_error, short_http_error


@pytest.fixture
def keyed(monkeypatch, isolated_env):  # noqa: ANN001
    for name, value in FAKE_KEYS.items():
        monkeypatch.setenv(name, value)


class TestHttpErrors:
    def test_json_message_and_quota_hint(self) -> None:
        resp = make_response("https://api.example/v1/domain/x", 429,
                             {"message": "You've exceeded the usage limits for your account.", "endpoint": "/v1/x"})
        text = short_http_error(resp)
        assert text.startswith("http 429: You've exceeded the usage limits")
        assert "quota used up" in text and "endpoint" not in text

    def test_plain_rate_limit_is_not_a_quota(self) -> None:
        assert not is_quota_error("http 429: rate limit exceeded")
        assert "try again shortly" in short_http_error(make_response("https://a.example", 429, {"error": "slow down"}))
        assert is_quota_error("http 429: API limit exceeded")      # MXToolbox's daily allowance

    def test_html_page_gives_its_title(self) -> None:
        resp = make_response("https://a.example", 503, "<html><head><title>Temporarily Offline</title></head>"
                             + "x" * 5000 + "</html>", content_type="text/html")
        assert short_http_error(resp) == ("http 503: HTML error page (Temporarily Offline) "
                                          "(provider error or outage: try again later)")

    def test_key_rejected_and_plain_text(self) -> None:
        assert "key rejected" in short_http_error(make_response("https://a.example", 401, {"error": "bad key"}))
        assert short_http_error(make_response("https://a.example", 400, '{"error":"Invalid domain"}')) == \
            "http 400: Invalid domain"


class TestNetworkErrors:
    def test_timeout_and_connection_words(self) -> None:
        assert "timed out (no answer within 20 s" in request_error("otx", requests.ReadTimeout("x"), (6, 20))
        assert "could not connect" in request_error("shodan", requests.ConnectionError("x"))
        assert request_error("vt", ValueError("x")) == "vt: ValueError"


class TestQuotaNotRetried:
    def test_used_up_quota_is_not_retried_on_the_same_key(self, monkeypatch, keyed) -> None:  # noqa: ANN001
        from stealthops.enrichment import manager as mgr_mod
        monkeypatch.setattr(mgr_mod, "RATE_LIMIT_RETRY_DELAYS", (0.0, 0.0))
        calls = []

        class Adapter:
            @staticmethod
            def run(target, key):  # noqa: ANN001
                calls.append(1)
                return {"error": "http 429: You've exceeded the usage limits (quota used up: wait for it to reset)"}

        monkeypatch.setitem(mgr_mod._PROVIDER_ADAPTERS, "censys", Adapter)
        out = mgr_mod.EnrichmentManager()._run_provider("censys", TARGET_IP, "k")
        assert len(calls) == 1 and out.get("rate_limited") is True


class TestQuotaMemory:
    """A key that said "quota used up" is skipped until the quota can have reset (review item C)."""

    def _adapter(self, monkeypatch, answers):  # noqa: ANN001, ANN202
        from stealthops.enrichment import manager as mgr_mod
        monkeypatch.setattr(mgr_mod, "RATE_LIMIT_RETRY_DELAYS", (0.0,))
        calls: list[str] = []

        class Adapter:
            @staticmethod
            def run(target, key):  # noqa: ANN001
                calls.append(key)
                return answers(key)
        monkeypatch.setitem(mgr_mod._PROVIDER_ADAPTERS, "securitytrails", Adapter)
        return mgr_mod, calls

    def test_used_up_key_is_skipped_next_time(self, monkeypatch, isolated_env) -> None:  # noqa: ANN001
        monkeypatch.setenv("SECURITYTRAILS_API_KEY", "key-one")
        quota = "http 429: You've exceeded the usage limits for your account. (quota used up: wait for it to reset)"
        mgr_mod, calls = self._adapter(monkeypatch, lambda key: {"error": quota})
        first = mgr_mod.EnrichmentManager()._run_one("evil-target.example", "securitytrails")
        assert "quota used up" in first["error"] and calls == ["key-one"]
        second = mgr_mod.EnrichmentManager()._run_one("evil-target.example", "securitytrails")
        assert second["error"].startswith("quota_used_up:") and "not asked again until" in second["error"]
        assert calls == ["key-one"]                      # nothing sent the second time

    def test_other_key_still_used_and_rate_limits_not_remembered(self, monkeypatch, isolated_env) -> None:  # noqa: ANN001
        monkeypatch.setenv("SECURITYTRAILS_API_KEY", "key-one,key-two")
        quota = "http 429: monthly quota exceeded (quota used up: wait for it to reset)"
        mgr_mod, calls = self._adapter(monkeypatch, lambda key: {"error": quota} if key == "key-one" else {"ok": 1})
        assert mgr_mod.EnrichmentManager()._run_one("evil-target.example", "securitytrails").get("ok") == 1
        assert mgr_mod.EnrichmentManager()._run_one("evil-target.example", "securitytrails").get("ok") == 1
        assert calls == ["key-one", "key-two", "key-two"]
        mgr = mgr_mod.EnrichmentManager()
        mgr._note_quota("securitytrails", "key-three", "http 429: rate limit exceeded (try again shortly)")
        assert mgr._quota_blocked("securitytrails", "key-three") is None


class TestReviewFindings:
    """/code-review findings on the quota memory (2026-12-24)."""

    def test_bare_quota_exceeded_is_a_rate_limit(self, monkeypatch, isolated_env) -> None:  # noqa: ANN001
        # VirusTotal answers its per-MINUTE limit with the same 429 "Quota exceeded" as its daily one
        from stealthops.enrichment import manager as mgr_mod
        monkeypatch.setenv("VIRUSTOTAL_API_KEY", "vt-key")
        monkeypatch.setattr(mgr_mod, "RATE_LIMIT_RETRY_DELAYS", (0.0, 0.0))
        calls: list[str] = []

        class Adapter:
            @staticmethod
            def run(target, key):  # noqa: ANN001
                calls.append(key)
                return {"error": "http 429: Quota exceeded (rate limited: try again shortly)"} if len(calls) < 2 \
                    else {"ok": 1}
        monkeypatch.setitem(mgr_mod._PROVIDER_ADAPTERS, "virustotal", Adapter)
        monkeypatch.setattr(mgr_mod.EnrichmentManager, "ordered_keys", lambda self, p: ["vt-key"])
        mgr = mgr_mod.EnrichmentManager()
        assert mgr._run_one("evil-target.example", "virustotal").get("ok") == 1   # retried, not given up
        assert mgr._quota_blocked("virustotal", "vt-key") is None
        assert not is_quota_error("http 429: Quota exceeded")

    def test_multi_provider_run_records_calls_sent(self, monkeypatch, isolated_env) -> None:  # noqa: ANN001
        from stealthops import budget
        from stealthops.enrichment import manager as mgr_mod
        recorded: list[tuple[str, int]] = []
        monkeypatch.setattr(budget, "record", lambda provider, n=1: recorded.append((provider, n)))
        monkeypatch.setenv("SECURITYTRAILS_API_KEY", "key-one")
        mgr = mgr_mod.EnrichmentManager()
        mgr._note_quota("securitytrails", "key-one", "http 429: You've exceeded the usage limits for your account.")
        out = mgr.run("evil-target.example", "securitytrails")
        assert "quota_used_up" in str(out)
        assert ("securitytrails", 1) not in recorded      # nothing was sent: nothing charged
