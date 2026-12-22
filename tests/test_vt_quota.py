"""VirusTotal key quotas: budget from the keys' own quota, most quota left first."""
from __future__ import annotations

import pytest

from conftest import make_response
from stealthops import budget
from stealthops.console_parse import vt_account_line
from stealthops.enrichment.manager import EnrichmentManager
from stealthops.enrichment.providers import virustotal

KEY_A = "a" * 64
KEY_B = "b" * 64
REAL_QUOTAS = virustotal.quotas  # bound at collection, before the autouse stub replaces it


def _quota_body(used: int, allowed: int, m_used: int = 10, m_allowed: int = 100_000_000) -> dict:
    return {"data": {"api_requests_daily": {"user": {"used": used, "allowed": allowed}},
                     "api_requests_monthly": {"user": {"used": m_used, "allowed": m_allowed}},
                     "api_requests_hourly": {"user": {"used": 0, "allowed": 600000}}}}


@pytest.fixture
def two_keys(isolated_env, monkeypatch):  # noqa: ANN001
    monkeypatch.setattr(virustotal, "quotas", REAL_QUOTAS)
    monkeypatch.setenv("VIRUSTOTAL_API_KEY", f"{KEY_A},{KEY_B}")
    budget._reset_for_tests()


def _serve(netjail, quotas: dict[str, dict]):  # noqa: ANN001
    def responder(m, url, kw):  # noqa: ANN001, ANN202
        key = kw.get("headers", {}).get("x-apikey")
        if "/overall_quotas" in url:
            return make_response(url, 200, quotas[key])
        if key == KEY_A and quotas[KEY_A]["data"]["api_requests_daily"]["user"]["used"] >= 3000:
            return make_response(url, 429, {"error": {"code": "QuotaExceededError"}})
        return make_response(url, 200, {"data": {"attributes": {"last_analysis_stats": {}}}})
    netjail.responder = responder


class TestVtQuota:
    def test_used_up_key_goes_last_and_budget_follows_quota(self, two_keys, netjail) -> None:  # noqa: ANN001
        _serve(netjail, {KEY_A: _quota_body(3000, 3000), KEY_B: _quota_body(1745, 100_000_000)})
        for _ in range(600):  # far past the old public default of 500/day
            budget.record("virustotal")
        manager = EnrichmentManager()
        assert manager.ordered_keys("virustotal") == [KEY_B, KEY_A]
        limits = budget.limits_for("virustotal")
        assert limits["day"] == 600 + (100_000_000 - 1745) and "minute" not in limits
        assert budget.check("virustotal").allowed
        out = manager.run_one("198.51.100.7", "virustotal")
        assert not out.get("error") and not out.get("key_fallback_used")
        vt_calls = [c for c in netjail.calls if "overall_quotas" not in c.url]
        assert len(vt_calls) == 1                         # no refused request on the used-up key
        manager.run_one("198.51.100.8", "virustotal")
        assert sum("overall_quotas" in c.url for c in netjail.calls) == 2   # quotas cached: read once per key

    def test_all_keys_used_up_blocks_locally(self, two_keys, netjail) -> None:  # noqa: ANN001
        _serve(netjail, {KEY_A: _quota_body(500, 500), KEY_B: _quota_body(500, 500)})
        manager = EnrichmentManager()
        manager.ordered_keys("virustotal")
        limits = budget.limits_for("virustotal")
        assert limits == {"day": 0, "month": 2 * (100_000_000 - 10), "minute": 8}  # public keys: 4/min each
        assert manager.run_one("198.51.100.7", "virustotal")["error"].startswith("budget_exhausted")

    def test_env_override_wins_and_unreadable_quota_keeps_limits(self, two_keys, netjail, monkeypatch) -> None:  # noqa: ANN001
        netjail.responder = lambda m, url, kw: make_response(url, 401, {"error": {"code": "WrongCredentialsError"}})
        manager = EnrichmentManager()
        assert manager.ordered_keys("virustotal") == [KEY_A, KEY_B]
        assert budget.limits_for("virustotal") == {"day": 500, "minute": 4}
        _serve(netjail, {KEY_A: _quota_body(0, 3000), KEY_B: _quota_body(0, 3000)})
        monkeypatch.setenv("STEALTHOPS_BUDGET_VIRUSTOTAL", "day=7")
        EnrichmentManager().ordered_keys("virustotal")
        assert budget.limits_for("virustotal") == {"day": 7}

    def test_service_keyed_call_uses_order(self, two_keys, netjail) -> None:  # noqa: ANN001
        from stealthops.service import StealthService
        _serve(netjail, {KEY_A: _quota_body(3000, 3000), KEY_B: _quota_body(5, 3000)})
        svc = StealthService()
        used = []
        svc._keyed_call("virustotal", lambda key: (used.append(key), {"ok": True})[1])
        assert used == [KEY_B]
        info = svc.list_providers()["results"]["providers"]["virustotal"]
        assert [a["daily_used"] for a in info["accounts"]] == [3000, 5]
        assert KEY_A not in str(info) and KEY_B not in str(info)

    def test_console_line(self) -> None:
        line = vt_account_line([{"index": 0, "daily_used": 3000, "daily_allowed": 3000},
                                {"index": 1, "daily_used": 12, "daily_allowed": 100_000_000},
                                {"index": 2, "error": "http 401: bad key"}])
        assert "key 0: 3000/3000 today (used up today)" in line and "key 1: 12/unlimited today" in line
        assert "key 2: http 401" in line


class TestGroupKeys:
    """B4 (v1.1.74): the account figure can lag the local ledger (cached reading); the budget takes the larger."""

    def test_group_key_counts_local_calls(self, isolated_env, netjail, monkeypatch) -> None:  # noqa: ANN001
        monkeypatch.setattr(virustotal, "quotas", REAL_QUOTAS)
        monkeypatch.setenv("VIRUSTOTAL_API_KEY", KEY_A)
        budget._reset_for_tests()
        body = _quota_body(0, 3000)
        body["data"]["api_requests_daily"]["group"] = {"used": 484, "allowed": 100_000_000}
        _serve(netjail, {KEY_A: body})
        for _ in range(244):
            budget.record("virustotal")
        manager = EnrichmentManager()
        manager.ordered_keys("virustotal")
        assert budget.limits_for("virustotal")["day"] == 3000          # 244 sent + 2,756 left, not 244 + 3,000
        account = manager.vt_accounts()[0]
        assert account["group_daily_used"] == 484 and account["group_daily_allowed"] == 100_000_000
        line = vt_account_line([account], 244)
        assert "(group 484 today)" in line and "244 sent from this machine today" in line
        assert account["read_at"].endswith("Z")

    def test_list_providers_labels_both_counts(self, svc_keyed, netjail, monkeypatch) -> None:  # noqa: ANN001
        monkeypatch.setattr(virustotal, "quotas", REAL_QUOTAS)
        monkeypatch.setenv("VIRUSTOTAL_API_KEY", KEY_A)
        svc_keyed.manager.reload_keys()
        budget._reset_for_tests()
        _serve(netjail, {KEY_A: _quota_body(3, 3000)})
        for _ in range(5):
            budget.record("virustotal")
        vt = svc_keyed.list_providers()["results"]["providers"]["virustotal"]
        assert vt["usage"]["used_local"]["day"] == 5 and vt["usage"]["used_account"]["day"] == 3
        assert "larger of the two" in vt["usage"]["note"]
