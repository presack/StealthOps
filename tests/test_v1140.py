"""v1.1.40: CT e-mail SANs are e-mail entities, not domains."""

from __future__ import annotations

import pytest

from conftest import make_response
from test_safety_phase1 import TARGET_DOMAIN


@pytest.fixture
def svc(isolated_env, tor_up):  # noqa: ANN001
    from service import StealthService
    return StealthService(tor_engine=tor_up, load_keystore=False)


def test_ct_email_sans(netjail, svc) -> None:  # noqa: ANN001
    rows = [{"id": 1, "issuer_name": "C=US, O=Example CA, CN=E1", "common_name": TARGET_DOMAIN,
             "name_value": f"{TARGET_DOMAIN}\nadmin@{TARGET_DOMAIN}", "not_before": "2026-09-01T00:00:00",
             "not_after": "2026-12-01T00:00:00"}]
    netjail.responder = lambda m, url, kw: make_response(url, 200, rows)
    ents = {e["value"]: e["type"] for e in svc.ct_search(TARGET_DOMAIN)["entities"]}
    assert ents.get(f"admin@{TARGET_DOMAIN}") == "email"
    assert ents.get(TARGET_DOMAIN) == "domain"


def test_consensus_without_scores_is_unknown() -> None:
    from formatter import build_enrichment_consensus
    lines = build_enrichment_consensus({"providers": {"ipinfo": {"city": "Sydney", "org": "AS13335 Cloudflare"}}})
    assert "Overall Risk: unknown" in lines


def test_generic_provider_summary_once() -> None:
    from formatter import format_enrichment_report
    text = format_enrichment_report({"enabled": True, "providers": {
        "ipinfo": {"summary": "ipinfo city=Sydney", "source": "ipinfo", "target_type": "ip", "city": "Sydney"}}})
    assert text.count("summary: ipinfo city=Sydney") == 1 and "- source:" not in text and "- city: Sydney" in text


def test_web_honours_mode(netjail, isolated_env, monkeypatch) -> None:  # noqa: ANN001
    import web_ui
    monkeypatch.setattr(web_ui.TorEngine, "warm_up_async", lambda self, **k: False)
    from test_v1139 import app_page
    assert "Privacy Shield: PUBLIC MODE" in app_page(web_ui.build_app(route_mode="public"))
    monkeypatch.setenv("TRAINING_MODE", "1")
    monkeypatch.setenv("TRAINING_AUTH_USER", "u")
    monkeypatch.setenv("TRAINING_AUTH_PASS", "p")
    assert web_ui.build_app(route_mode="strict")  # training stays public whatever is asked
