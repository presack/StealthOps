"""vt_search: VirusTotal Intelligence search (all answers synthetic)."""
from __future__ import annotations

import json

import pytest

from conftest import make_response
from stealthops import budget
from stealthops.enrichment.providers import virustotal
from stealthops.service import vt_search_tools as vs
from test_vt_quota import REAL_QUOTAS

KEY_A = "FAKEvtkeyAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA"
KEY_B = "FAKEvtkeyBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB"
SHA1 = "1" * 64
SHA2 = "2" * 64


def _quota(daily_used, daily_allowed, search_user=0, search_group=None, group_used=0):  # noqa: ANN001, ANN202
    block = {"user": {"used": 0, "allowed": search_user}}
    if search_group is not None:
        block["group"] = {"used": group_used, "allowed": search_group, "inherited_from": "example-group"}
    return {"data": {"api_requests_daily": {"user": {"used": daily_used, "allowed": daily_allowed}},
                     "api_requests_monthly": {"user": {"used": 0, "allowed": 10**8}},
                     "intelligence_searches_monthly": block}}


def _search_body(cursor=None, content=False):  # noqa: ANN001, ANN202
    meta = {"days_back": 365, "execution_time_s": 0.2}
    if not content:
        meta.update(total_hits=2, estimated_total_hits=True)
    if cursor:
        meta["cursor"] = cursor
    items = []
    for sha, mal in ((SHA1, 12), (SHA2, 0)):
        item = {"type": "file", "id": sha, "attributes": {
            "sha256": sha, "meaningful_name": f"client-{sha[0]}.exe", "names": [f"client-{sha[0]}.exe", "setup.exe"],
            "type_tag": "peexe", "size": 4096, "first_submission_date": 1764547200,
            "last_submission_date": 1765000000, "tags": ["signed"],
            "last_analysis_stats": {"malicious": mal, "suspicious": 0, "undetected": 60 - mal, "harmless": 0}}}
        if content:
            item["context_attributes"] = {"confidence": 1, "match_in_subfile": False, "snippet": "c25pcHBldA=="}
        items.append(item)
    return {"data": items, "meta": meta}


@pytest.fixture
def keyed(isolated_env, monkeypatch):  # noqa: ANN001
    monkeypatch.setattr(virustotal, "quotas", REAL_QUOTAS)
    monkeypatch.setenv("VIRUSTOTAL_API_KEY", f"{KEY_A},{KEY_B}")
    monkeypatch.setenv("STEALTHOPS_EVIDENCE_DIR", str(isolated_env or "") or "unused")
    budget._reset_for_tests()
    from conftest import FakeTor
    from stealthops.service import StealthService
    return StealthService(tor_engine=FakeTor(up=True), load_keystore=False)


def _serve(netjail, quotas, content=False, status=200):  # noqa: ANN001, ANN202
    sent = []

    def responder(m, url, kw):  # noqa: ANN001, ANN202
        key = kw.get("headers", {}).get("x-apikey")
        if "/overall_quotas" in url:
            return make_response(url, 200, quotas[key])
        from urllib.parse import parse_qs, urlparse
        params = {k: v[0] for k, v in parse_qs(urlparse(url).query).items()}
        params.update(kw.get("params") or {})
        sent.append((key, url, params))
        if status != 200:
            return make_response(url, status, {"error": {"code": "ForbiddenError", "message": "no access"}})
        cursor = params.get("cursor")
        return make_response(url, 200, _search_body(cursor=None if cursor else "NEXT", content=content))
    netjail.responder = responder
    return sent


class TestBuildQuery:
    def test_kinds(self):
        assert vs.build_query("screenconnect_thumbprint", "ABCDEF0123456789") == (
            'behaviour:"ScreenConnect Client (abcdef0123456789)"', None)
        assert vs.build_query("relay", "https://relay.example.com:8041/x")[0] == "behaviour_network:relay.example.com"
        assert vs.build_query("relay", "192.0.2.7")[0] == "behaviour_network:192.0.2.7"
        assert vs.build_query("relay", "[2001:db8::1]:443")[0] == "behaviour_network:2001:db8::1"
        assert vs.build_query("relay", "2001:db8::1")[0] == "behaviour_network:2001:db8::1"
        assert vs.build_query("content", 'h="x"\\y')[0] == 'content:"h=\\"x\\"\\\\y"'
        assert vs.build_query("imphash", "A" * 32)[0] == "imphash:" + "a" * 32
        assert vs.build_query("screenconnect_thumbprint", "xyz")[1]
        assert vs.build_query("nope", "x")[1].startswith("kind must be")

    def test_suggestions(self):
        out = vs.search_suggestions([{"tool": "screenconnect", "instance_thumbprint": "abcdef0123456789",
                                      "relay_host": "relay.example.com"},
                                     {"tool": "screenconnect", "instance_thumbprint": "abcdef0123456789"}])
        assert [(s["kind"], s["value"]) for s in out] == [("screenconnect_thumbprint", "abcdef0123456789"),
                                                          ("relay", "relay.example.com")]


class TestVtSearch:
    def test_group_quota_picks_key_and_pages(self, keyed, netjail, tmp_path, monkeypatch):  # noqa: ANN001
        monkeypatch.setenv("STEALTHOPS_EVIDENCE_DIR", str(tmp_path / "ev"))
        # A: no search access; B: user allowance 0 but the group has quota (the live shape)
        sent = _serve(netjail, {KEY_A: _quota(10, 3000), KEY_B: _quota(10, 10**8, 0, 1000, 40)})
        out = keyed.vt_search(kind="screenconnect_thumbprint", value="abcdef0123456789", save_evidence=True)
        assert out.get("error") is None
        assert [k for k, _, _ in sent] == [KEY_B]
        assert sent[0][2]["query"] == 'behaviour:"ScreenConnect Client (abcdef0123456789)"'
        data = out["results"]["virustotal"]["data"]
        assert data["total"] == 2 and data["returned"] == 2 and data["detected"] == 1
        assert data["items"][0]["detections"] == "12/60" and data["items"][0]["name"] == "client-1.exe"
        assert {e["value"] for e in out["entities"]} == {SHA1, SHA2}
        assert all(e["type"] == "hash" and "matches VirusTotal search" in e["relation"] for e in out["entities"])
        assert out["next_cursor"] == "NEXT"
        assert any("365 days" in w for w in out["warnings"]) and any("estimate" in w for w in out["warnings"])
        assert out["evidence"]["saved"] and json.loads(open(out["evidence"]["body_path"], "rb").read())["query"]
        assert budget.usage("virustotal_search")["month"] == 1
        assert budget.limits_for("virustotal_search")["month"] == 960   # ledger (0 before the call) + group left
        nxt = keyed.vt_search(kind="screenconnect_thumbprint", value="abcdef0123456789", cursor="NEXT")
        assert sent[-1][2]["cursor"] == "NEXT" and nxt["next_cursor"] is None
        again = keyed.vt_search(kind="screenconnect_thumbprint", value="abcdef0123456789")
        assert len(sent) == 2 and again["results"]["virustotal"]["cached_at"]        # cached

    def test_no_access_sends_nothing(self, keyed, netjail):  # noqa: ANN001
        sent = _serve(netjail, {KEY_A: _quota(10, 3000), KEY_B: _quota(10, 3000)})
        out = keyed.vt_search(query='content:"x"')
        assert out["error"] == "no_search_access" and not sent

    def test_access_but_no_requests_left(self, keyed, netjail):  # noqa: ANN001
        sent = _serve(netjail, {KEY_A: _quota(3000, 3000, 500), KEY_B: _quota(10, 3000)})
        assert keyed.vt_search(query='content:"x"')["error"] == "no_requests_left" and not sent

    def test_content_hits_and_errors(self, keyed, netjail):  # noqa: ANN001
        _serve(netjail, {KEY_A: _quota(10, 3000, 50), KEY_B: _quota(10, 3000)}, content=True)
        out = keyed.vt_search(kind="content", value="example-session-label")
        data = out["results"]["virustotal"]["data"]
        assert data["total"] is None and data["items"][0]["match"]["snippet"] == "c25pcHBldA=="
        assert any("no total" in w for w in out["warnings"])
        assert keyed.vt_search(query="x", order="bogus")["error"].startswith("order must be")
        assert keyed.vt_search()["error"].startswith("give query")

    def test_forbidden_is_not_cached(self, keyed, netjail):  # noqa: ANN001
        sent = _serve(netjail, {KEY_A: _quota(10, 3000, 50), KEY_B: _quota(10, 3000, 50)}, status=403)
        out = keyed.vt_search(query='behaviour:"x"')
        assert out["error"].startswith("no_search_access") and len(sent) == 2   # both keys tried
        keyed.vt_search(query='behaviour:"x"')
        assert len(sent) == 4

    def test_console(self):
        from stealthops.console_parse import next_page, parse_pivot_command
        assert parse_pivot_command(["vts", "relay", "relay.example.com"]) == (
            "vt_search", {"kind": "relay", "value": "relay.example.com"})
        assert parse_pivot_command(["vts", 'behaviour:"a', 'b"', "fs:2026-01-01+"]) == (
            "vt_search", {"query": 'behaviour:"a b" fs:2026-01-01+'})
        assert parse_pivot_command(["vts"]).startswith("usage")
        assert next_page({"method": "vt_search", "kwargs": {"query": "q"}, "result": {"next_cursor": "C"}}) == (
            "vt_search", {"query": "q", "cursor": "C"})
