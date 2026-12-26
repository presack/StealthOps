"""Research round 9 (after v1.1.80): Censys search keeps host details with fields=, history spans don't
inherit the old page, active_fetch origin check (Host header + SNI), VT sweep cap / unchanged-total
reporting, censys_history_bulk (short rows + co-change events).  Synthetic values only."""
from __future__ import annotations

import re

from conftest import make_response
from test_censys import ORG, _credits
from test_vt_sweep import SHA, _keyed
from stealthops.console_parse import parse_pivot_command
from stealthops.enrichment.providers import censys
from stealthops.service import active_tools, censys_bulk_tools as cb

HOST_HIT = {"host_v1": {"resource": {"ip": "192.0.2.10", "autonomous_system": {"asn": 64500, "name": "EXAMPLE-AS"},
                                     "location": {"country_code": "NL"}, "dns": {"names": ["panel.example.com"]},
                                     "services": [{"port": 443, "protocol": "HTTP", "transport_protocol": "tcp",
                                                   "cert": {"names": ["panel.example.com"]}}]}}}


class TestCensysFieldsKeepHostDetails:
    def test_hit_rows_complete_and_note(self, netjail, svc_keyed, monkeypatch) -> None:  # noqa: ANN001
        monkeypatch.setenv("CENSYS_ORGANIZATION_ID", ORG)
        sent: list[dict] = []

        def responder(method, url, kw):  # noqa: ANN001, ANN202
            if "/credits" in url:
                return _credits(url)
            sent.append(kw["json"])
            return make_response(url, 200, {"result": {"total_hits": 1, "hits": [HOST_HIT]}})
        netjail.responder = responder
        out = svc_keyed.censys_search('host.services.cert.names="panel.example.com"',
                                      fields=["host.services.cert.names"])
        assert "host.ip" in sent[-1]["fields"] and sent[-1]["fields"][-1] == "host.services.cert.names"
        row = out["results"]["censys"]["data"]["hits"][0]
        assert (row["ip"], row["asn"], row["country"], row["ports"]) == ("192.0.2.10", 64500, "NL", [443])
        assert row["link"].endswith("/hosts/192.0.2.10") and row["fields"]["host.services.cert.names"]
        assert any("matched_services" in w for w in out["warnings"])
        assert any(e["value"] == "192.0.2.10" for e in out["entities"])


def _event(when: str, kind: str, scan: dict) -> dict:
    return {"resource": {"event_time": when, kind: {"scan": {"port": 443, "transport_protocol": "tcp", **scan}}}}


PANEL = {"http": {"html_title": "Example Panel", "status_code": 200, "headers": {"Server": {"headers": ["nginx"]}},
                  "body": '<script src="/assets/index-abc.js"></script>'}}
DEFAULT_400 = {"http": {"html_title": "400 Bad Request", "status_code": 400, "body": "<h1>400</h1>"}}


class TestHistoryCarryRule:
    def test_http_span_does_not_inherit_old_page(self) -> None:
        events = [_event("2026-12-01T00:00:00Z", "endpoint_scanned", PANEL),
                  _event("2026-12-05T00:00:00Z", "endpoint_scanned", PANEL),
                  _event("2026-12-21T18:00:00Z", "endpoint_scanned", DEFAULT_400)]
        spans = censys.summarize_timeline(events)["ports"]["443/tcp"]
        assert spans[0]["title"] == "Example Panel" and spans[0].get("html_assets")
        assert spans[-1]["title"] == "400 Bad Request"
        assert "html_assets" not in spans[-1] and "server" not in spans[-1]

    def test_tls_change_still_carries_the_page(self) -> None:
        events = [_event("2026-12-01T00:00:00Z", "endpoint_scanned", dict(PANEL, tls={"fingerprint_sha256": "aa" * 32})),
                  _event("2026-12-02T00:00:00Z", "service_scanned", {"protocol": "HTTP",
                                                                     "tls": {"fingerprint_sha256": "bb" * 32}})]
        spans = censys.summarize_timeline(events)["ports"]["443/tcp"]
        assert spans[-1]["cert_sha256"] == "bb" * 32 and spans[-1]["title"] == "Example Panel"


class TestOriginCheck:
    def test_validation(self) -> None:
        assert active_tools._host_header_problem("https://192.0.2.10/", "panel.example.com", "panel.example.com") is None
        assert "IP-literal" in active_tools._host_header_problem("https://panel.example.com/", "panel.example.com", None)
        assert "host name" in active_tools._host_header_problem("https://192.0.2.10/", "bad name\r\nX: y", None)
        assert "https" in active_tools._host_header_problem("http://192.0.2.10/", None, "panel.example.com")

    def test_cert_covers(self) -> None:
        cert = {"san": ["*.example.com", "example.com"], "subject": "CN=example.com"}
        assert active_tools.cert_covers(cert, "panel.example.com") is True
        assert active_tools.cert_covers(cert, "a.b.example.com") is False
        assert active_tools.cert_covers({"subject": "CN=relay"}, "panel.example.com") is False
        assert active_tools.cert_covers(None, "panel.example.com") is None

    def test_fetch_sends_host_and_sni(self, svc, monkeypatch) -> None:  # noqa: ANN001
        seen: dict = {}

        class Resp:
            status_code, url, history, is_redirect = 400, "https://1.0.0.1/", [], False
            headers = {"content-type": "text/html"}

        def fake_fetch(url, cap, **kw):  # noqa: ANN001, ANN202
            seen.update(kw, url=url)
            return {"response": Resp(), "body": b"<title>400 Bad Request</title>", "sha256": "ab" * 32, "size": 30,
                    "truncated": False, "certificate": {"subject": "CN=relay", "self_signed": True}}
        monkeypatch.setattr(svc, "_tor_fetch", fake_fetch)
        out = svc.active_fetch("https://1.0.0.1/", host_header="Panel.Example.com", verify_tls=False,
                               save_evidence=False)
        assert seen["headers"]["Host"] == "panel.example.com" and seen["sni"] == "panel.example.com"
        assert seen["follow_redirects"] is False
        check = out["results"]["fetch"]["data"]["origin_check"]
        assert check["status_code"] == 400 and check["title"] == "400 Bad Request"
        assert check["cert_covers_name"] is False and check["asked_ip"] == "1.0.0.1"
        refused = svc.active_fetch("https://panel.example.com/", host_header="other.example.com")
        assert refused["sent"] is False and "IP-literal" in refused["error"]


class TestSweepCapReporting:
    def test_short_listing_and_unchanged_total(self, netjail, svc_keyed, monkeypatch, tmp_path) -> None:  # noqa: ANN001
        monkeypatch.setenv("STEALTHOPS_RELATIONS_DIR", str(tmp_path / "rel"))
        svc = _keyed(monkeypatch, svc_keyed)
        urls = [f"http://relay.example.com/k/{i}" for i in range(80)]

        def capped(m, url, kw):  # noqa: ANN001, ANN202   claims 200 items, pages end after 80
            match = re.search(r"cursor=(\d+)", url)
            start = int(match.group(1)) if match else 0
            meta = {"count": 200, **({"cursor": str(start + 40)} if start + 40 < len(urls) else {})}
            return make_response(url, 200, {"meta": meta, "data": [
                {"type": "url", "id": f"id{start + i}", "attributes": {"url": u}}
                for i, u in enumerate(urls[start:start + 40])]})
        netjail.responder = capped
        row = svc.vt_relations_sweep(SHA, wait_seconds=10)["rows"][0]
        assert row["possibly_capped"] is True and "200" in row["cap_note"]
        again = svc.vt_relations_sweep(SHA, wait_seconds=10)
        assert again["rows"][0]["status"] == "unchanged" and again["rows"][0]["total_unchanged_since"]
        assert "no date order" in again["order_note"]


def _history(changes: list[dict], title: str = "400 Bad Request") -> dict:
    return {"results": {"censys": {"ok": True, "data": {
        "ports": {"443/tcp": [{"first_seen": "2026-11-01T00:00:00Z", "last_seen": "2026-12-20T00:00:00Z",
                               "title": "Example Panel"},
                              {"first_seen": "2026-12-21T18:00:00Z", "last_seen": "2026-12-23T00:00:00Z",
                               "title": title, "status": 400, "cert_sha256": "cc" * 32}]},
        "changes": changes, "complete": True}}}, "credit_cost": 2}


def _switch(when: str, cert: str = "cc" * 32) -> list[dict]:
    return [{"time": when, "type": "service_changed", "port": "443/tcp", "fields": ["title", "cert_sha256"],
             "before": {"title": "Example Panel", "cert_sha256": "aa" * 32},
             "after": {"title": "400 Bad Request", "cert_sha256": cert}}]


class TestCensysHistoryBulk:
    def test_compact_row(self) -> None:
        row = cb.compact_row("192.0.2.10", "study", _history(_switch("2026-12-21T18:00:00Z")))
        assert row["status"] == "ok" and row["last_title"] == "400 Bad Request"
        assert [t["title"] for t in row["last_seen_by_title"]] == ["400 Bad Request", "Example Panel"]
        assert row["last_seen_by_title"][1]["last_seen"] == "2026-12-20T00:00:00Z"
        assert {c["field"] for c in row["changes"]} == {"title", "cert_sha256"}
        assert row["ports"][0]["cert_sha256"] == "cc" * 32

    def test_events_clusters_and_controls(self) -> None:
        rows = [cb.compact_row("192.0.2.10", "study", _history(_switch("2026-12-21T17:00:00Z"))),
                cb.compact_row("192.0.2.11", "study", _history(_switch("2026-12-21T20:40:00Z"))),
                cb.compact_row("192.0.2.12", "study", _history(_switch("2026-12-24T09:00:00Z"))),   # later: apart
                cb.compact_row("198.51.100.5", "control", _history([]))]
        out = cb.analyze(rows, 6)
        coordinated = [e for e in out["events"] if e["strength"] == "coordinated"]
        assert {e["field"] for e in coordinated} == {"title", "cert_sha256"}
        assert all(e["ips"] == ["192.0.2.10", "192.0.2.11"] and e["spread_hours"] == 3.67 for e in coordinated)
        assert out["clusters"][0]["ips"] == ["192.0.2.10", "192.0.2.11"] and out["clusters"][0]["events"] == 2
        assert out["controls_unchanged"] == ["198.51.100.5"]

    def test_control_making_same_change_weakens(self) -> None:
        rows = [cb.compact_row("192.0.2.10", "study", _history(_switch("2026-12-21T17:00:00Z"))),
                cb.compact_row("192.0.2.11", "study", _history(_switch("2026-12-21T18:00:00Z"))),
                cb.compact_row("198.51.100.5", "control", _history(_switch("2026-12-21T19:00:00Z")))]
        out = cb.analyze(rows, 6)
        assert out["event_counts"] == {"coordinated": 0, "weak": 2}
        assert out["events"][0]["control_hits"] == ["198.51.100.5"] and out["clusters"] == []

    def test_job_end_to_end_and_budget(self, svc_keyed, monkeypatch) -> None:  # noqa: ANN001
        monkeypatch.setattr(svc_keyed, "_censys_ready", lambda *a: None)
        monkeypatch.setattr(svc_keyed, "_censys_budget_sync", lambda *a, **k: {})
        when = {"1.0.0.1": "2026-12-21T17:00:00Z", "1.0.0.2": "2026-12-21T19:00:00Z"}
        monkeypatch.setattr(svc_keyed, "censys_history", lambda ip, **kw: _history(_switch(when[ip])))
        out = svc_keyed.censys_history_bulk(["1.0.0.1", "1.0.0.2", "10.0.0.1"], wait_seconds=10)
        assert out["job"]["status"] == "done" and out["event_counts"]["coordinated"] == 2
        assert out["rows"][0]["last_title"] == "400 Bad Request" and out["result_shape"]
        assert any("not a public IP" in w for w in out["warnings"])
        assert out["plan"]["censys"]["credits_needed_max"] == 6
        monkeypatch.setenv("STEALTHOPS_BUDGET_CENSYS", "month=2")
        refused = svc_keyed.censys_history_bulk(["1.0.0.3", "1.0.0.4"], max_pages=3, fresh=True)
        assert refused["error"] == "budget_insufficient"

    def test_console(self) -> None:
        method, kw = parse_pivot_command(["censys", "bulk", "192.0.2.10,192.0.2.11", "window=4", "controls=198.51.100.5"])
        assert method == "censys_history_bulk" and kw["window_hours"] == 4.0 and kw["controls"] == "198.51.100.5"
        assert parse_pivot_command(["cs", "bulk"]).startswith("usage: censys bulk")
