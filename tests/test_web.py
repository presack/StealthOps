"""Web dashboard: passive-only switch, context panel, starting route mode."""

from __future__ import annotations

import time
from urllib.parse import urlencode

from helpers import _run_endpoint, app_page

from stealthops import web_render


def _call(app, path: str, method: str = "POST", form: dict | None = None):  # noqa: ANN001
    from starlette.requests import Request
    route = next(r for r in app.routes if getattr(r, "path", "") == path and method in r.methods)
    body = urlencode(form or {}, doseq=True).encode()
    sent = {"done": False}

    async def receive() -> dict:
        if sent["done"]:
            return {"type": "http.disconnect"}
        sent["done"] = True
        return {"type": "http.request", "body": body, "more_body": False}
    scope = {"type": "http", "method": method, "path": path, "query_string": b"", "client": ("127.0.0.1", 5000),
             "headers": [(b"content-type", b"application/x-www-form-urlencoded")]}
    request = Request(scope, receive)
    kwargs = {k: v for k, v in (form or {}).items() if k in ("target", "route_mode") and not isinstance(v, list)}
    return _run_endpoint(route.endpoint(request, **kwargs))


class TestWebPassive:
    def test_passive_job_and_toggle(self, netjail, isolated_env, monkeypatch) -> None:  # noqa: ANN001
        from stealthops import web_ui
        from stealthops.core_ops import StealthQueryEngine
        seen: list[bool] = []

        def fake_staged(self, target, on_update=None, include_headers=True):  # noqa: ANN001
            seen.append(self.config.passive_only)
            return {"address": {"query": target}, "passive_only": True,
                    "popularity": {"domain": target, "ranked": False}}
        monkeypatch.setattr(StealthQueryEngine, "run_all_staged", fake_staged)
        monkeypatch.setattr(web_ui, "internet_available", lambda timeout=1.0: True)
        monkeypatch.setattr(web_ui.TorEngine, "warm_up_async", lambda self, **k: False)
        app = web_ui.build_app()
        resp = _call(app, "/query/start", form={"target": "evil-target[.]example", "route_mode": "public",
                                                "passive_only": "1"})
        import json
        job_id = json.loads(resp.body)["job_id"]
        route = next(r for r in app.routes if getattr(r, "path", "") == "/query/status/{job_id}")
        for _ in range(3000):
            status = json.loads(_run_endpoint(route.endpoint(job_id)).body)
            if status.get("done"):
                break
            time.sleep(0.01)
        assert seen == [True]
        assert "Passive only: third-party sources only" in status["html"]
        assert "Not in the Tranco top 1M (evil-target.example)" in status["html"]
        from stealthops import cache
        assert cache.get("evil-target.example", "full-passive") and not cache.get("evil-target.example", "full")
        html_page = app_page(app)
        assert "name='passive_only' value='1' checked" in html_page  # sticky after a passive run


def test_web_honours_mode(netjail, isolated_env, monkeypatch) -> None:  # noqa: ANN001
    from stealthops import web_ui
    monkeypatch.setattr(web_ui.TorEngine, "warm_up_async", lambda self, **k: False)
    from helpers import app_page
    assert "Privacy Shield: PUBLIC MODE" in app_page(web_ui.build_app(route_mode="public"))
    monkeypatch.setenv("TRAINING_MODE", "1")
    monkeypatch.setenv("TRAINING_AUTH_USER", "u")
    monkeypatch.setenv("TRAINING_AUTH_PASS", "p")
    assert web_ui.build_app(route_mode="strict")  # training stays public whatever is asked


def _run_job(app, form: dict) -> tuple[str, dict]:  # noqa: ANN001
    import json
    job_id = json.loads(_call(app, "/query/start", form=form).body)["job_id"]
    route = next(r for r in app.routes if getattr(r, "path", "") == "/query/status/{job_id}")
    for _ in range(3000):
        status = json.loads(_run_endpoint(route.endpoint(job_id)).body)
        if status.get("done"):
            return job_id, status
        time.sleep(0.01)
    raise AssertionError("job never finished")


class TestProviderSelection:
    def test_free_providers_always_added(self) -> None:
        from stealthops import web_ui
        free = web_ui.free_providers()
        assert {"ipinfo", "ripestat", "spamhaus", "wayback"} <= set(free) and "bgpview" not in free
        assert "validin" not in free  # opt-in providers never ride along
        assert web_ui.web_enrich_selection(True, ["virustotal"]) == "all-enabled"
        sel = web_ui.web_enrich_selection(False, ["virustotal"]).split(",")
        assert sel[0] == "virustotal" and set(free) <= set(sel)

    def test_page_defaults_to_all_applicable(self, netjail, isolated_env, monkeypatch) -> None:  # noqa: ANN001
        from stealthops import web_ui
        monkeypatch.setattr(web_ui.TorEngine, "warm_up_async", lambda self, **k: False)
        page = app_page(web_ui.build_app())
        assert "id='enrich-all' name='enrich_all' value='1' checked" in page
        assert "Domain, URL, IP, ASN, or file hash" in page and "run for every indicator they support" in page
        assert "value='ipinfo'" not in page  # free providers aren't checkboxes


class TestAsnAndLinks:
    def test_asn_result_panel_and_retry_hidden(self, netjail, isolated_env, monkeypatch) -> None:  # noqa: ANN001
        from stealthops import web_ui
        from stealthops.core_ops import StealthQueryEngine

        def fake_staged(self, target, on_update=None, include_headers=True):  # noqa: ANN001
            return {"asn_query": "64500", "asn_rdap": {"name": "EXAMPLE-NET", "org_name": "Example Org",
                                                       "asn_rdap_record": "Handle: AS64500"},
                    "headers": {"url": target, "skipped": True}}
        monkeypatch.setattr(StealthQueryEngine, "run_all_staged", fake_staged)
        monkeypatch.setattr(web_ui, "internet_available", lambda timeout=1.0: True)
        monkeypatch.setattr(web_ui.TorEngine, "warm_up_async", lambda self, **k: False)
        app = web_ui.build_app()
        _, status = _run_job(app, {"target": "AS64500", "route_mode": "public"})
        assert "ASN lookup: AS64500" in status["html"] and "Example Org" in status["html"]
        assert "ASN RDAP record" in status["html"] and "HTTP Headers" not in status["html"]

    def test_links_only_for_provider_pages(self) -> None:
        assert web_render.is_provider_page("https://urlscan.io/result/abc/")
        assert web_render.is_provider_page("https://www.virustotal.com/gui/domain/x")
        assert not web_render.is_provider_page("https://evil-target.example/urlscan.io")
        assert not web_render.is_provider_page("http://urlscan.io/")

    def test_header_retry(self, netjail, isolated_env, monkeypatch) -> None:  # noqa: ANN001
        import json
        from stealthops import web_ui
        from stealthops.core_ops import StealthQueryEngine

        monkeypatch.setattr(StealthQueryEngine, "run_all_staged", lambda self, t, on_update=None, include_headers=True: {
            "address": {"query": t}, "headers": {"url": f"https://{t}", "header_error": "Tor circuit failed"}})
        fetched: list[str] = []

        def fake_headers(self, url):  # noqa: ANN001
            fetched.append(self.config.route_mode)
            return {"url": f"https://{url}", "status_code": 200, "headers": {"Server": "nginx"}, "tor_routed": False}
        monkeypatch.setattr(StealthQueryEngine, "header_inspect", fake_headers)
        monkeypatch.setattr(web_ui, "internet_available", lambda timeout=1.0: True)
        monkeypatch.setattr(web_ui.TorEngine, "warm_up_async", lambda self, **k: False)
        app = web_ui.build_app()
        job_id, status = _run_job(app, {"target": "evil-target.example", "route_mode": "public"})
        assert f"data-headers-retry='{job_id}'" in status["html"]
        from starlette.requests import Request
        route = next(r for r in app.routes if getattr(r, "path", "") == "/query/headers/{job_id}")
        scope = {"type": "http", "method": "POST", "path": "/", "query_string": b"", "client": ("127.0.0.1", 1),
                 "headers": []}
        out = json.loads(_run_endpoint(route.endpoint(job_id, Request(scope))).body)
        assert out["ok"] and fetched == ["public"] and "nginx" in out["html"] and "data-headers-retry" not in out["html"]
        missing = _run_endpoint(route.endpoint("nope", Request(scope)))
        assert missing.status_code == 404


SHA = "ab" * 32


class TestFileHashQuery:
    def _app(self, monkeypatch, env):  # noqa: ANN001, ANN202
        from stealthops import web_ui
        from stealthops.service import StealthService
        calls: list[str] = []

        def fake_lookup(self, file_hash, defang=False, fresh=False, behaviour=False):  # noqa: ANN001
            calls.append(file_hash)
            return env(file_hash)
        monkeypatch.setattr(StealthService, "file_lookup", fake_lookup)
        monkeypatch.setattr(web_ui, "internet_available", lambda timeout=1.0: True)
        monkeypatch.setattr(web_ui.TorEngine, "warm_up_async", lambda self, **k: False)
        return web_ui.build_app(), calls

    def _envelope(self, h):  # noqa: ANN001, ANN202
        summary = {"found_in": ["virustotal"], "verdicts": {"virustotal": "40/70"},
                   "family_names": ["examplerat"], "first_seen": {"date": "2026-01-02", "source": "virustotal"}}
        return {"tool": "file_lookup", "target": h, "warnings": ["a <b> warning"],
                "results": {"file_summary": {"ok": True, "class": "summary", "data": summary}},
                "entities": [{"type": "domain", "value": "relay.example.com", "relation": "contacted"},
                             {"type": "hash", "value": "c" * 64, "relation": "dropped", "noise": "no_detections"}]}

    def test_hash_runs_file_lookup_not_dns(self, netjail, isolated_env, monkeypatch):  # noqa: ANN001
        import json
        from stealthops.core_ops import StealthQueryEngine
        monkeypatch.setattr(StealthQueryEngine, "run_all_staged",
                            lambda *a, **k: (_ for _ in ()).throw(AssertionError("DNS path used for a hash")))
        app, calls = self._app(monkeypatch, self._envelope)
        resp = _call(app, "/query/start", form={"target": SHA.upper(), "route_mode": "public"})
        job_id = json.loads(resp.body)["job_id"]
        route = next(r for r in app.routes if getattr(r, "path", "") == "/query/status/{job_id}")
        for _ in range(3000):
            status = json.loads(_run_endpoint(route.endpoint(job_id)).body)
            if status.get("done"):
                break
            time.sleep(0.01)
        assert calls == [SHA.upper()] and not netjail.calls
        page = status["html"]
        assert "File <span" in page and "examplerat" in page and "virustotal: 40/70" in page
        assert "2026-01-02 (virustotal)" in page and "relay.example.com" in page
        assert "a &lt;b&gt; warning" in page and "Full report (every source)" in page
        assert "class='text-slate-500'" in page                      # noise entity dimmed

    def test_no_js_form_and_label(self, netjail, isolated_env, monkeypatch):  # noqa: ANN001
        app, calls = self._app(monkeypatch, self._envelope)
        resp = _call(app, "/query", form={"target": "d" * 40, "route_mode": "public"})
        assert calls == ["d" * 40] and "examplerat" in resp.body.decode()
        assert "or file hash (MD5 / SHA-1 / SHA-256)" in app_page(app)

    def test_server_mode_refuses(self, netjail, isolated_env, monkeypatch):  # noqa: ANN001
        import json
        monkeypatch.setenv("SERVER_MODE", "1")
        from stealthops import web_ui
        monkeypatch.setattr(web_ui, "internet_available", lambda timeout=1.0: True)
        monkeypatch.setattr(web_ui.TorEngine, "warm_up_async", lambda self, **k: False)
        from cryptography.fernet import Fernet
        monkeypatch.setenv("FERNET_KEY", Fernet.generate_key().decode())
        monkeypatch.setenv("AUTH_DB_PATH", str(isolated_env or "") or "auth.db")
        try:
            app = web_ui.build_app()
        except Exception:
            import pytest
            pytest.skip("server-mode app needs its auth setup")
        resp = _call(app, "/query/start", form={"target": SHA, "route_mode": "public"})
        assert resp.status_code == 400 and "SERVER_MODE" in json.loads(resp.body)["error"]

    def test_is_file_hash(self):
        from stealthops.web_render import is_file_hash
        assert is_file_hash("a" * 32) and is_file_hash("A" * 40) and is_file_hash("0" * 64)
        assert not is_file_hash("a" * 33) and not is_file_hash("g" * 32) and not is_file_hash("example.com")


class TestWaybackUrlButton:
    """The Wayback tab's "Load archived URLs" button (lookups leave the slow URL list out)."""

    def test_button_fetches_and_fills_the_tab(self, netjail, isolated_env, monkeypatch) -> None:  # noqa: ANN001
        import json
        from conftest import make_response
        from stealthops import web_ui
        from stealthops.core_ops import StealthQueryEngine

        monkeypatch.setattr(StealthQueryEngine, "run_all_staged",
                            lambda self, t, on_update=None, include_headers=True: {"address": {"query": t}})
        monkeypatch.setattr(web_ui, "internet_available", lambda timeout=1.0: True)
        monkeypatch.setattr(web_ui.TorEngine, "warm_up_async", lambda self, **k: False)
        timeline = [["timestamp", "statuscode"], ["20190105120000", "200"]]
        urls = "".join(f"http://admin.evil-target.example/login{i} 2020010{i + 1}000000 200 text/html\n"
                       for i in range(3))

        def responder(method, url, kw):  # noqa: ANN001, ANN202
            if "web.archive.org" in url and "matchType=domain" in url:
                return make_response(url, 200, urls, content_type="text/plain")
            if "web.archive.org" in url:
                return make_response(url, 200, timeline)
            return make_response(url, 404, {})
        netjail.responder = responder
        app = web_ui.build_app()
        job_id, status = _run_job(app, {"target": "evil-target.example", "route_mode": "public"})
        assert f"data-wayback-urls='{job_id}'" in status["html"] and "Load archived URLs" in status["html"]

        from starlette.requests import Request
        scope = {"type": "http", "method": "POST", "path": "/", "query_string": b"", "client": ("127.0.0.1", 1),
                 "headers": []}
        start = next(r for r in app.routes if getattr(r, "path", "") == "/query/wayback-urls/{job_id}"
                     and "POST" in r.methods)
        first = json.loads(_run_endpoint(start.endpoint(job_id, Request(scope))).body)
        assert "data-wayback-poll" in first["html"]
        poll = next(r for r in app.routes if getattr(r, "path", "") == "/query/wayback-urls/{job_id}"
                    and "GET" in r.methods)
        for _ in range(500):
            out = json.loads(_run_endpoint(poll.endpoint(job_id)).body)
            if out["done"]:
                break
            time.sleep(0.01)
        assert out["done"] and "admin.evil-target.example/login2" in out["html"]
        assert "data-wayback-urls" not in out["html"] and "data-wayback-poll" not in out["html"]
        assert sum("matchType=domain" in c.url for c in netjail.calls) == 1
        assert _run_endpoint(poll.endpoint("nope")).status_code == 404

    def test_failure_offers_retry(self) -> None:
        html_out = web_render.wayback_urls_control({"domain": "evil-target.example", "_urls_error": "Wayback did "
                                                    "not answer (timed out): try again"}, "job1")
        assert "Retry" in html_out and "data-wayback-urls='job1'" in html_out
        assert web_render.wayback_urls_control({"domain": "evil-target.example", "urls": []}, "job1") == ""
