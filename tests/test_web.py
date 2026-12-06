"""Web dashboard: passive-only switch, context panel, starting route mode."""

from __future__ import annotations

import asyncio
import time
from urllib.parse import urlencode

from helpers import app_page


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
    return asyncio.run(route.endpoint(request, **kwargs))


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
        for _ in range(200):
            status = json.loads(asyncio.run(route.endpoint(job_id)).body)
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
