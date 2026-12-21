"""Web dashboard stylesheet: served locally (no CDN), and current for the classes the pages use."""

from __future__ import annotations

import re
from pathlib import Path

from starlette.testclient import TestClient

ROOT = Path(__file__).resolve().parent.parent
SOURCES = [ROOT / "stealthops" / "web_render.py", ROOT / "stealthops" / "web_ui.py"]
JS_HOOKS = {"xpand", "xmore"}  # class names the page scripts look for, not Tailwind classes


def _css_escape(token: str) -> str:
    return re.sub(r"([:/.\[\]%#()!,'&>+~*=])", r"\\\1", token)


def test_no_cdn_anywhere() -> None:
    for path in [*SOURCES, ROOT / "stealthops" / "web_security.py"]:
        assert "cdn.tailwindcss.com" not in path.read_text(encoding="utf-8")


def test_stylesheet_has_every_class() -> None:
    css = (ROOT / "stealthops" / "resources" / "web.css").read_text(encoding="utf-8")
    src = "".join(p.read_text(encoding="utf-8") for p in SOURCES)
    tokens: set[str] = set()
    for m in re.finditer(r"\bclass=\\?['\"]([^'\"]*)", src):
        tokens.update(t for t in m.group(1).split() if "{" not in t and "}" not in t)
    for m in re.finditer(r"\b\w*(?:_class|_cls|css)\w*\s*=\s*\(?\s*\"([^\"]+)\"", src):
        tokens.update(t for t in m.group(1).split() if "{" not in t)
    missing = sorted(t for t in tokens - JS_HOOKS if "." + _css_escape(t) not in css)
    assert not missing, f"stylesheet is stale, run scripts/build_css.py: {missing}"


def test_served_with_security_headers(netjail, isolated_env, monkeypatch) -> None:  # noqa: ANN001
    from stealthops import web_ui
    monkeypatch.setattr(web_ui.TorEngine, "warm_up_async", lambda self, **k: False)
    monkeypatch.setattr(web_ui.TorEngine, "preview_update_source", lambda self: "")
    client = TestClient(web_ui.build_app(), base_url="http://127.0.0.1:5000")
    css = client.get("/static/web.css")
    assert css.status_code == 200 and css.headers["content-type"].startswith("text/css") and len(css.content) > 5000
    page = client.get("/")
    assert "href='/static/web.css'" in page.text
    csp = page.headers["content-security-policy"]
    assert "default-src 'self'" in csp and "frame-ancestors 'none'" in csp
    assert page.headers["referrer-policy"] == "no-referrer"
