"""Cross-site request protection for the web dashboard (raw ASGI middleware, no project imports).

Every request:
- Host check (personal mode): only the loopback names or the configured host.  Blocks DNS
  rebinding, where a hostile page re-points its own name at 127.0.0.1 to read the dashboard.

Every state-changing request (POST, PUT, PATCH, DELETE):
- Fetch metadata: Sec-Fetch-Site must be same-origin (or none: typed by the user).
- Origin, else Referer, must name this host.
- A CSRF token must match: form field `csrf_token` or header `X-CSRF-Token`.

Every HTML response gets the token written in: a hidden field after each POST <form> tag and a
<meta name="csrf-token"> for the page's fetch() calls.  The form body is buffered to read the
token and replayed to the app unchanged (a Starlette middleware that reads the form leaves the
route with an empty body).
"""

from __future__ import annotations

import hashlib
import hmac
import os
import re
import secrets
from collections.abc import Callable
from http.cookies import SimpleCookie
from typing import Any
from urllib.parse import parse_qs, urlsplit

UNSAFE_METHODS = {"POST", "PUT", "PATCH", "DELETE"}
LOOPBACK_HOSTS = {"127.0.0.1", "localhost", "::1"}
TOKEN_FIELD = "csrf_token"
TOKEN_HEADER = "x-csrf-token"
# Every response.  Inline scripts and onclick handlers are part of the pages, hence
# 'unsafe-inline'; everything else stays on this origin: no outside scripts, styles, fonts,
# connections, frames or form targets.  no-referrer: a click on a provider link never tells
# that site the dashboard's address or the query in it.
SECURITY_HEADERS = [
    (b"content-security-policy",
     b"default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; "
     b"img-src 'self' data:; connect-src 'self'; font-src 'self'; object-src 'none'; base-uri 'none'; "
     b"form-action 'self'; frame-ancestors 'none'"),
    (b"referrer-policy", b"no-referrer"),
    (b"x-content-type-options", b"nosniff"),
    (b"x-frame-options", b"DENY"),
]
_FORM_TAG_RE = re.compile(r"<form\b[^>]*\bmethod\s*=\s*['\"]?post['\"]?[^>]*>", re.I)
_MULTIPART_FIELD_RE = re.compile(
    rb'content-disposition:\s*form-data;\s*name="' + TOKEN_FIELD.encode() + rb'"\r\n\r\n([^\r\n]*)', re.I)


def hosted_mode() -> bool:
    """SERVER_MODE or TRAINING_MODE: the dashboard has its own login."""
    return any(os.environ.get(name, "").strip().lower() in {"1", "true", "yes"}
               for name in ("SERVER_MODE", "TRAINING_MODE"))


def remote_personal_refusal(host: str, allow: bool = False) -> str | None:
    """Why personal mode must not listen on `host`, or None.  Personal mode has no login and
    uses this machine's API keys, so it binds to loopback unless the user insists."""
    if allow or hosted_mode() or host_only(host) in LOOPBACK_HOSTS:
        return None
    return (f"refusing to serve the personal dashboard on {host}: it has no login and uses this machine's "
            "API keys, so anyone who can reach that address could use them. Use 127.0.0.1, set "
            "SERVER_MODE (accounts) or TRAINING_MODE (shared password), or pass --allow-remote-personal "
            "if you really mean it.")


def host_only(value: str) -> str:
    """'127.0.0.1:5000' -> '127.0.0.1', '[::1]:5000' -> '::1', 'Example.COM' -> 'example.com'."""
    value = (value or "").strip().lower()
    if value.startswith("["):
        return value[1:value.find("]")] if "]" in value else value
    return value.rsplit(":", 1)[0] if value.count(":") == 1 else value


class TokenSource:
    """CSRF tokens: one per process, or one per login session (server mode)."""

    def __init__(self, session_cookie: str | None = None) -> None:
        self._secret = secrets.token_bytes(32)
        self._session_cookie = session_cookie

    def for_cookies(self, cookie_header: str) -> str:
        session = ""
        if self._session_cookie and cookie_header:
            jar = SimpleCookie()
            try:
                jar.load(cookie_header)
            except Exception:
                pass
            morsel = jar.get(self._session_cookie)
            session = morsel.value if morsel else ""
        return hmac.new(self._secret, b"csrf:" + session.encode(), hashlib.sha256).hexdigest()[:40]


def add_token_to_html(page: str, token: str) -> str:
    """Hidden token field after every POST form tag, plus the meta tag for scripts."""
    hidden = f"<input type='hidden' name='{TOKEN_FIELD}' value='{token}'>"
    page = _FORM_TAG_RE.sub(lambda m: m.group(0) + hidden, page)
    meta = f"<meta name='csrf-token' content='{token}'>"
    if "<head>" in page:
        return page.replace("<head>", "<head>" + meta, 1)
    return meta + page


def _token_from_body(body: bytes, content_type: str) -> str:
    if "application/x-www-form-urlencoded" in content_type:
        values = parse_qs(body.decode("utf-8", "replace")).get(TOKEN_FIELD) or [""]
        return values[0]
    if "multipart/form-data" in content_type:
        m = _MULTIPART_FIELD_RE.search(body)
        return m.group(1).decode("utf-8", "replace") if m else ""
    return ""


class CsrfGuard:
    """ASGI middleware; see the module docstring.  allowed_hosts=None skips the Host check."""

    def __init__(self, app: Any, tokens: TokenSource, allowed_hosts: set[str] | None = None,
                 max_body: int = 8 * 1024 * 1024) -> None:
        self.app = app
        self.tokens = tokens
        self.allowed_hosts = {host_only(h) for h in allowed_hosts} if allowed_hosts is not None else None
        self.max_body = max_body

    async def __call__(self, scope: dict, receive: Callable, send: Callable) -> None:
        if scope.get("type") != "http":
            await self.app(scope, receive, send)
            return
        headers = {k.decode("latin-1").lower(): v.decode("latin-1") for k, v in scope.get("headers") or []}
        host = headers.get("host", "")
        if self.allowed_hosts is not None and host_only(host) not in self.allowed_hosts:
            await _plain(send, 400, "unexpected Host header (the dashboard only answers to its own address)")
            return
        token = self.tokens.for_cookies(headers.get("cookie", ""))

        if scope.get("method", "GET").upper() in UNSAFE_METHODS:
            refusal = self._origin_refusal(headers, host)
            body = b""
            if not refusal:
                more = True
                while more:
                    message = await receive()
                    if message["type"] == "http.disconnect":
                        return
                    body += message.get("body", b"")
                    more = message.get("more_body", False)
                    if len(body) > self.max_body:
                        refusal = "request body too large"
                        break
            if not refusal:
                sent = headers.get(TOKEN_HEADER) or _token_from_body(body, headers.get("content-type", ""))
                if not sent or not hmac.compare_digest(sent, token):
                    refusal = "missing or invalid CSRF token: reload the page and try again"
            if refusal:
                await _plain(send, 403, f"request refused: {refusal}")
                return
            replayed = False

            async def replay() -> dict:
                nonlocal replayed
                if not replayed:
                    replayed = True
                    return {"type": "http.request", "body": body, "more_body": False}
                return await receive()
            receive = replay

        await self.app(scope, receive, _token_writer(send, token))

    def _origin_refusal(self, headers: dict[str, str], host: str) -> str:
        site = headers.get("sec-fetch-site", "")
        if site and site not in {"same-origin", "none"}:
            return f"cross-site request (Sec-Fetch-Site: {site})"
        source = headers.get("origin") or headers.get("referer") or ""
        if source:
            if source == "null":
                return "opaque origin"
            if urlsplit(source).netloc.lower() != host.strip().lower():
                return "request from another site"
        return ""


class LoginThrottle:
    """Back-off for failed logins, per client IP and per username (both count: one guesses
    many passwords, the other spreads guesses over many addresses).  After `free` failures in
    `window` seconds each further failure doubles the wait, from `base` up to `cap` seconds.
    A success clears the username and the IP."""

    def __init__(self, free: int = 5, base: float = 30.0, cap: float = 900.0, window: float = 900.0,
                 clock: Callable[[], float] | None = None) -> None:
        import threading
        import time
        self.free, self.base, self.cap, self.window = free, base, cap, window
        self._clock = clock or time.time
        self._lock = threading.Lock()
        self._fails: dict[str, list[float]] = {}

    def _keys(self, ip: str, username: str) -> list[str]:
        name = (username or "").strip().lower()
        return [f"ip:{ip}"] + ([f"user:{name}"] if name else [])

    def _wait_for(self, key: str, now: float) -> float:
        fails = [t for t in self._fails.get(key, []) if t > now - self.window]
        self._fails[key] = fails
        if len(fails) < self.free:
            return 0.0
        delay = min(self.cap, self.base * 2 ** (len(fails) - self.free))
        return max(0.0, fails[-1] + delay - now)

    def wait_seconds(self, ip: str, username: str) -> float:
        """Seconds until a login may be tried; 0 = now."""
        with self._lock:
            now = self._clock()
            return max(self._wait_for(k, now) for k in self._keys(ip, username))

    def failed(self, ip: str, username: str) -> None:
        with self._lock:
            now = self._clock()
            for key in self._keys(ip, username):
                self._fails.setdefault(key, []).append(now)

    def succeeded(self, ip: str, username: str) -> None:
        with self._lock:
            for key in self._keys(ip, username):
                self._fails.pop(key, None)


def _token_writer(send: Callable, token: str) -> Callable:
    """Buffer text/html responses and write the token into them (fixing Content-Length)."""
    state: dict[str, Any] = {"html": False, "start": None, "chunks": []}

    async def wrapped(message: dict) -> None:
        if message["type"] == "http.response.start":
            present = {k.lower() for k, _ in message.get("headers", [])}
            message = dict(message, headers=list(message.get("headers", []))
                           + [(k, v) for k, v in SECURITY_HEADERS if k not in present])
            ctype = next((v for k, v in message.get("headers", []) if k.lower() == b"content-type"), b"")
            if b"text/html" in ctype.lower():
                state["html"], state["start"] = True, message
                return
            await send(message)
            return
        if message["type"] == "http.response.body" and state["html"]:
            state["chunks"].append(message.get("body", b""))
            if message.get("more_body"):
                return
            page = b"".join(state["chunks"]).decode("utf-8", "replace")
            out = add_token_to_html(page, token).encode("utf-8")
            start = dict(state["start"])
            start["headers"] = [(k, v) for k, v in start.get("headers", []) if k.lower() != b"content-length"]
            start["headers"].append((b"content-length", str(len(out)).encode()))
            await send(start)
            await send({"type": "http.response.body", "body": out, "more_body": False})
            return
        await send(message)

    return wrapped


async def _plain(send: Callable, status: int, text: str) -> None:
    body = text.encode("utf-8")
    await send({"type": "http.response.start", "status": status,
                "headers": [(b"content-type", b"text/plain; charset=utf-8"),
                            (b"content-length", str(len(body)).encode())] + SECURITY_HEADERS})
    await send({"type": "http.response.body", "body": body, "more_body": False})
