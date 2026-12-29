"""Browser request-header profiles for active fetches (zero project imports).

A User-Agent alone is a weak disguise: a Chrome UA arriving with Firefox's Accept headers, no
Sec-Fetch-* and no client hints stands out in a server log.  A profile is the whole header set a
browser sends for a top-level page load (or a subresource), in that browser's order.

Limits (reported in every fetch as `profile_note`): the TLS handshake is Python's, not the browser's,
headers go out over HTTP/1.1, and response encodings this Python can't decode (brotli, sometimes zstd)
are left out of Accept-Encoding.  So a profile avoids obvious mismatches in ordinary logs; it does
not survive a close fingerprinting check, and the request comes from a Tor exit anyway.

Versions checked 2026-12-28: Firefox release 162, Firefox ESR 153 (Tor Browser 16 is built on it),
Chrome stable 159 (most users; 160 was at 0% rollout), Safari 27.3.1 (2026-12-21, Apple's security
releases page; Safari's UA keeps the frozen "Intel Mac OS X 10_15_7").  Firefox's resist-fingerprinting UA on
Windows is "Windows NT 10.0; Win64; x64" with the ESR major as rv/version.  Refresh at release time.
"""
from __future__ import annotations

import re

FIREFOX_RELEASE = 162
FIREFOX_ESR = 153
CHROME_STABLE = 159
SAFARI_VERSION = "27.3.1"
PROFILE_NOTE = ("header set only: the TLS handshake is Python's (not the browser's), requests use HTTP/1.1, and "
                "Accept-Encoding lists only encodings this build can decode")

_FF_ACCEPT = "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8"
_CHROME_ACCEPT = ("text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,image/apng,"
                  "*/*;q=0.8,application/signed-exchange;v=b3;q=0.7")


def _firefox(version: int, os_part: str = "Windows NT 10.0; Win64; x64") -> list[tuple[str, str]]:
    return [
        ("User-Agent", f"Mozilla/5.0 ({os_part}; rv:{version}.0) Gecko/20100101 Firefox/{version}.0"),
        ("Accept", _FF_ACCEPT),
        ("Accept-Language", "en-US,en;q=0.5"),
        ("Accept-Encoding", "gzip, deflate, br, zstd"),
        ("Connection", "keep-alive"),
        ("Upgrade-Insecure-Requests", "1"),
        ("Sec-Fetch-Dest", "document"),
        ("Sec-Fetch-Mode", "navigate"),
        ("Sec-Fetch-Site", "none"),
        ("Sec-Fetch-User", "?1"),
        ("Priority", "u=0, i"),
    ]


def chrome_brands(major: int, edge: bool = False) -> str:
    """sec-ch-ua as Chromium builds it: a GREASE brand whose characters, version and position follow
    the major version (checked against Chrome 120 and 131's real values)."""
    chars = [" ", "(", ":", "-", ".", "/", ")", ";", "=", "?", "_"]
    grease = (f"Not{chars[major % len(chars)]}A{chars[(major + 1) % len(chars)]}Brand", ["8", "99", "24"][major % 3])
    brand = ("Microsoft Edge", str(major)) if edge else ("Google Chrome", str(major))
    orders = [(0, 1, 2), (0, 2, 1), (1, 0, 2), (1, 2, 0), (2, 0, 1), (2, 1, 0)]
    order = orders[major % 6]
    slots: list[tuple[str, str] | None] = [None, None, None]
    for item, pos in zip((grease, ("Chromium", str(major)), brand), order):
        slots[pos] = item
    return ", ".join(f'"{name}";v="{ver}"' for name, ver in slots if name)


def _chrome(major: int, platform: str = "Windows", ua: str | None = None, mobile: bool = False,
            edge: bool = False) -> list[tuple[str, str]]:
    os_part = {"Windows": "Windows NT 10.0; Win64; x64", "macOS": "Macintosh; Intel Mac OS X 10_15_7",
               "Linux": "X11; Linux x86_64", "Android": "Linux; Android 10; K"}.get(platform, "Windows NT 10.0; Win64; x64")
    ua = ua or (f"Mozilla/5.0 ({os_part}) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/{major}.0.0.0 "
                f"{'Mobile ' if mobile else ''}Safari/537.36")
    return [
        ("Connection", "keep-alive"),
        ("sec-ch-ua", chrome_brands(major, edge)),
        ("sec-ch-ua-mobile", "?1" if mobile else "?0"),
        ("sec-ch-ua-platform", f'"{platform}"'),
        ("Upgrade-Insecure-Requests", "1"),
        ("User-Agent", ua),
        ("Accept", _CHROME_ACCEPT),
        ("Sec-Fetch-Site", "none"),
        ("Sec-Fetch-Mode", "navigate"),
        ("Sec-Fetch-User", "?1"),
        ("Sec-Fetch-Dest", "document"),
        ("Accept-Encoding", "gzip, deflate, br, zstd"),
        ("Accept-Language", "en-US,en;q=0.9"),
        ("Priority", "u=0, i"),
    ]


def _safari(ua: str | None = None) -> list[tuple[str, str]]:
    return [
        ("Accept", "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8"),
        ("Sec-Fetch-Site", "none"),
        ("Accept-Encoding", "gzip, deflate, br"),
        ("Sec-Fetch-Mode", "navigate"),
        ("User-Agent", ua or ("Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/605.1.15 "
                              f"(KHTML, like Gecko) Version/{SAFARI_VERSION} Safari/605.1.15")),
        ("Accept-Language", "en-US,en;q=0.9"),
        ("Sec-Fetch-Dest", "document"),
        ("Connection", "keep-alive"),
        ("Priority", "u=0, i"),
    ]


PROFILES = {
    "tor-browser": lambda: _firefox(FIREFOX_ESR),
    "firefox-win": lambda: _firefox(FIREFOX_RELEASE),
    "firefox-linux": lambda: _firefox(FIREFOX_RELEASE, "X11; Linux x86_64"),
    "firefox-mac": lambda: _firefox(FIREFOX_RELEASE, "Macintosh; Intel Mac OS X 10.15"),
    "chrome-win": lambda: _chrome(CHROME_STABLE),
    "chrome-mac": lambda: _chrome(CHROME_STABLE, "macOS"),
    "edge-win": lambda: _chrome(CHROME_STABLE, edge=True, ua=(
        f"Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) "
        f"Chrome/{CHROME_STABLE}.0.0.0 Safari/537.36 Edg/{CHROME_STABLE}.0.0.0")),
    "safari-mac": lambda: _safari(),
}
DEFAULT_PROFILE = "tor-browser"

# Headers a caller may add or replace.  Never: Host (host_header), Cookie / Authorization (no
# identity is ever sent), Content-* (GET only), Proxy-*, Connection / TE / Transfer-Encoding.
ALLOWED_HEADERS = {
    "user-agent", "accept", "accept-language", "accept-encoding", "referer", "dnt", "sec-gpc",
    "upgrade-insecure-requests", "priority", "cache-control", "pragma", "save-data",
}
ALLOWED_PREFIXES = ("sec-fetch-", "sec-ch-")
_VALUE_OK = re.compile(r"^[\x20-\x7e]{0,1024}$")
_UA_OK = re.compile(r"^[\x20-\x7e]{1,512}$")
_NAME_OK = re.compile(r"^[A-Za-z0-9-]{1,64}$")


def decodable_encodings() -> set[str]:
    """Content codings the installed urllib3 decodes (gzip/deflate always; br, zstd when available)."""
    try:
        from urllib3.util.request import ACCEPT_ENCODING
        return {e.strip().lower() for e in ACCEPT_ENCODING.split(",") if e.strip()} | {"gzip", "deflate"}
    except Exception:
        return {"gzip", "deflate"}


def _filter_encoding(value: str) -> str:
    ok = decodable_encodings()
    kept = [p.strip() for p in value.split(",") if p.strip().split(";")[0].strip().lower() in ok]
    return ", ".join(kept) or "gzip, deflate"


def family(user_agent: str) -> str | None:
    """chrome / edge / firefox / safari from a User-Agent string, None when unclear."""
    ua = str(user_agent or "")
    if "Edg/" in ua:
        return "edge"
    if "Firefox/" in ua:
        return "firefox"
    if "Chrome/" in ua or "CriOS/" in ua:
        return "chrome"
    if "Safari/" in ua and "Version/" in ua:
        return "safari"
    return None


def _platform(ua: str) -> str:
    if "Android" in ua:
        return "Android"
    if "Windows" in ua:
        return "Windows"
    if "Macintosh" in ua or "Mac OS X" in ua:
        return "macOS"
    if "Linux" in ua or "X11" in ua:
        return "Linux"
    return "Windows"


def profile_for_user_agent(user_agent: str) -> tuple[list[tuple[str, str]], str]:
    """A header set that fits a given User-Agent: Chromium UAs get client hints built from the UA's
    own major version and platform."""
    fam = family(user_agent)
    if fam in ("chrome", "edge"):
        m = re.search(r"(?:Chrome|CriOS)/(\d+)", user_agent)
        major = int(m.group(1)) if m else CHROME_STABLE
        return (_chrome(major, _platform(user_agent), ua=user_agent, mobile="Mobile" in user_agent,
                        edge=fam == "edge"), f"{fam} (from user_agent)")
    if fam == "safari":
        return _safari(user_agent), "safari (from user_agent)"
    headers = [(k, user_agent if k == "User-Agent" else v) for k, v in _firefox(FIREFOX_ESR)]
    return headers, ("firefox (from user_agent)" if fam == "firefox" else "tor-browser headers, given user_agent")


def _as_subresource(headers: list[tuple[str, str]]) -> list[tuple[str, str]]:
    """Same browser, loading an asset (image / script) instead of a page."""
    out = []
    for k, v in headers:
        low = k.lower()
        if low in ("upgrade-insecure-requests", "sec-fetch-user"):
            continue
        if low == "accept":
            v = "*/*"
        elif low == "sec-fetch-dest":
            v = "empty"
        elif low == "sec-fetch-mode":
            v = "no-cors"
        elif low == "sec-fetch-site":
            v = "cross-site"
        elif low == "priority":
            v = "u=4, i"
        out.append((k, v))
    return out


def build(profile: str | None = None, user_agent: str | None = None, extra: dict[str, str] | None = None,
          subresource: bool = False) -> tuple[dict[str, str], dict[str, object]]:
    """(ordered headers, info).  profile: a PROFILES name; None = derive from user_agent, else the
    default.  user_agent replaces the profile's UA (warning when the browsers differ).  extra: allowed
    headers to add / replace.  Raises ValueError on an unknown profile or a refused header."""
    warnings: list[str] = []
    name = str(profile or "").strip().lower() or None
    if user_agent and not _UA_OK.match(str(user_agent)):
        raise ValueError("user_agent: printable ASCII, at most 512 characters")
    if name:
        if name not in PROFILES:
            raise ValueError(f"browser_profile: one of {', '.join(sorted(PROFILES))}")
        headers = PROFILES[name]()
        label = name
        if user_agent:
            base = family(dict(headers)["User-Agent"])
            given = family(user_agent)
            headers = [(k, str(user_agent) if k == "User-Agent" else v) for k, v in headers]
            if given and base and given != base and not {given, base} <= {"chrome", "edge"}:
                warnings.append(f"user_agent looks like {given} but browser_profile {name} sends {base} headers: "
                                "the mismatch is visible in the server's logs")
    elif user_agent:
        headers, label = profile_for_user_agent(str(user_agent))
    else:
        headers, label = PROFILES[DEFAULT_PROFILE](), DEFAULT_PROFILE
    if subresource:
        headers = _as_subresource(headers)
    replaced: list[str] = []
    for k, v in (extra or {}).items():
        key = str(k).strip()
        low = key.lower()
        if not _NAME_OK.match(key) or not (low in ALLOWED_HEADERS or low.startswith(ALLOWED_PREFIXES)):
            raise ValueError(f"header not allowed: {key[:64]} (allowed: {', '.join(sorted(ALLOWED_HEADERS))}, "
                             "Sec-Fetch-*, Sec-CH-*; Host goes in host_header)")
        if not _VALUE_OK.match(str(v)):
            raise ValueError(f"header {key}: printable ASCII, at most 1024 characters")
        if low == "referer" and not re.match(r"^https?://", str(v), re.I):
            raise ValueError("header Referer: an http(s) URL")
        for i, (hk, _) in enumerate(headers):
            if hk.lower() == low:
                headers[i] = (hk, str(v))
                break
        else:
            headers.append((key, str(v)))
        replaced.append(key)
    out: dict[str, str] = {}
    for k, v in headers:
        out[k] = _filter_encoding(v) if k.lower() == "accept-encoding" else v
    info: dict[str, object] = {"profile": label, "note": PROFILE_NOTE}
    if replaced:
        info["custom_headers"] = replaced
    if warnings:
        info["warnings"] = warnings
    return out, info
