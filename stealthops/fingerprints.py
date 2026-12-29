"""Shodan-compatible fingerprint hashes (zero project imports, no network).

Shodan indexes web services by 32-bit MurmurHash3 values (signed, seed 0, the
same as `mmh3.hash`).  Computing them locally from evidence we already hold
lets us search Shodan for other hosts serving the same thing:

    http.favicon.hash  mmh3 of the favicon bytes base64-encoded with a newline
                       every 76 characters (Python's base64.encodebytes)
    http.html_hash     mmh3 of the HTML body
    http.title_hash    mmh3 of the page title

Verified 2026-12-05 against a live Shodan banner for scanme.nmap.org (html,
title and favicon hashes all match).
"""

from __future__ import annotations

import base64
import re

_TITLE_RE = re.compile(rb"<title[^>]*>(.*?)</title\s*>", re.I | re.S)


def mmh3_32(data: bytes | str, seed: int = 0) -> int:
    """MurmurHash3 x86 32-bit, returned signed (like mmh3.hash)."""
    if isinstance(data, str):
        data = data.encode("utf-8")
    c1, c2 = 0xCC9E2D51, 0x1B873593
    h = seed & 0xFFFFFFFF
    length = len(data)
    nblocks = length // 4
    for i in range(nblocks):
        k = int.from_bytes(data[i * 4:i * 4 + 4], "little")
        k = (k * c1) & 0xFFFFFFFF
        k = ((k << 15) | (k >> 17)) & 0xFFFFFFFF
        k = (k * c2) & 0xFFFFFFFF
        h ^= k
        h = ((h << 13) | (h >> 19)) & 0xFFFFFFFF
        h = (h * 5 + 0xE6546B64) & 0xFFFFFFFF
    tail = data[nblocks * 4:]
    k = 0
    if len(tail) >= 3:
        k ^= tail[2] << 16
    if len(tail) >= 2:
        k ^= tail[1] << 8
    if tail:
        k ^= tail[0]
        k = (k * c1) & 0xFFFFFFFF
        k = ((k << 15) | (k >> 17)) & 0xFFFFFFFF
        k = (k * c2) & 0xFFFFFFFF
        h ^= k
    h ^= length
    h ^= h >> 16
    h = (h * 0x85EBCA6B) & 0xFFFFFFFF
    h ^= h >> 13
    h = (h * 0xC2B2AE35) & 0xFFFFFFFF
    h ^= h >> 16
    return h - 0x100000000 if h & 0x80000000 else h


_IMAGE_MAGIC = (b"\x00\x00\x01\x00", b"\x89PNG\r\n\x1a\n", b"GIF87a", b"GIF89a", b"\xff\xd8\xff", b"BM")


def is_image(data: bytes) -> bool:
    """ICO / PNG / GIF / JPEG / BMP / WebP magic, or an SVG document (not an HTML error page)."""
    head = bytes(data or b"")[:512]
    if head.startswith(_IMAGE_MAGIC) or (head[:4] == b"RIFF" and head[8:12] == b"WEBP"):
        return True
    text = head.lstrip(b"\xef\xbb\xbf \t\r\n").lower()
    return text.startswith((b"<svg", b"<?xml")) and b"<svg" in text and b"<html" not in text


def favicon_hash(icon: bytes) -> int:
    """Shodan http.favicon.hash for raw favicon bytes."""
    return mmh3_32(base64.encodebytes(icon))


def html_hash(body: bytes) -> int:
    """Shodan http.html_hash for a raw HTML body (exact bytes as served)."""
    return mmh3_32(body)


def page_title(body: bytes) -> str | None:
    m = _TITLE_RE.search(body or b"")
    if not m:
        return None
    return m.group(1).decode("utf-8", "replace")


def title_hash(title: str) -> int:
    """Shodan http.title_hash for a page title (as Shodan extracted it)."""
    return mmh3_32(title)


def page_fingerprints(body: bytes) -> dict[str, object]:
    """html_hash (+ title and title_hash when there is a <title>) for a saved page."""
    out: dict[str, object] = {"html_hash": html_hash(body)}
    title = page_title(body)
    if title is not None:
        out["title"] = title
        out["title_hash"] = title_hash(title)
    return out


# Titles shared by huge numbers of unrelated hosts: stock pages, error pages, and generic
# panel / login words.  A title_hash pivot on one of these finds everyone, not the actor.
GENERIC_TITLES = {
    "panel", "admin", "admin panel", "login", "log in", "sign in", "signin", "dashboard", "home", "index", "welcome",
    "document", "untitled", "untitled document", "loading", "loading...", "error", "not found", "404", "403",
    "404 not found", "403 forbidden", "401 unauthorized", "400 bad request", "500 internal server error",
    "502 bad gateway", "503 service unavailable", "504 gateway time-out", "301 moved permanently", "302 found",
    "welcome to nginx!", "it works!", "apache2 ubuntu default page: it works", "apache2 debian default page: it works",
    "iis windows server", "iis windows", "test page for the apache http server", "index of /",
    "just a moment...", "attention required! | cloudflare", "access denied", "web server's default page",
    "default web site page", "site not found", "domain parked", "coming soon", "under construction",
    "react app", "vite app", "vite + react", "vite + vue", "nuxt", "next.js", "swagger ui", "grafana", "jenkins",
    "phpmyadmin", "roundcube webmail", "outlook", "rocket.chat", "gitlab", "portainer", "cpanel login",
}
_GENERIC_HASHES = {None: None}


def generic_title(title: str | None) -> str | None:
    """Why a page title is too common to pivot on, or None."""
    text = " ".join(str(title or "").split()).lower()
    if not text:
        return "empty title"
    if text in GENERIC_TITLES:
        return f"generic title '{title}' (shared by many unrelated hosts)"
    if len(text) <= 3:
        return f"very short title '{title}'"
    return None


def generic_title_for_hash(value: str | int) -> str | None:
    """The generic title whose Shodan title_hash this is, or None."""
    if len(_GENERIC_HASHES) == 1:
        for title in GENERIC_TITLES:
            for variant in {title, title.title(), title.capitalize(), title.upper()}:
                _GENERIC_HASHES[mmh3_32(variant)] = variant
    try:
        return _GENERIC_HASHES.get(int(str(value).strip()))
    except ValueError:
        return None


SHODAN_FILTERS = {
    "favicon": "http.favicon.hash",
    "html_hash": "http.html_hash",
    "title_hash": "http.title_hash",
    "headers_hash": "http.headers_hash",
    "dom_hash": "http.dom_hash",
    "jarm": "ssl.jarm",
    "cert_sha256": "ssl.cert.fingerprint",
    "cert_serial": "ssl.cert.serial",
}


def shodan_query(kind: str, value: str | int) -> str:
    """Shodan query for one fingerprint, e.g. ('favicon', -123) -> 'http.favicon.hash:-123'."""
    field = SHODAN_FILTERS.get(kind)
    if not field:
        raise ValueError(f"kind must be one of {', '.join(sorted(SHODAN_FILTERS))}")
    text = str(value).strip()
    if kind in ("favicon", "html_hash", "title_hash", "headers_hash", "dom_hash"):
        if not re.fullmatch(r"-?\d{1,11}", text):
            raise ValueError(f"{kind} must be a signed 32-bit integer")
    elif kind == "jarm" and not re.fullmatch(r"[0-9a-fA-F]{62}", text):
        raise ValueError("jarm must be a 62-character hex fingerprint")
    elif kind == "cert_sha256" and not re.fullmatch(r"[0-9a-fA-F:]{64,95}", text):
        raise ValueError("cert_sha256 must be a SHA-256 fingerprint")
    return f"{field}:{text.replace(':', '').lower() if kind == 'cert_sha256' else text}"


# --- CDN injections -----------------------------------------------------------------------------
# Cloudflare Web Analytics injects one <script> before </body> for browser-like requests (and
# its data-cf-beacon JSON carries a per-request rayId), so the same page hashes differently by
# client and by fetch.  Cloudflare adds the element AND one line break after it, so both go (checked
# byte for byte against real pages fetched with and without the beacon).  normalize_body() removes
# exactly that (the owner-pasted snippet
# has the same shape and is removed too: both sides of a comparison lose it alike).  Other
# Cloudflare rewrites are only reported: removing them safely takes more than one element.
_CF_BEACON_RE = re.compile(
    rb"""<script\b[^>]*?\bsrc\s*=\s*["']https?://static\.cloudflareinsights\.com/beacon\.min\.js[^"']*["']"""
    rb"""[^>]*>\s*</script>(?:\r?\n)?""", re.I)
_CDN_REWRITES = (
    ("cloudflare_email_obfuscation", (rb"cloudflare-static/email-decode.min.js", rb"data-cfemail=")),
    ("cloudflare_rocket_loader", (rb"cloudflare-static/rocket-loader.min.js",)),
)
NORMALIZE_NOTE = ("body_sha256_normalized = SHA-256 after removing the Cloudflare Web Analytics beacon <script> "
                  "(injected by the CDN for browser-like requests, with a per-request rayId). Compare normalized "
                  "hashes across clients, routes (CDN vs origin) and captures; body_sha256 is the bytes as received")


def normalize_body(body: bytes) -> tuple[bytes, list[str], int]:
    """(body without CDN-injected elements, what was removed, bytes removed)."""
    out, n = _CF_BEACON_RE.subn(b"", body)
    removed = ["cloudflare_web_analytics_beacon"] * n
    return out, removed, len(body) - len(out)


def cdn_rewrites(body: bytes) -> list[str]:
    """Other CDN rewrites seen in the page (reported, not removed)."""
    low = body.lower()
    return [name for name, signs in _CDN_REWRITES if any(s.lower() in low for s in signs)]
