"""Find pivotable identifiers in page source or free text.

Zero project imports.  Used by active_fetch (page HTML), AbuseIPDB report
comments, and later urlscan_result (DOM), so every path labels things the
same way.

- Trackers: analytics and ad-network account IDs embedded in a page.  The
  same ID on two sites usually means one operator (strong pivot), except for
  IDs that ship in templates/themes; treat a hit as "review".
- Contacts: messaging handles and invite links (Telegram, Discord, WhatsApp,
  Signal), e-mail addresses and code-hosting profiles.
- Indicators: IPs, URLs and e-mails in free text (report comments).
"""

from __future__ import annotations

import html
import ipaddress
import re
from typing import Any

MAX_SCAN_CHARS = 2_000_000

# (kind, label, regex) — the first capture group is the value.
_TRACKER_PATTERNS: tuple[tuple[str, str, re.Pattern[str]], ...] = (
    ("google_analytics_ua", "Google Analytics (Universal) property", re.compile(r"\b(UA-\d{4,10}-\d{1,4})\b")),
    ("google_analytics_ga4", "Google Analytics 4 measurement ID",
     re.compile(r"""(?:gtag\(\s*['"]config['"]\s*,\s*['"]|[?&]id=|['"])(G-[A-Z0-9]{6,12})\b""")),
    ("google_tag_manager", "Google Tag Manager container", re.compile(r"\b(GTM-[A-Z0-9]{4,9})\b")),
    ("google_ads", "Google Ads conversion ID", re.compile(r"""['"/=](AW-\d{6,12})\b""")),
    ("google_adsense", "Google AdSense publisher ID", re.compile(r"\b(ca-pub-\d{10,20})\b")),
    ("facebook_pixel", "Facebook/Meta pixel ID",
     re.compile(r"""fbq\(\s*['"]init['"]\s*,\s*['"]?(\d{12,17})""")),
    ("facebook_pixel", "Facebook/Meta pixel ID", re.compile(r"facebook\.com/tr\?id=(\d{12,17})")),
    ("yandex_metrica", "Yandex Metrica counter",
     re.compile(r"""(?:\bym\(\s*|mc\.yandex\.ru/watch/|yaCounter)(\d{5,10})""")),
    ("hotjar", "Hotjar site ID", re.compile(r"""\bhjid\s*:\s*(\d{5,10})""")),
    ("microsoft_clarity", "Microsoft Clarity project",
     re.compile(r"""clarity\.ms/tag/([a-z0-9]{8,12})\b""")),
    ("tiktok_pixel", "TikTok pixel ID", re.compile(r"""ttq\.load\(\s*['"]([A-Z0-9]{15,25})['"]""")),
    ("cloudflare_web_analytics", "Cloudflare Web Analytics token",
     re.compile(r"""data-cf-beacon=['"]\{[^}]*?&quot;token&quot;\s*:\s*&quot;([a-f0-9]{32})|"token"\s*:\s*"([a-f0-9]{32})\"""")),
)

_CONTACT_PATTERNS: tuple[tuple[str, str, re.Pattern[str]], ...] = (
    ("telegram", "Telegram link", re.compile(r"(?i)\b(?:https?://)?(?:t\.me|telegram\.me|telegram\.dog)/(\+?[A-Za-z0-9_]{4,64})")),
    ("discord", "Discord invite", re.compile(r"(?i)\b(?:https?://)?(?:discord\.gg|discord(?:app)?\.com/invite)/([A-Za-z0-9-]{2,32})")),
    ("whatsapp", "WhatsApp link", re.compile(r"(?i)\b(?:https?://)?(?:wa\.me/(\+?\d{7,15})|chat\.whatsapp\.com/(?:invite/)?([A-Za-z0-9]{10,32}))")),
    ("signal", "Signal group/link", re.compile(r"(?i)\b(?:https?://)?signal\.(?:group|me)/#?([A-Za-z0-9_\-+/=]{6,120})")),
    ("github", "GitHub profile/repo", re.compile(r"(?i)\b(?:https?://)?github\.com/([A-Za-z0-9](?:[A-Za-z0-9-]{0,38})(?:/[A-Za-z0-9._-]{1,100})?)")),
)
# Path segments under the hosts above that are site pages, not accounts.
_CONTACT_STOPWORDS = {
    "share", "joinchat", "s", "iv", "login", "about", "features", "pricing", "site", "sponsors", "settings",
    "topics", "marketplace", "orgs", "explore", "collections", "trending", "security", "contact", "apps",
    "enterprise", "team", "customer-stories", "readme", "notifications", "new", "send",
}
_EMAIL_RE = re.compile(r"\b([A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9.-]{1,253}\.[A-Za-z]{2,24})\b")
_EMAIL_FALSE_SUFFIX = (".png", ".jpg", ".jpeg", ".gif", ".svg", ".webp", ".css", ".js")
_EMAIL_PLACEHOLDER = re.compile(r"(?i)^(?:you|your|user|name|email|example|test|someone)@|@(?:example|domain|email)\.(?:com|org|net)$|@sentry")
_URL_RE = re.compile(r"(?i)\b(h(?:tt|xx)ps?://[^\s<>\"'`)\]]{3,2000})")
_IPV4_RE = re.compile(r"(?<![\d.])((?:25[0-5]|2[0-4]\d|1?\d?\d)(?:\.(?:25[0-5]|2[0-4]\d|1?\d?\d)){3})(?![\d.])")


def _prep(text: Any) -> str:
    raw = str(text or "")[:MAX_SCAN_CHARS]
    # Undo common defanging and HTML entity encoding so both forms match.
    raw = html.unescape(raw)
    return raw.replace("[.]", ".").replace("(.)", ".").replace("[dot]", ".").replace("[:]", ":")


def find_trackers(text: Any) -> list[dict[str, str]]:
    """[{kind, label, value}] for analytics / ad-network IDs, de-duplicated."""
    body = _prep(text)
    out: list[dict[str, str]] = []
    seen: set[tuple[str, str]] = set()
    for kind, label, pattern in _TRACKER_PATTERNS:
        for match in pattern.finditer(body):
            value = next((g for g in match.groups() if g), "")
            if not value or (kind, value) in seen:
                continue
            seen.add((kind, value))
            item = {"kind": kind, "label": label, "value": value}
            query, _verified = urlscan_tracker_query(value)
            if query:
                item["urlscan_query"] = query  # pivot: other sites loading the same ID
            out.append(item)
    return out


def find_contacts(text: Any) -> list[dict[str, str]]:
    """[{kind, label, value}]: messaging handles/invites, e-mails, GitHub profiles."""
    body = _prep(text)
    out: list[dict[str, str]] = []
    seen: set[tuple[str, str]] = set()

    def add(kind: str, label: str, value: str) -> None:
        if value and (kind, value.lower()) not in seen:
            seen.add((kind, value.lower()))
            out.append({"kind": kind, "label": label, "value": value})

    for kind, label, pattern in _CONTACT_PATTERNS:
        for match in pattern.finditer(body):
            handle = next((g for g in match.groups() if g), "")
            first = handle.lstrip("+").split("/", 1)[0].lower()
            if not handle or first in _CONTACT_STOPWORDS:
                continue
            host = {"telegram": "t.me", "discord": "discord.gg", "signal": "signal.group", "github": "github.com"}.get(kind)
            if kind == "whatsapp":
                value = f"wa.me/{handle}" if handle.lstrip("+").isdigit() else f"chat.whatsapp.com/{handle}"
            else:
                value = f"{host}/{handle}"
            add(kind, label, value)
    for email in find_emails(body):
        add("email", "e-mail address", email)
    return out


def find_emails(text: Any) -> list[str]:
    out: list[str] = []
    for match in _EMAIL_RE.findall(_prep(text)):
        email = match.lower().strip(".")
        if email.endswith(_EMAIL_FALSE_SUFFIX) or _EMAIL_PLACEHOLDER.search(email) or "@2x" in email:
            continue
        if email not in out:
            out.append(email)
    return out


def find_indicators(text: Any) -> dict[str, list[str]]:
    """IPs (public only), URLs and e-mails mentioned in free text."""
    body = _prep(text)
    urls: list[str] = []
    for url in _URL_RE.findall(body):
        url = re.sub(r"(?i)^hxxp", "http", url).rstrip(".,;:")
        if url not in urls:
            urls.append(url)
    ips: list[str] = []
    for ip in _IPV4_RE.findall(body):
        try:
            if not ipaddress.ip_address(ip).is_global:
                continue
        except ValueError:
            continue
        if ip not in ips:
            ips.append(ip)
    return {"ips": ips, "urls": urls, "emails": find_emails(body)}


# ---------------------------------------------------------------------------
# Page flags
# ---------------------------------------------------------------------------

_INLINE_SCRIPT_RE = re.compile(r"(?is)<script\b(?![^>]*\bsrc\s*=)[^>]*>(.*?)</script>")
_NOSCRIPT_RE = re.compile(r"(?is)<noscript\b[^>]*>(.*?)</noscript>")
_TAG_RE = re.compile(r"(?s)<[^>]+>")
_STRIP_BLOCKS_RE = re.compile(r"(?is)<(script|style|noscript|template)\b[^>]*>.*?</\1>")
_OBFUSCATION_SIGNALS: tuple[tuple[str, re.Pattern[str]], ...] = (
    ("long base64 literal", re.compile(r"""['"][A-Za-z0-9+/]{300,}={0,2}['"]""")),
    ("eval/Function on decoded data", re.compile(r"\b(?:eval|Function)\s*\(\s*(?:atob|unescape|decodeURIComponent|String\.fromCharCode)\b")),
    ("document.write of decoded data", re.compile(r"document\.write\s*\(\s*(?:atob|unescape|decodeURIComponent)\b")),
    ("javascript-obfuscator identifiers", re.compile(r"\b_0x[0-9a-f]{4,6}\b")),
    ("String.fromCharCode with many codes", re.compile(r"String\.fromCharCode\(\s*(?:\d{2,3}\s*,\s*){20,}")),
    ("dense hex/unicode escapes", re.compile(r"(?:\\x[0-9a-fA-F]{2}|\\u[0-9a-fA-F]{4}){40,}")),
    ("packer (p,a,c,k,e,d)", re.compile(r"eval\(function\(p,a,c,k,e,[dr]\)")),
)


def _visible_text(fragment: str) -> str:
    return " ".join(html.unescape(_TAG_RE.sub(" ", fragment)).split())


def page_flags(page: Any) -> dict[str, Any]:
    """Heuristic flags for an HTML page (leads for review, not verdicts).

    obfuscated_inline_script: inline <script> content matching common
        obfuscation patterns (packers, javascript-obfuscator, eval of decoded
        data, large encoded blobs).
    noscript_decoy_suspected: the page shows clients without JavaScript
        (scanners, crawlers) something different: a <noscript> redirect, or
        substantial <noscript> text on a page whose scripted body is nearly
        empty.
    """
    text = str(page or "")[:MAX_SCAN_CHARS]
    signals: list[str] = []
    for body in _INLINE_SCRIPT_RE.findall(text):
        for label, pattern in _OBFUSCATION_SIGNALS:
            if label not in signals and pattern.search(body):
                signals.append(label)
    noscript_signals: list[str] = []
    blocks = _NOSCRIPT_RE.findall(text)
    if blocks:
        joined = " ".join(blocks)
        if re.search(r"(?i)<meta[^>]+http-equiv\s*=\s*['\"]?refresh", joined):
            noscript_signals.append("meta refresh inside <noscript>")
        noscript_text = _visible_text(joined)
        body_m = re.search(r"(?is)<body\b[^>]*>(.*)</body>", text)
        scripted_text = _visible_text(_STRIP_BLOCKS_RE.sub(" ", body_m.group(1) if body_m else text))
        if len(noscript_text) >= 200 and len(scripted_text) < 100:
            noscript_signals.append(
                f"<noscript> holds {len(noscript_text)} chars of text; the rest of the page {len(scripted_text)}")
    return {
        "obfuscated_inline_script": bool(signals),
        "obfuscation_signals": signals,
        "noscript_decoy_suspected": bool(noscript_signals),
        "noscript_signals": noscript_signals,
    }


# ---------------------------------------------------------------------------
# urlscan pivots for tracker IDs
# ---------------------------------------------------------------------------
# urlscan's search doesn't match a bare tracker ID (and text.content /
# request.url are paid-plan fields), but `filename:` covers the query string of
# the script request that carries the ID.  Verified live 2026-12-05 for GA4
# (gtag/js?id=G-...) and GTM (gtm.js?id=GTM-...); Google Ads IDs load through
# the same gtag/js URL.  AdSense is the documented loader pattern, unverified.
_URLSCAN_TRACKER_QUERIES: tuple[tuple[re.Pattern[str], str, bool], ...] = (
    (re.compile(r"^(G-[A-Z0-9]{6,12})$"), 'filename:"js?id={}"', True),
    (re.compile(r"^(AW-\d{6,12})$"), 'filename:"js?id={}"', True),
    (re.compile(r"^(GTM-[A-Z0-9]{4,9})$"), 'filename:"gtm.js?id={}"', True),
    (re.compile(r"^(ca-pub-\d{10,20})$"), 'filename:"adsbygoogle.js?client={}"', False),
)
TRACKER_SHAPED = re.compile(r"^(?:G-[A-Z0-9]{6,12}|AW-\d{6,12}|GTM-[A-Z0-9]{4,9}|UA-\d{4,10}-\d{1,4}|ca-pub-\d{10,20}|\d{12,17})$")


def urlscan_tracker_query(value: str) -> tuple[str | None, bool]:
    """(urlscan query that finds scans loading this tracker ID, verified?) or (None, False)."""
    text = str(value or "").strip()
    for pattern, template, verified in _URLSCAN_TRACKER_QUERIES:
        m = pattern.match(text)
        if m:
            return template.format(m.group(1)), verified
    return None, False
