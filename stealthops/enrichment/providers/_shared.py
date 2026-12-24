"""Shared utilities used across enrichment provider adapters."""

from __future__ import annotations

import ipaddress
from contextvars import ContextVar
import os
import re
from urllib.parse import urlparse

import requests
from typing import Any

ENRICHMENT_TIMEOUT_SECONDS = 8


def classify_target(target: str) -> tuple[str, str]:
    value = str(target or "").strip()
    if value.startswith(("http://", "https://")):
        return "url", value
    if "/" in value:
        value = value.split("/", 1)[0]
    try:
        ipaddress.ip_address(value)
        return "ip", value
    except ValueError:
        pass
    asn = normalize_asn(value)
    if asn:
        return "asn", asn
    return "domain", value.lower()


def normalize_asn(value: str) -> str | None:
    text = str(value or "").strip().upper()
    if not text:
        return None
    if text.startswith("AS"):
        text = text[2:].strip()
    if not text.isdigit():
        return None
    try:
        number = int(text)
    except Exception:
        return None
    if number <= 0 or number > 4294967295:
        return None
    return str(number)


# Set by EnrichmentManager for the duration of a passive-only run: adapters
# must not trigger anything that makes a third party contact the target
# (e.g. urlscan scan submission).  Context-local, so concurrent runs in other
# threads are unaffected.
_PASSIVE_ONLY: ContextVar[bool] = ContextVar("stealthops_passive_only", default=False)


def passive_only_active() -> bool:
    return _PASSIVE_ONLY.get()


# A used-up allowance must name its period (day / month / plan / account): a bare "quota exceeded"
# is also what VirusTotal answers for its per-MINUTE limit (same 429 QuotaExceededError body).
_QUOTA_RE = re.compile(
    r"(?i)usage limits? for your account|api limit exceeded|quota used up|"
    r"(?:daily|monthly|month|day|plan|account|subscription)\W+(?:\w+\W+)?(?:quota|limit|allowance|credits)|"
    r"(?:quota|limit|allowance)\W+(?:\w+\W+){0,3}(?:per|for the|this|each)\W+(?:day|month)|"
    r"out of credits|no credits left|insufficient credits")
_HTML_TITLE_RE = re.compile(r"(?is)<title[^>]*>(.*?)</title>")


def is_quota_error(text: Any) -> bool:
    """A 429 / 402 that says a daily or monthly allowance is used up (retrying soon changes nothing),
    as opposed to a per-second / per-minute rate limit."""
    return bool(_QUOTA_RE.search(str(text or "")))


def _body_message(response: requests.Response) -> str:
    text = (response.text or "").strip()
    if not text:
        return ""
    try:
        data = response.json()
    except ValueError:
        data = None
    if isinstance(data, dict):
        for key in ("message", "error", "detail", "error_description", "errors", "msg", "Message"):
            value = data.get(key)
            if isinstance(value, dict):
                value = value.get("message") or value.get("detail") or value.get("code")
            if isinstance(value, list) and value:
                first = value[0]
                value = (first.get("message") or first.get("detail") or first.get("title")
                         if isinstance(first, dict) else first)
            if isinstance(value, str) and value.strip():
                return value.strip()
    if "<html" in text[:500].lower() or "<!doctype" in text[:200].lower():
        m = _HTML_TITLE_RE.search(text)
        return f"HTML error page ({m.group(1).strip()})" if m and m.group(1).strip() else "HTML error page"
    return text.replace("\n", " ")


def http_hint(status: int, message: str = "") -> str:
    """Plain-language reading of an HTTP status from a provider API."""
    if status in (402, 429) and is_quota_error(message):
        return "quota used up: wait for it to reset, or add another key"
    return {401: "key rejected: check it with set-key", 402: "payment or credits required on this account",
            403: "the key has no access to this (plan or permission)", 404: "", 429: "rate limited: try again shortly",
            }.get(status, "provider error or outage: try again later" if status >= 500 else "")


def short_http_error(response: requests.Response) -> str:
    """'http <status>: <provider's message> (<what it means>)', at most ~200 characters.  Callers
    match on the 'http <status>' prefix (key rotation, retries), so it always starts that way."""
    body = _body_message(response)
    if len(body) > 140:
        body = body[:137].rstrip() + "..."
    hint = http_hint(response.status_code, body)
    if hint and body:
        return f"http {response.status_code}: {body} ({hint})"
    return f"http {response.status_code}: {body or hint or 'request failed'}"


def request_error(provider: str, exc: BaseException, timeout: Any = None) -> str:
    """Network failure in words ('otx: timed out after 20 s' instead of 'otx: ReadTimeout').
    Never includes the request URL (some providers carry the key in it)."""
    name = type(exc).__name__
    if isinstance(exc, requests.Timeout) or "timed out" in str(exc).lower():
        limit = timeout[1] if isinstance(timeout, tuple) else timeout
        what = f"no answer within {limit:g} s" if isinstance(limit, (int, float)) else "no answer in time"
        return f"{provider}: timed out ({what}; the provider is slow or down: try again later)"
    if isinstance(exc, requests.exceptions.SSLError):
        return f"{provider}: TLS error talking to the provider ({name})"
    if isinstance(exc, requests.exceptions.ProxyError):
        return f"{provider}: proxy error ({name})"
    if isinstance(exc, requests.ConnectionError):
        return f"{provider}: could not connect (network down, DNS failure or the provider is unreachable)"
    return f"{provider}: {name}"


def extract_domain_from_url(value: str) -> str:
    parsed = urlparse(value)
    return str(parsed.hostname or "").strip().lower()


def env_flag(name: str, default: bool = False) -> bool:
    value = str(os.environ.get(name, "")).strip().lower()
    if not value:
        return default
    return value in {"1", "true", "yes", "on"}
