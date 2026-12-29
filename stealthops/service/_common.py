"""Constants and module-level helpers shared by the service package (no StealthService here)."""

from __future__ import annotations

import hashlib
import json
import logging
import os
import re
import sys
from datetime import datetime, timezone
from typing import Any
from urllib.parse import urlparse

import requests

from stealthops import browser_profiles, fingerprints, psl

log = logging.getLogger("stealthops.service")
SCHEMA_VERSION = 1
TOR_MAX_AGE = 60.0                 # seconds a circuit check may be reused before an active op
DEFAULT_LIST_CAP = 50              # entities per page
BULK_MAX_TARGETS = 500
URLSCAN_RESULT_TTL = 7 * 86400    # a stored scan never changes
CT_MASS_ISSUANCE = 50              # >50 single-certificate names under one parent = on-demand TLS noise
URLSCAN_SCRIPT_MAX_BYTES = 1_000_000
URLSCAN_DECODED_CAP = 20           # decoded payloads per analysed body
URLSCAN_DECODED_CHARS = 1500
URLSCAN_INDICATOR_CAP = 50
URLSCAN_RESULT_LIST_CAP = 25
COMMON_SCRIPT_HOSTS = ("googletagmanager.com", "google-analytics.com", "gstatic.com", "googleapis.com",
                       "cdnjs.cloudflare.com", "cdn.jsdelivr.net", "code.jquery.com", "unpkg.com",
                       "connect.facebook.net", "static.cloudflareinsights.com", "challenges.cloudflare.com",
                       "www.google.com", "recaptcha.net", "hcaptcha.com", "bootstrapcdn.com")
_UUID_RE = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")
BULK_WORKERS = 3                   # targets in parallel (each runs its providers in parallel)
BULK_KEEP_JOBS = 20
# Provider calls one lookup spends when it isn't 1 (budget planning for bulk runs).
CALLS_PER_LOOKUP: dict[tuple[str, str], int] = {("censys", "domain"): 3, ("censys", "url"): 3}
BULK_GEO_PRIORITY = ["ipinfo", "shodan", "censys", "spur", "greynoise", "abuseipdb", "virustotal", "otx"]
BULK_DEFAULT_PROVIDERS = "virustotal,abuseipdb,greynoise,otx,ipinfo,spur"  # = bulk.TRIAGE_PRESET_PROVIDERS
MAX_LIST_CAP = 500
RESULT_LIST_CAP = 10               # items per list inside provider `data` (full set is in paged entities)
MAX_RESULT_BYTES = 40_000          # beyond this, provider data is summarized automatically
SHRINK_EXEMPT_TOOLS = {"evidence_get", "export"}  # return a capped body / a file path on purpose
LOW_VALUE_RRTYPES = {"SOA", "HINFO"}  # SOA serial churn, RFC 8482 HINFO answers
DEFAULT_FETCH_BYTES = 512 * 1024
MAX_FETCH_BYTES = 5 * 1024 * 1024
ASSET_MAX_BYTES = 20 * 1024 * 1024
VT_DOWNLOAD_DEFAULT_BYTES = 32 * 1024 * 1024
VT_DOWNLOAD_MAX_BYTES = 128 * 1024 * 1024
_SHODAN_BUDGET_HINT = ("Shodan search credits are budgeted per month (default 100, the dev plan). With a larger plan "
                       "set STEALTHOPS_BUDGET_SHODAN_SEARCH=month=<credits>; count_only=true and host history "
                       "cost nothing.")
_VT_BUDGET_HINT = ("The VirusTotal budget follows the keys' own daily quota (read from VirusTotal every 10 minutes): "
                   "every key has used its quota for today, or the quota couldn't be read and the public-API default "
                   "(4/minute, 500/day) applies. `providers` shows each key; STEALTHOPS_BUDGET_VIRUSTOTAL overrides.")
BODY_RETURN_LIMIT = 64 * 1024
FETCH_TIMEOUT = (15, 45)
MAX_REDIRECTS = 5
HISTORY_PROVIDERS = ("dnsdb", "validin", "mnemonic")
# A browser's whole header set (Tor Browser by default): the requests default is itself a fingerprint.
FETCH_HEADERS = browser_profiles.build()[0]
# Providers whose passive-only payload differs from a full run: cache those
# separately so a reduced payload never replaces a full one in the web/console.
_PASSIVE_VARIANT_SCOPES = {"viewdns"}
_TITLE_RE = re.compile(r"<title[^>]*>(.*?)</title>", re.I | re.S)
_HEADER_CHARSET = re.compile(r"charset\s*=\s*[\"']?\s*([A-Za-z0-9_.:-]+)", re.I)
_META_CHARSET = re.compile(rb"<meta[^>]+?charset\s*=\s*[\"']?\s*([A-Za-z0-9_.:-]+)", re.I)
def _codec(name: str | None) -> str | None:
    import codecs
    try:
        return codecs.lookup(str(name or "").strip()).name if name else None
    except LookupError:
        return None


def _decode_page(body: bytes, content_type: str = "", truncated: bool = False) -> tuple[str, dict[str, str]]:
    """Text of an HTML/text body: charset declared in the Content-Type header, else <meta charset>
    in the first 4 KB, else UTF-8 if the bytes are valid UTF-8, else a detected encoding, else
    UTF-8 with replacement.  (requests' ISO-8859-1 default for text/* garbles UTF-8 pages.)"""
    m = _HEADER_CHARSET.search(content_type or "")
    name, source = _codec(m.group(1)) if m else None, "content-type header"
    if not name:
        m = _META_CHARSET.search(body[:4096])
        name, source = (_codec(m.group(1).decode("ascii", "ignore")) if m else None), "meta charset"
    if not name:
        for cut in range(4 if truncated else 1):  # a cut-off body may end inside a multibyte character
            try:
                (body[:len(body) - cut] if cut else body).decode("utf-8")
                name, source = "utf-8", "valid utf-8"
                break
            except UnicodeDecodeError:
                continue
    if not name:
        try:
            from charset_normalizer import from_bytes
            best = from_bytes(body[:65536]).best()
            name, source = (_codec(best.encoding) if best else None), "detected"
        except Exception:
            name = None
    if not name:
        name, source = "utf-8", "fallback"
    return body.decode(name, errors="replace"), {"name": name, "source": source}


def _body_normalization(body: bytes) -> dict[str, Any]:
    """Hash of an HTML body without CDN-injected elements (fingerprints.normalize_body): always
    body_sha256_normalized (= the raw hash when nothing was removed); `normalized` when something
    was; cdn_rewrites for other rewrites seen; html_hash_normalized for Shodan when removed."""
    norm, removed, nbytes = fingerprints.normalize_body(body)
    out: dict[str, Any] = {"body_sha256_normalized": hashlib.sha256(norm).hexdigest()}
    if removed:
        out["normalized"] = {"removed": sorted(set(removed)), "elements_removed": len(removed),
                             "bytes_removed": nbytes, "note": fingerprints.NORMALIZE_NOTE}
        out["_html_hash_normalized"] = fingerprints.html_hash(norm)
    rewrites = fingerprints.cdn_rewrites(body)
    if rewrites:
        out["cdn_rewrites"] = rewrites
    return out


def _fetch_headers(user_agent: str | None, browser_profile: str | None = None,
                   headers: dict[str, str] | None = None, subresource: bool = False) -> dict[str, str]:
    return _fetch_profile(user_agent, browser_profile, headers, subresource)[0]


def _fetch_profile(user_agent: str | None, browser_profile: str | None = None,
                   headers: dict[str, str] | None = None,
                   subresource: bool = False) -> tuple[dict[str, str], dict[str, Any]]:
    """(ordered request headers, info) for an active fetch; ValueError on a refused value."""
    if headers is not None and not isinstance(headers, dict):
        raise ValueError("headers: a {name: value} mapping")
    return browser_profiles.build(browser_profile, user_agent, headers, subresource)


def _safe_filename(url: str, sha256: str) -> str:
    name = re.sub(r"[^A-Za-z0-9._-]", "_", os.path.basename(urlparse(url).path) or "")[:120].lstrip(".")
    return name or f"{sha256}.bin"


FETCH_ERROR_CLASSES = ("tor_unavailable", "connection_refused", "timeout", "tls_error", "unreachable",
                       "http_error", "error")
def _fetch_error_class(exc: BaseException) -> str:
    """Machine-readable class of a failed fetch through Tor (Tor's own SOCKS replies included:
    0x05 refused, 0x06 TTL expired = timeout, 0x04/0x03/0x01 = unreachable / exit couldn't connect)."""
    text = str(exc).lower()
    if isinstance(exc, requests.exceptions.SSLError) or "certificate verify failed" in text \
            or "sslerror" in text or "wrong version number" in text:
        return "tls_error"
    if isinstance(exc, requests.exceptions.TooManyRedirects):
        return "http_error"
    if isinstance(exc, requests.exceptions.Timeout) or "0x06" in text or "ttl expired" in text or "timed out" in text:
        return "timeout"
    if "0x05" in text or "connection refused" in text or "actively refused" in text:
        return "connection_refused"
    if any(m in text for m in ("0x04", "0x03", "0x02", "0x01", "unreachable", "general socks server failure",
                               "not allowed by ruleset")):
        return "unreachable"
    return "error"


def _peer_certificate(resp: Any) -> dict[str, Any] | None:
    """The server certificate of an HTTPS response that hasn't been read yet (subject, issuer,
    validity, SANs, SHA-256/SHA-1 of the DER): evidence, whether or not it was verified."""
    try:
        raw = getattr(resp, "raw", None)
        conn = getattr(raw, "_connection", None) or getattr(raw, "connection", None)
        sock = getattr(conn, "sock", None)
        der = sock.getpeercert(binary_form=True) if sock is not None else None
    except Exception:
        return None
    if not der:
        return None
    info: dict[str, Any] = {"sha256": hashlib.sha256(der).hexdigest(), "sha1": hashlib.sha1(der).hexdigest()}
    try:
        from cryptography import x509
        cert = x509.load_der_x509_certificate(der)
        info["subject"] = cert.subject.rfc4514_string()
        info["issuer"] = cert.issuer.rfc4514_string()
        info["self_signed"] = cert.subject == cert.issuer
        info["serial"] = format(cert.serial_number, "x")
        before = getattr(cert, "not_valid_before_utc", None) or cert.not_valid_before
        after = getattr(cert, "not_valid_after_utc", None) or cert.not_valid_after
        info["not_before"] = before.strftime("%Y-%m-%dT%H:%M:%SZ")
        info["not_after"] = after.strftime("%Y-%m-%dT%H:%M:%SZ")
        try:
            san = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
            info["san"] = ([str(v) for v in san.get_values_for_type(x509.DNSName)]
                           + [str(v) for v in san.get_values_for_type(x509.IPAddress)])
        except x509.ExtensionNotFound:
            pass
    except Exception as exc:  # unparseable certificate: the hashes still identify it
        info["parse_error"] = type(exc).__name__
    return info


_ASSET_RE = re.compile(
    r"""<(script|link|img|iframe|source|embed|form)\b[^>]*?\b(src|href|action|data-src)\s*=\s*["']([^"'>]+)["']""",
    re.I,
)
def _utcnow() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def _iso(ts: float | int | None) -> str | None:
    if not ts:
        return None
    return datetime.fromtimestamp(float(ts), timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def _cap_lists(obj: Any, cap: int, path: str, truncated: dict[str, int]) -> Any:
    """Return obj with every list longer than *cap* cut to its first *cap* items."""
    if isinstance(obj, dict):
        return {k: _cap_lists(v, cap, f"{path}.{k}" if path else str(k), truncated) for k, v in obj.items()}
    if isinstance(obj, list):
        items = [_cap_lists(v, cap, f"{path}[]", truncated) for v in obj]
        if len(items) > cap:
            truncated[path] = len(items)
            return items[:cap]
        return items
    return obj


_ENVELOPE_KEYS = {"schema_version", "tool", "target", "target_type", "defanged", "route", "results", "entities",
                  "entity_count", "warnings", "truncated", "truncated_fields", "next_offset", "quota",
                  "generated_at", "error", "case", "skipped", "summary"}
_BODY_KEYS = {"body", "body_text", "text", "dom", "content", "script", "decoded", "diff"}  # tools that exist to return text
SHRINK_STRING_CHARS = 1000
def _json_size(obj: Any) -> int:
    return len(json.dumps(obj, default=str))


def _cut_strings(obj: Any, limit: int, path: str, truncated: dict[str, int]) -> Any:
    if isinstance(obj, dict):
        return {k: v if k in _BODY_KEYS else _cut_strings(v, limit, f"{path}.{k}", truncated) for k, v in obj.items()}
    if isinstance(obj, list):
        return [_cut_strings(v, limit, f"{path}[]", truncated) for v in obj]
    if isinstance(obj, str) and len(obj) > limit:
        truncated[f"{path} (chars)"] = len(obj)
        return obj[:limit] + "..."
    return obj


def _fit_count(rows: list[Any], room: int) -> int:
    """How many leading rows fit in *room* bytes of JSON (at least 1)."""
    size, n = 2, 0
    for row in rows:
        size += _json_size(row) + 1
        if size > room and n:
            break
        n += 1
    return max(1, n)


SHODAN_API_INFO_TTL = 3600  # plan / query credits per key
CENSYS_CREDITS_TTL = 600    # Censys organization credit balance
CENSYS_LOW_CREDITS = 1000
STABLE_METHODS = (
    "lookup", "dns_history", "rdap_domain", "list_providers", "ns_lookup", "email_auth", "tor_status",
    "urlscan_search", "urlscan_result", "vt_relations", "reverse_lookup", "record_search", "ct_search",
    "shodan_search", "shodan_history", "censys_search", "censys_history", "censys_history_bulk", "censys_credits", "malware_family", "threat_actor", "malpedia_sample", "fingerprint_search", "bulk_lookup", "bulk_status", "baseline_check",
    "case_open", "case_close", "case_list", "case_show", "case_tag", "case_add", "export",
    "evidence_list", "evidence_get", "active_fetch", "asset_hash", "vt_download", "vt_file",
    "wayback_versions", "wayback_snapshot", "wayback_urls", "otx_pulse", "spur_tag", "asn_as_sets", "whois_history", "whois_history_bulk", "bazaar_file",
    "ha_file",
    "triage_file",
    "file_lookup",
    "similar_samples",
    "malware_contacts",
    "vt_relations_sweep",
    "registration_batches",
    "comove",
    "ns_comove",
    "vt_search",
)
def _read_user_env(names: set[str]) -> dict[str, str]:
    """User-level environment variables as stored now (Windows: HKCU\\Environment), so a long-running
    process sees keys set after it started.  Inside WSL the same store is read through interop
    (keystore.windows_user_env).  Empty elsewhere or on any error."""
    if not names:
        return {}
    if sys.platform != "win32":
        try:
            from stealthops import keystore
            return keystore.windows_user_env(names)
        except Exception:
            return {}
    try:
        import winreg
        out: dict[str, str] = {}
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, "Environment") as key:
            i = 0
            while True:
                try:
                    name, value, _ = winreg.EnumValue(key, i)
                except OSError:
                    break
                i += 1
                if name.upper() in names and isinstance(value, str) and value.strip():
                    out[name.upper()] = value.strip()
        return out
    except Exception:
        return {}


def _shrink_to_fit(out: dict[str, Any], offset: int, limit_bytes: int = MAX_RESULT_BYTES) -> dict[str, Any]:
    """Keep any tool result near limit_bytes: cap tool-specific lists, then long strings, then the
    entity page (next_offset moves back, nothing is lost: page on).  Each step is reported."""
    if _json_size(out) <= limit_bytes:
        return out
    before = _json_size(out)
    truncated = out.setdefault("truncated_fields", {})
    steps: list[str] = []
    for key in [k for k in out if k not in _ENVELOPE_KEYS] + ["results"]:
        capped = _cap_lists(out[key], RESULT_LIST_CAP, key, truncated)
        if capped != out[key]:
            out[key] = capped
            steps.append(f"lists in {key} cut to {RESULT_LIST_CAP}")
    if _json_size(out) > limit_bytes:
        for key in [k for k in out if k not in _ENVELOPE_KEYS - {"results"}]:
            out[key] = _cut_strings(out[key], SHRINK_STRING_CHARS, key, truncated)
        steps.append(f"strings over {SHRINK_STRING_CHARS} characters shortened")
    page = out.get("entities") or []
    if _json_size(out) > limit_bytes and len(page) > 5:
        while len(page) > 5 and _json_size({**out, "entities": page}) > limit_bytes:
            page = page[: max(5, len(page) // 2)]
        if len(page) < len(out["entities"]):
            out["entities"] = page
            out["next_offset"] = offset + len(page)
            truncated["entities"] = out.get("entity_count") or len(page)
            steps.append(f"entity page cut to {len(page)} (continue with offset={offset + len(page)})")
    if steps:
        out["truncated"] = True
        out.setdefault("warnings", []).append(
            f"result was {before // 1000} KB, shrunk to {_json_size(out) // 1000} KB: " + "; ".join(steps)
            + ". Use a smaller limit, offset paging, or the tool's summary/fields options for the rest.")
    return out


# Shared customer platforms missing from the PSL's private section (each customer gets <name>.<suffix>).
EXTRA_PLATFORM_SUFFIXES = ("edgeone.dev", "edgeone.app", "b-cdn.net", "trycloudflare.com", "ngrok-free.app",
                           "ngrok.app", "ngrok.io", "loca.lt", "serveo.net", "glitch.me", "repl.co", "replit.app")
def _platform_registrable(host: str) -> str | None:
    """Customer-level registrable name on a shared platform (PSL private section + extras), else None."""
    name = str(host or "").strip().strip(".").lower()
    for suffix in EXTRA_PLATFORM_SUFFIXES:
        if name.endswith("." + suffix):
            return name[: -len(suffix) - 1].rsplit(".", 1)[-1] + "." + suffix
    return psl.analyze(name).private_registrable


def _summarize_payload(payload: Any) -> Any:
    """Compact form of a provider payload: scalars kept, lists replaced by counts."""
    if not isinstance(payload, dict):
        return payload
    out: dict[str, Any] = {}
    for key, value in payload.items():
        if isinstance(value, list):
            out[f"{key}_count"] = len(value)
        elif isinstance(value, dict):
            out[f"{key}_keys"] = len(value)
        elif isinstance(value, str) and len(value) > 300:
            out[key] = value[:300] + "..."
        else:
            out[key] = value
    return out


def _partial_errors(payload: Any) -> dict[str, str]:
    """Sub-call failures a provider reported inside an otherwise successful payload."""
    if not isinstance(payload, dict):
        return {}
    found = {}
    for key, value in payload.items():
        if key == "error" or not value:
            continue
        if key.endswith("_error") or key in ("fallback_error",):
            found[key] = str(value)[:200]
    return found


def _collapse_low_value_rrsets(payload: Any) -> tuple[Any, dict[str, int]]:
    """Drop SOA/HINFO rows from passive-DNS rrset lists; return counts dropped."""
    if not isinstance(payload, dict):
        return payload, {}
    dropped: dict[str, int] = {}
    out = dict(payload)
    for key in ("rrsets", "subdomain_rrsets", "rdata_records", "history"):
        rows = out.get(key)
        if not isinstance(rows, list):
            continue
        kept = []
        for row in rows:
            rtype = str((row or {}).get("rrtype") or (row or {}).get("type") or "").upper() if isinstance(row, dict) else ""
            if rtype in LOW_VALUE_RRTYPES:
                dropped[rtype] = dropped.get(rtype, 0) + 1
            else:
                kept.append(row)
        out[key] = kept
    return out, dropped


def _ct_link(item: dict) -> str:
    """crt.sh page for a CT row (by SHA256 when the row came from Cert Spotter)."""
    if item.get("last_cert_sha256"):
        return f"https://crt.sh/?sha256={item['last_cert_sha256']}"
    return f"https://crt.sh/?id={item.get('last_cert_id')}"


def _has_list_data(payload: Any) -> bool:
    """Did any data arrive?  Lists that echo the request (`rrtype_filter`, `*_filter`) don't count: a typed
    DNSDB query that failed outright used to look like an empty partial answer."""
    return isinstance(payload, dict) and any(isinstance(v, list) and v for k, v in payload.items()
                                             if not str(k).endswith("_filter"))


_PROVIDER_DOMAIN_FIELDS = ("domain_name", "apex_domain", "registered_domain")
def _scope_warnings(host: str, results: dict[str, Any]) -> list[str]:
    """Flag provider data that describes a different registrable domain than the
    target's (e.g. the parent zone com.de for <name>.com.de)."""
    try:
        from stealthops import psl
        want = (psl.registration_domain(host) or "").lower()
    except Exception:
        return []
    out: list[str] = []
    for name, entry in results.items():
        data = (entry or {}).get("data")
        if not isinstance(data, dict):
            continue
        for field in _PROVIDER_DOMAIN_FIELDS:
            got = str(data.get(field) or "").strip().rstrip(".").lower()
            if got and want and got not in (want, host) and want.endswith("." + got):
                entry["registration_scope_warning"] = (
                    f"{name} reports {field}={got}, the parent zone of {want}: its registration fields "
                    f"describe {got}, not the target")
                out.append(f"{name}: {entry['registration_scope_warning']}")
                break
    return out


def _host(value: str) -> str:
    text = str(value or "").strip()
    if "://" in text:
        return (urlparse(text).hostname or "").lower()
    return text.split("/", 1)[0].lower().rstrip(".")
