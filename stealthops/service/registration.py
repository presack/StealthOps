"""Registration (RDAP / WHOIS) normalization: pure functions, no network."""

from __future__ import annotations

import json
import re
from typing import Any

_DATE_RE = re.compile(r"(\d{4})-(\d{2})-(\d{2})(?:[T ](\d{2}):(\d{2})(?::(\d{2}))?)?")
_SOCKET_NOISE_RE = re.compile(
    r"socket not responding|getaddrinfo failed|\[errno -?\d+\]|connection (?:refused|reset)|timed out", re.I)
_EMAIL_FIND_RE = re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}")
_WFP_RE = re.compile(r"^([0-9a-f]{16,})\.protect@withheldforprivacy\.com$", re.I)
# Registrar privacy/proxy services: (service, text pattern over the record,
# e-mail pattern whose group 1 is a handle, handle scope).  A handle shared by
# two domains links them only if the service issues it per domain; "unverified"
# means we haven't confirmed how the service assigns it.
_PRIVACY_SERVICES: tuple[tuple[str, re.Pattern[str], re.Pattern[str] | None, str | None], ...] = (
    ("Withheld for Privacy (Namecheap)", re.compile(r"(?i)withheld\s*for\s*privacy"), _WFP_RE, "per-domain"),
    ("Private by Design (Porkbun)", re.compile(r"(?i)private\s*by\s*design|porkbun\.com/whois/contact"), None, None),
    ("WhoisGuard (Namecheap, before 2021)", re.compile(r"(?i)whois\s*guard"), None, None),
    ("Domains By Proxy (GoDaddy)", re.compile(r"(?i)domains\s*by\s*proxy"), None, None),
    ("Contact Privacy Inc. (Tucows)", re.compile(r"(?i)contact\s*privacy\s*inc|contactprivacy\.com"),
     re.compile(r"(?i)contact\s*privacy\s*inc\.?\s*customer\s*(\d{6,})"), "unverified"),
    ("PrivacyGuardian.org (NameSilo)", re.compile(r"(?i)privacyguardian\.org|privacy\s*guardian"),
     re.compile(r"(?i)^pw-([0-9a-f]{16,})@privacyguardian\.org$"), "unverified"),
    ("Domain Protection Services (Name.com)", re.compile(r"(?i)domain\s*protection\s*services"), None, None),
    ("Super Privacy Service (Dynadot)", re.compile(r"(?i)super\s*privacy\s*service"), None, None),
    ("Perfect Privacy (Network Solutions/Web.com)", re.compile(r"(?i)perfect\s*privacy,?\s*llc|perfectprivacy\.com"), None, None),
    ("PrivacyProtect.org", re.compile(r"(?i)privacy\s*protect(?:\.org|,\s*llc)"), None, None),
    ("Identity Protection Service", re.compile(r"(?i)identity\s*protection\s*service|identity-protect\.org"),
     None, None),
    ("Gandi contact relay", re.compile(r"(?i)contact\.gandi\.net"), None, None),
    ("Domain privacy service (generic)", re.compile(r"(?i)whois\s*privacy|privacy\s*service|domain\s*privacy"), None, None),
)
_REDACTION_RE = re.compile(r"(?i)redacted\s*for\s*privacy|data\s*redacted|redacted\s*for\s*gdpr|non-public\s*data")
_RAW_LIMIT = 6000
_TRACKER_ALT_PIVOTS = ("pivot on hash:<sha256 of the page or of a shared script/asset> (from active_fetch "
                       "asset_hash), page.title:\"<exact title>\", or domain:<known site> and compare the scans.")
def _contact_forms(record: dict[str, Any]) -> list[str]:
    """Web-form URLs that registrars put in contact e-mail fields (e.g. Porkbun)."""
    out: list[str] = []
    contacts = record.get("contacts") if isinstance(record.get("contacts"), dict) else {}
    for block in contacts.values():
        if not isinstance(block, dict):
            continue
        for key, value in block.items():
            text = str(value or "").strip()
            if "email" in str(key).lower() and text.lower().startswith(("http://", "https://")) and text not in out:
                out.append(text)
    for value in _as_list(record.get("emails")):
        text = str(value).strip()
        if text.lower().startswith(("http://", "https://")) and text not in out:
            out.append(text)
    return out


def privacy_service_name(text: str) -> str | None:
    """The privacy/proxy service a value (organization, e-mail or its domain) belongs to, else None."""
    value = str(text or "")
    return next((service for service, pattern, _h, _s in _PRIVACY_SERVICES if pattern.search(value)), None)


def _privacy_proxy(blob: str, emails: list[str], contact_forms: list[str]) -> dict[str, Any] | None:
    """Identify the privacy/proxy service and any handle it exposes."""
    text = blob + "\n" + "\n".join(emails) + "\n" + "\n".join(contact_forms)
    for service, pattern, handle_re, scope in _PRIVACY_SERVICES:
        if not pattern.search(text):
            continue
        handle = email_hit = None
        if handle_re is not None:
            for candidate in emails + [text]:
                m = handle_re.search(candidate)
                if m:
                    handle = m.group(1).lower()
                    email_hit = candidate if "@" in candidate and "\n" not in candidate else None
                    break
        if handle and scope == "per-domain":
            note = "this ID is issued per domain, not per account: only an identical ID links domains"
        elif handle:
            note = ("handle as published by the service; whether it is per domain or per account is unverified, "
                    "so treat a match as a lead")
        else:
            note = "this service exposes no per-domain or per-account handle: no clustering handle"
        return {"service": service, "id": handle, "id_scope": scope if handle else None, "email": email_hit,
                "contact_form": contact_forms[0] if contact_forms else None, "note": note}
    return None


def _as_list(value: Any) -> list[Any]:
    if value is None or value == "" or str(value) == "None":
        return []
    if isinstance(value, (list, tuple, set)):
        return [v for v in value if v is not None and str(v) not in ("", "None")]
    return [value]


def _iso_dates(value: Any) -> list[str]:
    """Every parseable date in value as ISO-8601 (placeholders like 0001-01-01 dropped)."""
    out: list[str] = []
    for item in _as_list(value):
        m = _DATE_RE.search(str(item))
        if not m or int(m.group(1)) < 1971:
            continue
        y, mo, d, hh, mm, ss = m.groups()
        iso = f"{y}-{mo}-{d}T{hh}:{mm}:{ss or '00'}Z" if hh else f"{y}-{mo}-{d}"
        if iso not in out:
            out.append(iso)
    return sorted(out)


def _clean_text(text: Any) -> tuple[str, list[str]]:
    """Strip socket/resolver error lines from raw WHOIS text; return (text, removed lines)."""
    kept, removed = [], []
    for line in str(text or "").splitlines():
        (removed if _SOCKET_NOISE_RE.search(line) else kept).append(line)
    return "\n".join(kept).strip(), [r.strip() for r in removed if r.strip()]


def normalize_registration(record: dict[str, Any]) -> tuple[dict[str, Any], list[str]]:
    """One stable schema for registration data from RDAP or port-43 WHOIS."""
    record = record or {}
    warnings: list[str] = []
    for key, value in record.items():
        if key.endswith("_warning") and value:
            warnings.append(str(value))
    raw, noise = _clean_text(record.get("raw_whois"))
    if noise:
        warnings.append("WHOIS transport errors: " + "; ".join(dict.fromkeys(noise))[:300])

    def first_str(key: str) -> str | None:
        values = _as_list(record.get(key))
        return str(values[0]).strip() if values else None

    dates: dict[str, Any] = {}
    for key, pick in (("creation_date", min), ("updated_date", max), ("expiration_date", max)):
        values = _iso_dates(record.get(key))
        dates[key] = pick(values) if values else None
        if len(values) > 1:
            dates[f"{key}_values"] = values  # registry and registrar disagree; all kept

    status = []
    for item in _as_list(record.get("status")):
        # "clientTransferProhibited https://icann.org/epp#..." (WHOIS) or
        # "server delete prohibited" (RDAP): drop the help URL, keep the phrase.
        token = re.sub(r"\s*\(?https?://\S+\)?", "", str(item)).strip()
        if token and token.lower() != "none" and token not in status:
            status.append(token)

    from stealthops import whois_history as wh
    tci = wh.parse_tci(raw)
    # TCI (.ru/.su/.рф) name servers carry glue: "ns1.x.ru. 192.0.2.1, 2001:db8::1" -> host only
    name_servers = sorted({h for h in (wh.tci_ns_host(ns) for ns in _as_list(record.get("name_servers"))) if h})

    # Emails from every field (contacts included) and the raw text.
    blob = json.dumps({k: v for k, v in record.items() if k not in ("raw_whois", "domain_whois_record")}, default=str) + "\n" + raw
    emails: list[str] = []
    for match in _EMAIL_FIND_RE.findall(blob):
        email = match.lower().strip(".")
        if email not in emails:
            emails.append(email)
    contact_forms = _contact_forms(record)
    privacy_proxy = _privacy_proxy(blob, emails, contact_forms)
    redacted = bool(_REDACTION_RE.search(blob))

    registrant = {k: first_str(src) for k, src in (
        ("name", "name"), ("organization", "org"), ("country", "country"), ("state", "state"))}
    registrant = {k: v for k, v in registrant.items() if v}
    registry_whois = None
    if tci:
        # RDAP has no registrant for TCI domains; the registry's own WHOIS text does.
        tci_reg = wh.tci_registrant(tci)
        if tci_reg and not (registrant.get("name") or registrant.get("organization")):
            registrant = {**tci_reg, **{k: v for k, v in registrant.items() if k not in ("name", "organization")}}
        registry_whois = {"registry": "TCI", **{k: tci[k] for k in ("state", "paid_till", "free_date",
                                                                    "admin_contact") if tci.get(k)}}
        if tci.get("admin_contact", "").lower().startswith(("http://", "https://")) \
                and tci["admin_contact"] not in contact_forms:
            contact_forms.append(tci["admin_contact"])
        if tci.get("state"):  # python-whois keeps "REGISTERED, DELEGATED, VERIFIED" as one string
            status = list(tci["state"])
        if not name_servers and tci.get("name_servers"):
            name_servers = sorted(set(tci["name_servers"]))
        if not dates.get("expiration_date") and tci.get("paid_till"):
            dates["expiration_date"] = _iso_dates(tci["paid_till"])[0] if _iso_dates(tci["paid_till"]) else None

    out: dict[str, Any] = {
        "domain": record.get("domain"),
        "domain_name": (first_str("domain_name") or record.get("domain") or "").lower() or None,
        "registrar": first_str("registrar"),
        "registrar_url": first_str("registrar_url"),
        "whois_server": first_str("whois_server"),
        **dates,
        "status": status,
        "name_servers": name_servers,
        "emails": emails,
        "privacy_proxy": privacy_proxy,
        "contact_forms": contact_forms,
        # Registry/registrar GDPR redaction: fields withheld, not a proxy service.
        "redacted_for_privacy": redacted,
        "registrant": registrant or None,
        "contacts": record.get("contacts") or None,
        **({"registry_whois": registry_whois} if registry_whois else {}),
        "source": "rdap" if "via RDAP" in str(record.get("whois_warning", "")) else "whois+rdap",
        "raw_whois": raw[:_RAW_LIMIT] + ("\n[truncated]" if len(raw) > _RAW_LIMIT else "") if raw else None,
    }
    return out, warnings
