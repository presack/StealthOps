"""Historical WHOIS: provider-neutral snapshots, periods and changes.

Zero project imports, no network.  A provider turns its records into snapshots (``from_vt`` for
VirusTotal's historical_whois); ``summarize`` builds periods and changes from any provider's
snapshots, so a later DomainTools source can feed the same tool.

Snapshot shape::

    {"seen": ISO time the source captured it, "record_updated": ISO, "view": "registry" | "registrar",
     "registrar", "registrar_variants", "iana_id", "created", "creation_dates", "updated", "expires",
     "name_servers", "status", "dnssec",
     "contacts": {role: {field: {"value", "vt_hashed"?, "hash"?, "email_domain"?, "weak_pivot"?,
                                 "privacy_value"?, "variants"?}}},
     "redacted_fields": {role: [field, ...]}, "registrant_email_domain", "privacy": {...} | None}

VirusTotal specifics (checked against public domains on 2026-12-17):

* A record merges several WHOIS sources at one time: values are joined with " | " (registrar and
  registry spellings, both date formats).  Registry-only records ("registry" view) carry no contacts:
  a missing contact is "not in this view", never a change.
* Contact values are replaced with a 16-hex keyed hash (not a plain digest: it cannot be recomputed).
  E-mails keep the domain: ``<hash>s@<domain>`` (an empty domain = the value was not an address).
  The same input gives the same hash across domains, so redaction placeholders ("REDACTED FOR
  PRIVACY") hash to values shared by every domain: those are dropped into ``redacted_fields``.
"""

from __future__ import annotations

import csv
import re
import sys
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable

PrivacyFn = Callable[[str], "str | None"]

_SPLIT_RE = re.compile(r"\s*\|\s*")
_ROLE_RE = re.compile(r"(?i)^(registrant|admin|tech|billing)\s+(.+)$")
_HASH_RE = re.compile(r"^[0-9a-f]{16}$")
_EMAIL_HASH_RE = re.compile(r"^([0-9a-f]{16})s?@(.*)$")
_DATE_RE = re.compile(r"(\d{4})-(\d{2})-(\d{2})")
_HOST_RE = re.compile(r"^(?:[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9])?\.)+[a-z][a-z0-9-]{1,62}$")
# Plain-text redaction placeholders (registrars that VT did not hash, or older records).
_REDACTED_TEXT_RE = re.compile(
    r"(?i)redacted\s*for\s*privacy|data\s*redacted|redacted\s*for\s*gdpr|non-public\s*data|not\s*disclosed|"
    r"statutory\s*masking|please\s*query\s*the\s*rdap|select\s*request\s*email\s*form|gdpr\s*masked|"
    r"^redacted$|^withheld$|^data\s*protected$|^not\s*available")
# VirusTotal hashes of redaction placeholders: the same values on unrelated public domains with
# different registrars (seen 2026-12-17; registrant name / city / street / organization / e-mail).
KNOWN_PLACEHOLDER_HASHES = frozenset({
    "3432650ec337c945", "1f8f4166599d23ee", "3495bcf1839c6374", "fb6ff66ef97c0518", "f651612a2f356ad3",
    "2d8644446d24f14a",
})
# VirusTotal hashes of Withheld for Privacy's own contact values (organization, street, city, phone,
# postal code, state in its ehf and LLC eras), seen on a public domain 2026-12-17.  Every customer of
# the service shares them.  More are learned at runtime (service: privacy_hashes.json).
SEED_PRIVACY_HASHES: dict[str, str] = {h: "Withheld for Privacy (Namecheap)" for h in (
    "4b7a0912c26a13e2", "496a28c732190545", "c6523241936df1ba", "ddbf76e4e8cee320", "1c9a7bcdeaf95e9f",
    "f206c9d9737ad45d", "3e0204199d8ebf9c", "236112bcec420c35", "96706365bff7f8ea", "b93a374691efa66a",
    "9ac59f99cec77452", "8d6f419cbd7fe0f3",
)}
# PrivacyGuardian.org (NameSilo): organization, street and phone from the service's own domain record
# (2026-12-17).  Its state / city / postal code hashes are left out: they are the plain place values
# (the state hash also shows on unrelated registrants in that state).
SEED_PRIVACY_HASHES.update({h: "PrivacyGuardian.org (NameSilo)" for h in (
    "566bb814321610e4", "4450dc66882e5a1e", "4e9226e7e27a4c0c",
)})
# Free-mail providers: a shared registrant e-mail domain there is neither a privacy service nor a link.
FREEMAIL_DOMAINS = frozenset({
    "gmail.com", "googlemail.com", "outlook.com", "hotmail.com", "live.com", "msn.com", "yahoo.com", "ymail.com",
    "aol.com", "icloud.com", "me.com", "mac.com", "proton.me", "protonmail.com", "pm.me", "tutanota.com",
    "tuta.io", "gmx.com", "gmx.net", "gmx.de", "web.de", "mail.com", "yandex.com", "yandex.ru", "ya.ru",
    "mail.ru", "inbox.ru", "list.ru", "bk.ru", "rambler.ru", "qq.com", "163.com", "126.com", "sina.com",
    "foxmail.com", "naver.com", "zoho.com", "zohomail.com", "fastmail.com", "hushmail.com", "cock.li",
    "onionmail.org", "firemail.cc", "airmail.cc", "dnmx.org", "rediffmail.com", "seznam.cz", "op.pl", "wp.pl",
})


def is_freemail(domain: Any) -> bool:
    return str(domain or "").lower().rstrip(".") in FREEMAIL_DOMAINS
# Services that only forward or mask the e-mail address: the rest of the record is still the owner's.
EMAIL_ONLY_SERVICE_RE = re.compile(r"(?i)relay|forward")


def privacy_scope(service: str | None) -> str:
    """"email" for e-mail-only relays, "registrant" for proxies that replace the whole contact."""
    return "email" if service and EMAIL_ONLY_SERVICE_RE.search(service) else "registrant"


def _covered(item: dict[str, Any], scope: str) -> bool:
    """Is this value the privacy service's (given the service's scope)?"""
    if scope == "email":
        return "email_domain" in item
    return bool(item.get("vt_hashed") or item.get("email_domain"))


# E-mail domains whose name suggests a privacy / proxy / forwarding service we have not confirmed.
POSSIBLE_PRIVACY_RE = re.compile(r"(?i)whois|privacy|private|proxy|protect|guard|redact|anonym|masked|forward")
# Low-cardinality fields: an equal value on two domains says little (same state, same country).
WEAK_FIELDS = frozenset({"country", "state", "city", "postal_code", "phone_ext", "fax_ext"})
# Fields compared for registrant-contact changes (others are weak or too noisy).
CONTACT_CHANGE_FIELDS = ("organization", "name", "email")
PERIOD_FIELDS = CONTACT_CHANGE_FIELDS + ("country",)
_FIELD_ALIASES = {"organisation": "organization", "state_province": "state", "province": "state",
                  "postal_code": "postal_code", "postcode": "postal_code", "e_mail": "email"}
_REGISTRAR_SUFFIX_RE = re.compile(r"\b(inc|llc|ltd|limited|corp|corporation|co|sas|gmbh|bv|ag|sa|plc|pty|ehf)\b")


# ---------------------------------------------------------------------------- TCI registry (.ru / .su / .рф)

# The TCI registry publishes its own WHOIS format (person: / org: / paid-till: ...) and its RDAP
# carries no registrant.  "Private Person" is what the registry prints for EVERY individual
# registrant: not a privacy service and not a pivot.
TCI_TLDS = ("ru", "su", "xn--p1ai", "рф")
PRIVATE_PERSON_NOTE = ("individual registrant: the registry withholds an individual's details by default "
                       "(not a privacy service, and not a pivot: millions of domains show it)")
_TCI_MARK_RE = re.compile(r"(?im)^\s*(?:%\s*TCI Whois|source:\s*TCI\s*$)")
_TCI_LINE_RE = re.compile(r"(?m)^\s*(person|org|registrar|state|created|paid-till|free-date|admin-contact|"
                          r"taxpayer-id|nserver)\s*:\s*(.*?)\s*$")


def is_private_person(value: Any) -> bool:
    return str(value or "").strip().lower() == "private person"


def tci_ns_host(value: Any) -> str:
    """'ns1.example.ru. 192.0.2.1, 2001:db8::1' (TCI glue after the host) -> 'ns1.example.ru'."""
    parts = str(value or "").strip().split()
    return parts[0].rstrip(".,").lower() if parts else ""


def parse_tci(raw: Any) -> dict[str, Any] | None:
    """TCI registry WHOIS text -> its fields, or None when the text is not TCI's."""
    text = str(raw or "")
    if not _TCI_MARK_RE.search(text):
        return None
    out: dict[str, Any] = {}
    for key, value in _TCI_LINE_RE.findall(text):
        key = key.lower().replace("-", "_")
        if not value:
            continue
        if key == "nserver":
            host = tci_ns_host(value)
            if host and host not in out.setdefault("name_servers", []):
                out["name_servers"].append(host)
        elif key == "state":
            out["state"] = [p.strip() for p in value.split(",") if p.strip()]
        else:
            out.setdefault(key, value)
    return out


def tci_registrant(fields: dict[str, Any]) -> dict[str, Any] | None:
    """The registrant TCI published (person or org), tagged when it is the individual default."""
    org, person = fields.get("org"), fields.get("person")
    if not org and not person:
        return None
    reg: dict[str, Any] = {"source": "whois (TCI registry)"}
    if org:
        reg["organization"] = org
    if person:
        reg["name"] = person
    if fields.get("taxpayer_id"):
        reg["taxpayer_id"] = fields["taxpayer_id"]  # an organization's INN: a real identifier
    if is_private_person(person) and not org:
        reg.update(privacy_value=True, weak_pivot=True, registry_default=True, meaning=PRIVATE_PERSON_NOTE)
    return reg


# ---------------------------------------------------------------------------- parsing helpers

def _parts(value: Any) -> list[str]:
    if isinstance(value, list):
        items = [str(v) for v in value]
    else:
        items = _SPLIT_RE.split(str(value or ""))
    return list(dict.fromkeys(p.strip() for p in items if p and p.strip()))


def _iso(epoch: Any) -> str | None:
    try:
        if epoch in (None, ""):
            return None
        return datetime.fromtimestamp(int(epoch), timezone.utc).isoformat().replace("+00:00", "Z")
    except (TypeError, ValueError, OSError):
        return None


def _date(text: Any) -> str | None:
    s = str(text or "")
    m = _DATE_RE.search(s)
    if m:
        return f"{m.group(1)}-{m.group(2)}-{m.group(3)}"
    for fmt in ("%d-%b-%Y", "%d.%m.%Y", "%Y.%m.%d", "%Y/%m/%d"):
        try:
            return datetime.strptime(s.strip()[:11], fmt).strftime("%Y-%m-%d")
        except ValueError:
            continue
    return None


def _pick_date(values: list[str]) -> tuple[str | None, list[str]]:
    """(most common date, all distinct dates).  A tie goes to the last variant (the registry's)."""
    dates = [d for d in (_date(v) for v in values) if d]
    if not dates:
        return None, []
    counts = Counter(dates)
    best = max(range(len(dates)), key=lambda i: (counts[dates[i]], i))
    return dates[best], sorted(set(dates))


def _field_name(text: str) -> str:
    name = re.sub(r"[^a-z0-9]+", "_", text.lower()).strip("_")
    return _FIELD_ALIASES.get(name, name)


_REGISTRARS: dict[str, str] | None = None


def _registrars() -> dict[str, str]:
    """IANA registrar ID -> name (bundled resources/iana_registrars.csv, refreshed at release time)."""
    global _REGISTRARS
    if _REGISTRARS is None:
        base = Path(getattr(sys, "_MEIPASS", Path(__file__).resolve().parent))
        table: dict[str, str] = {}
        try:
            with open(base / "resources" / "iana_registrars.csv", encoding="utf-8", newline="") as fh:
                for row in csv.reader(line for line in fh if not line.startswith("#")):
                    if len(row) >= 2 and row[0].isdigit() and not row[1].lower().startswith("reserved"):
                        table[row[0]] = row[1]
        except OSError:
            pass
        _REGISTRARS = table
    return _REGISTRARS


def registrar_name(iana_id: Any) -> str | None:
    """Canonical registrar name for an IANA ID, else None."""
    return _registrars().get(str(iana_id or "").strip())


def norm_registrar(name: Any) -> str:
    text = re.sub(r"[^a-z0-9 ]+", " ", str(name or "").lower())
    return " ".join(_REGISTRAR_SUFFIX_RE.sub(" ", text).split())


def registrar_label(snap: dict[str, Any]) -> str | None:
    name = snap.get("registrar")
    if not name:
        return None
    return f"{name} (IANA {snap['iana_id']})" if snap.get("iana_id") else str(name)


def _registrar_key(snap: dict[str, Any]) -> str | None:
    if snap.get("iana_id"):
        return f"iana:{snap['iana_id']}"
    norm = norm_registrar(snap.get("registrar"))
    return f"name:{norm}" if norm else None


def _parse_value(field: str, text: str) -> dict[str, Any]:
    low = text.strip()
    if field == "email" or field.endswith("_email"):
        m = _EMAIL_HASH_RE.match(low.lower())
        if m:
            return {"value": low, "vt_hashed": True, "hash": m.group(1),
                    "email_domain": m.group(2).strip().lower().rstrip(".") or None}
        if "@" in low:
            return {"value": low, "email_domain": low.rsplit("@", 1)[1].strip().lower().rstrip(".") or None}
    if _HASH_RE.match(low.lower()):
        return {"value": low.lower(), "vt_hashed": True, "hash": low.lower()}
    return {"value": low}


def _is_placeholder(item: dict[str, Any], occurrences: Counter) -> bool:
    if item.get("vt_hashed"):
        h = item.get("hash")
        if h in KNOWN_PLACEHOLDER_HASHES or occurrences.get(h, 0) >= 3:
            return True
        if "email_domain" in item and not item.get("email_domain"):
            return True  # a hashed "e-mail" with no domain was not an address
        return False
    return bool(_REDACTED_TEXT_RE.search(str(item.get("value") or "")))


# ---------------------------------------------------------------------------- VirusTotal records

def from_vt(attrs: dict[str, Any], privacy_fn: PrivacyFn | None = None) -> dict[str, Any] | None:
    """One VirusTotal historical_whois record (its ``attributes``) -> snapshot, or None when empty."""
    wmap = attrs.get("whois_map") if isinstance(attrs.get("whois_map"), dict) else {}
    if not wmap:
        return None
    registrar_variants = _parts(wmap.get("Registrar") or attrs.get("registrar_name"))
    iana = next((p for p in _parts(wmap.get("Registrar IANA ID")) if p.isdigit()), None)
    created, creation_dates = _pick_date(_parts(wmap.get("Creation Date")))
    updated, _ = _pick_date(_parts(wmap.get("Updated Date")))
    expires, _ = _pick_date(_parts(wmap.get("Registry Expiry Date"))
                            or _parts(wmap.get("Registrar Registration Expiration Date"))
                            or _parts(wmap.get("Expiry Date")) or _parts(wmap.get("paid-till")))
    # TCI (.ru/.su/.рф) records carry glue after the host: "ns1.x.ru. 192.0.2.1, 2001:db8::1"
    ns = sorted({h for h in (tci_ns_host(p) for p in _parts(wmap.get("Name Server") or wmap.get("nserver")))
                 if _HOST_RE.match(h)})
    status = sorted({p.split()[0] for p in _parts(wmap.get("Domain Status")) if p.split()})
    dnssec = _parts(wmap.get("DNSSEC"))

    raw_fields: dict[str, dict[str, list[str]]] = {}
    for key, value in wmap.items():
        m = _ROLE_RE.match(str(key).strip())
        if m:
            role, field = m.group(1).lower(), _field_name(m.group(2))
        elif _field_name(str(key)) == "organization":  # IANA-style records ("organisation")
            role, field = "registrant", "organization"
        else:
            continue
        raw_fields.setdefault(role, {}).setdefault(field, []).extend(_parts(value))
    # TCI records name the registrant with bare "person" / "org" keys (no role prefix)
    tci_keys = {str(k).strip().lower(): v for k, v in wmap.items()}
    for key, field in (("org", "organization"), ("person", "name")):
        if _parts(tci_keys.get(key)) and field not in raw_fields.get("registrant", {}):
            raw_fields.setdefault("registrant", {})[field] = _parts(tci_keys.get(key))
    if attrs.get("registrant_country") and "country" not in raw_fields.get("registrant", {}):
        raw_fields.setdefault("registrant", {})["country"] = [str(attrs["registrant_country"])]

    parsed = {role: {field: [_parse_value(field, v) for v in dict.fromkeys(values)]
                     for field, values in fields.items()} for role, fields in raw_fields.items()}
    # A value under three or more different field names (name, city, street ...) is a placeholder; the
    # same organization repeated for registrant / admin / tech counts once.
    occurrences: Counter = Counter(h for h, _ in {(i["hash"], field) for fields in parsed.values()
                                                  for field, items in fields.items() for i in items
                                                  if i.get("hash")})
    contacts: dict[str, dict[str, Any]] = {}
    redacted: dict[str, list[str]] = {}
    for role, fields in parsed.items():
        for field, items in fields.items():
            real = [i for i in items if not _is_placeholder(i, occurrences)]
            if not real:
                redacted.setdefault(role, []).append(field)
                continue
            item = dict(real[0])
            if len(real) > 1:
                item["variants"] = [i["value"] for i in real[1:]]
            if field in WEAK_FIELDS:
                item["weak_pivot"] = True
            if field == "name" and is_private_person(item.get("value")):
                item.update(privacy_value=True, weak_pivot=True, registry_default=True,
                            meaning=PRIVATE_PERSON_NOTE)
            contacts.setdefault(role, {})[field] = item
    for role in redacted:
        redacted[role].sort()

    registrant = contacts.get("registrant") or {}
    email_domain = (registrant.get("email") or {}).get("email_domain")
    privacy = _privacy(contacts, privacy_fn)
    if privacy:
        # A proxy's record: every hashed value is the service's.  An e-mail relay: only the e-mail.
        privacy["scope"] = privacy_scope(privacy["service"])
        for fields in contacts.values():
            for item in fields.values():
                if _covered(item, privacy["scope"]):
                    item["privacy_value"] = True
    if privacy_fn is not None:
        for fields in contacts.values():
            for item in fields.values():
                if not item.get("vt_hashed") and privacy_fn(str(item.get("value") or "")):
                    item["privacy_value"] = True
    published = registrar_variants[0] if registrar_variants else None
    canonical = registrar_name(iana) or published
    possible = None
    if not privacy and email_domain and not is_freemail(email_domain):
        if POSSIBLE_PRIVACY_RE.search(email_domain):
            possible = {"email_domain": email_domain,
                        "basis": "the e-mail domain's name looks like a privacy / proxy service (unconfirmed)"}
        elif is_registrar_domain(email_domain, [canonical, *registrar_variants]):
            possible = {"email_domain": email_domain, "registrar_proxy_address": True,
                        "basis": "registrar proxy address: the registrant e-mail is at the registrar's own "
                                 "domain (its privacy or reseller address, unconfirmed)"}
        if possible:
            for item in registrant.values():
                if item.get("vt_hashed") or item.get("email_domain"):
                    item["possible_privacy"] = True
    tci_type = None
    if _parts(tci_keys.get("org")):
        tci_type = "organization"
    elif _parts(tci_keys.get("person")):
        tci_type = "individual"
    return {
        **({"registrant_type": tci_type} if tci_type else {}),
        "seen": _iso(attrs.get("first_seen_date")),
        "record_updated": _iso(attrs.get("last_updated")),
        "view": "registrar" if raw_fields else "registry",
        "registrar": canonical,
        "registrar_as_published": published if published != canonical else None,
        "registrar_variants": registrar_variants[1:] or None,
        "iana_id": iana,
        "created": created,
        "creation_dates": creation_dates if len(creation_dates) > 1 else None,
        "updated": updated,
        "expires": expires,
        "name_servers": ns,
        "status": status,
        "dnssec": dnssec or None,
        "contacts": contacts,
        "redacted_fields": redacted,
        "registrant_email_domain": email_domain,
        "privacy": privacy,
        "possible_privacy": possible,
    }


def is_registrar_domain(email_domain: Any, registrar_names: list[Any]) -> bool:
    """The registrar's name starts with the e-mail domain's label (brandreg.com -> "BrandReg Inc").  Only
    apex-looking domains (brandreg.com, brand.co.uk): a registrar's proxy address sits on its own domain,
    and a subdomain's middle label (mail.example.com) says nothing."""
    labels = str(email_domain or "").lower().rstrip(".").split(".")
    if len(labels) == 3 and labels[1] in _SECOND_LEVELS:
        labels = labels[:1] + [".".join(labels[1:])]
    if len(labels) != 2:
        return False
    label = re.sub(r"[^a-z0-9]", "", labels[0])
    if len(label) < 4:
        return False
    return any(re.sub(r"[^a-z0-9]", "", str(n or "").lower()).startswith(label) for n in registrar_names if n)


_SECOND_LEVELS = frozenset({"co", "com", "net", "org", "ac", "gov", "ltd", "plc"})


def _privacy(contacts: dict[str, dict[str, Any]], privacy_fn: PrivacyFn | None) -> dict[str, Any] | None:
    """The privacy service named by a visible value (e-mail domain first, then names)."""
    if privacy_fn is None:
        return None
    for role in ("registrant", "admin", "tech", "billing"):
        fields = contacts.get(role) or {}
        candidates = [("email domain", (fields.get("email") or {}).get("email_domain"))]
        for field in ("organization", "name", "street", "contact_url"):
            item = fields.get(field) or {}
            if not item.get("vt_hashed"):
                candidates.append((field, item.get("value")))
        for field, text in candidates:
            if not text:
                continue
            service = privacy_fn(str(text))
            if service:
                return {"service": service, "basis": f"{role} {field}: {text}"}
    return None


# ---------------------------------------------------------------------------- privacy hashes across snapshots

_PIVOT_ROLE_FIELDS = ("organization", "name", "email")


def learn_privacy(snapshots: list[dict[str, Any]]) -> dict[str, str]:
    """{hash: service} for hashed values of records whose privacy service is visible in that record
    (never from records only marked through a learned hash: no chains)."""
    out: dict[str, str] = {}
    for snap in snapshots:
        privacy = snap.get("privacy") or {}
        if not privacy.get("service") or privacy.get("learned"):
            continue
        scope = privacy.get("scope") or privacy_scope(privacy["service"])
        for fields in (snap.get("contacts") or {}).values():
            for field, item in fields.items():
                # Weak fields (state, city, postal code ...) are place values, not the service's own.
                if field in WEAK_FIELDS:
                    continue
                if item.get("vt_hashed") and item.get("hash") and _covered(item, scope):
                    out.setdefault(item["hash"], privacy["service"])
    return out


def apply_known_privacy(snapshots: list[dict[str, Any]], known: dict[str, str]) -> int:
    """Mark hashes known (anywhere) to be a privacy service's as privacy values in every snapshot; a
    record whose registrant organization / name / e-mail is such a hash gets that privacy service.
    Returns how many values were newly marked."""
    marked = 0
    for snap in snapshots:
        hits: list[tuple[str, str, str]] = []
        for role, fields in (snap.get("contacts") or {}).items():
            for field, item in fields.items():
                svc = known.get(str(item.get("hash") or ""))
                if not svc:
                    continue
                if not item.get("privacy_value"):
                    marked += 1
                item["privacy_value"] = True
                item["privacy_service"] = svc
                if role == "registrant" and field in _PIVOT_ROLE_FIELDS:
                    hits.append((field, item["hash"], svc))
        if hits and not snap.get("privacy"):
            field, h, svc = hits[0]
            scope = privacy_scope(svc)
            snap["privacy"] = {"service": svc, "basis": f"registrant {field} hash {h} is a known {svc} value",
                               "learned": True, "scope": scope}
            for fields in (snap.get("contacts") or {}).values():
                for item in fields.values():
                    if _covered(item, scope) and not item.get("privacy_value"):
                        item["privacy_value"] = True
                        marked += 1
    return marked


# ---------------------------------------------------------------------------- periods and changes

def _smooth(values: list[Any]) -> tuple[list[Any], int]:
    """Drop one-snapshot blips (A, B, A -> A, A, A): VT merges several sources per record, so a
    single record can list a stale or partial set."""
    out = list(values)
    blips = 0
    for i in range(1, len(out) - 1):
        if out[i] != out[i - 1] and out[i - 1] == values[i + 1] and out[i - 1] is not None:
            out[i] = out[i - 1]
            blips += 1
    return out, blips


def _day(iso: str | None) -> str | None:
    return iso[:10] if iso else None


def _registrant_values(snap: dict[str, Any]) -> dict[str, dict[str, Any]]:
    fields = (snap.get("contacts") or {}).get("registrant") or {}
    return {f: fields[f] for f in CONTACT_CHANGE_FIELDS if f in fields}


def summarize(snapshots: list[dict[str, Any]]) -> dict[str, Any]:
    """Periods (runs of the same registrar, creation date and name servers), changes and a summary."""
    snaps = sorted((s for s in snapshots if s and s.get("seen")), key=lambda s: s["seen"])
    if not snaps:
        return {"periods": [], "changes": [], "summary": {"snapshots": 0}}
    ns_seq, ns_blips = _smooth([tuple(s.get("name_servers") or ()) or None for s in snaps])
    created_seq, created_blips = _smooth([s.get("created") for s in snaps])
    reg_seq = [_registrar_key(s) for s in snaps]
    # Fill gaps (a record without NS / creation date / registrar) from the previous one.
    for seq in (ns_seq, created_seq, reg_seq):
        for i in range(1, len(seq)):
            if seq[i] is None:
                seq[i] = seq[i - 1]
    labels: dict[str, str] = {}
    for s, key in zip(snaps, reg_seq):
        if key and registrar_label(s):
            labels.setdefault(key, registrar_label(s) or "")

    periods: list[dict[str, Any]] = []
    changes: list[dict[str, Any]] = []
    prev_key: tuple | None = None
    for i, s in enumerate(snaps):
        key = (reg_seq[i], created_seq[i], ns_seq[i])
        if key != prev_key:
            if prev_key is not None:
                prev_seen = _day(snaps[i - 1]["seen"])
                between = {"seen": _day(s["seen"]), "previous_seen": prev_seen}
                if reg_seq[i] != prev_key[0]:
                    changes.append({"type": "registrar_transfer", **between,
                                    "from": labels.get(prev_key[0] or "", prev_key[0]),
                                    "to": labels.get(reg_seq[i] or "", reg_seq[i])})
                if created_seq[i] != prev_key[1]:
                    later = bool(created_seq[i] and prev_key[1] and created_seq[i] > prev_key[1])
                    changes.append({"type": "re_registered" if later else "creation_date_changed", **between,
                                    "from": prev_key[1], "to": created_seq[i],
                                    "note": ("the domain was dropped and registered again" if later else
                                             "creation date differs from earlier records (data correction "
                                             "or a source disagreement)")})
                if ns_seq[i] != prev_key[2]:
                    old, new = set(prev_key[2] or ()), set(ns_seq[i] or ())
                    changes.append({"type": "name_servers", **between, "added": sorted(new - old),
                                    "removed": sorted(old - new)})
            periods.append({"from": _day(s["seen"]), "to": _day(s["seen"]), "snapshots": 0,
                            "registrar": labels.get(reg_seq[i] or "", None), "iana_id": s.get("iana_id"),
                            "created": created_seq[i], "name_servers": list(ns_seq[i] or ()),
                            "privacy_services": [], "registrant": {}, "_snaps": []})
            prev_key = key
        p = periods[-1]
        p["to"] = _day(s["seen"])
        p["snapshots"] += 1
        p["_snaps"].append(s)
        if not p.get("iana_id") and s.get("iana_id"):
            p["iana_id"] = s["iana_id"]
        svc = (s.get("privacy") or {}).get("service")
        if svc and svc not in p["privacy_services"]:
            p["privacy_services"].append(svc)
        for field, item in ((s.get("contacts") or {}).get("registrant") or {}).items():
            if field not in PERIOD_FIELDS:
                continue
            values = p["registrant"].setdefault(field, [])
            if not any(v["value"] == item["value"] for v in values):
                values.append({k: v for k, v in item.items() if k != "variants"})
        if s.get("registrant_email_domain"):
            doms = p.setdefault("registrant_email_domains", [])
            if s["registrant_email_domain"] not in doms:
                doms.append(s["registrant_email_domain"])

    # Registrant contact and privacy changes: registrar-view records only (registry views have none).
    last_contact: dict[str, dict[str, Any]] = {}
    last_privacy: tuple[str | None, str | None] | None = None
    last_type: tuple[str, str | None] | None = None
    for s in snaps:
        if s.get("view") != "registrar":
            continue
        if s.get("registrant_type"):  # TCI: an individual ("Private Person") became an organization, or back
            if last_type and last_type[0] != s["registrant_type"]:
                changes.append({"type": "registrant_type", "seen": _day(s["seen"]), "previous_seen": last_type[1],
                                "from": last_type[0], "to": s["registrant_type"]})
            last_type = (s["registrant_type"], _day(s["seen"]))
        for field, item in _registrant_values(s).items():
            before = last_contact.get(field)
            if before and before["value"] != item["value"]:
                change = {"type": "registrant_contact", "field": f"registrant.{field}",
                          "seen": _day(s["seen"]), "previous_seen": before["_seen"],
                          "from": before["value"], "to": item["value"],
                          "vt_hashed": bool(item.get("vt_hashed") or before.get("vt_hashed")),
                          "privacy_value": bool(item.get("privacy_value") or before.get("privacy_value"))}
                if bool(item.get("vt_hashed")) != bool(before.get("vt_hashed")):
                    change["note"] = "one side is hashed and the other plain: this may be the same value"
                changes.append(change)
            last_contact[field] = dict(item, _seen=_day(s["seen"]))
        svc = (s.get("privacy") or {}).get("service")
        if not svc and not s.get("registrant_email_domain"):
            continue  # nothing visible to tell either way (e-mail redacted or missing)
        if last_privacy is not None and svc != last_privacy[0]:
            changes.append({"type": "privacy", "seen": _day(s["seen"]), "previous_seen": last_privacy[1],
                            "from": last_privacy[0], "to": svc})
        last_privacy = (svc, _day(s["seen"]))
    changes.sort(key=lambda c: (c.get("seen") or "", c["type"]))

    for p in periods:
        p.pop("_snaps")
        if not p["registrant"]:
            p.pop("registrant")
        if not p["privacy_services"]:
            p.pop("privacy_services")

    latest_created = created_seq[-1]
    first_of_reg = next((s for s, c in zip(snaps, created_seq) if c == latest_created), snaps[0])
    at_creation: dict[str, Any] | None = None
    if latest_created and registrar_label(first_of_reg):
        gap = _days_between(latest_created, _day(first_of_reg["seen"]))
        at_creation = {"registrar": registrar_label(first_of_reg), "created": latest_created,
                       "first_snapshot": _day(first_of_reg["seen"]), "days_after_creation": gap}
        if gap is not None and gap > 30:
            at_creation["note"] = (f"the first snapshot of this registration is {gap} days after creation: a "
                                   "transfer before it would not show here")
    services = sorted({(s.get("privacy") or {}).get("service") for s in snaps} - {None})
    summary = {
        "snapshots": len(snaps),
        "first_seen": _day(snaps[0]["seen"]),
        "last_seen": _day(snaps[-1]["seen"]),
        "created": latest_created,
        "current_registrar": labels.get(reg_seq[-1] or "", None),
        "earliest_registrar": labels.get(reg_seq[0] or "", None),
        "registrar_at_creation": at_creation,
        "registrar_transfers": sum(1 for c in changes if c["type"] == "registrar_transfer"),
        "re_registered": any(c["type"] == "re_registered" for c in changes),
        "name_server_changes": sum(1 for c in changes if c["type"] == "name_servers"),
        "privacy_services": services,
        "possible_privacy_email_domains": sorted({(x.get("possible_privacy") or {}).get("email_domain")
                                                  for x in snaps} - {None}),
        "current_name_servers": list(ns_seq[-1] or ()),
        "smoothed_blips": {"name_servers": ns_blips, "created": created_blips} if ns_blips or created_blips
        else None,
    }
    return {"periods": periods, "changes": changes, "summary": summary}


def norm_ns_filter(value: Any) -> list[str]:
    """Name-server suffixes from a list or comma/space separated text: lower-case, no dots or '*.'
    at the ends (ns1.example.net, example.net, *.example.net -> the last two match the same)."""
    items = value if isinstance(value, (list, tuple, set)) else re.split(r"[,\s]+", str(value or ""))
    out: list[str] = []
    for item in items:
        suffix = str(item or "").strip().lower().strip(".")
        suffix = suffix[2:] if suffix.startswith("*.") else suffix
        if suffix and suffix not in out:
            out.append(suffix)
    return out


def ns_matches(name_server: str, suffixes: list[str]) -> bool:
    ns = str(name_server or "").lower().rstrip(".")
    return any(ns == s or ns.endswith("." + s) for s in suffixes)


def registrars_on_ns(periods: list[dict[str, Any]], suffixes: list[str]) -> list[dict[str, Any]]:
    """Which registrar held the domain while it was delegated to name servers matching suffixes:
    one window per unbroken run of matching periods with the same registrar (IANA ID).
    from/to are the first/last snapshots seen; the true window can reach back to `after` (the last
    snapshot before it) and forward to `before` (the first snapshot after it)."""
    windows: list[dict[str, Any]] = []
    open_window: dict[str, Any] | None = None
    prev_to: str | None = None
    for p in periods:
        hits = sorted(n for n in p.get("name_servers") or [] if ns_matches(n, suffixes))
        key = p.get("iana_id") or p.get("registrar")
        if not hits:
            if open_window is not None:
                open_window["before"] = p.get("from")
            open_window = None
        elif open_window is not None and open_window["_key"] == key:
            open_window["to"] = p.get("to")
            open_window["snapshots"] += p.get("snapshots") or 0
            open_window["name_servers"] = sorted(set(open_window["name_servers"]) | set(hits))
            for svc in p.get("privacy_services") or []:
                if svc not in open_window["privacy_services"]:
                    open_window["privacy_services"].append(svc)
            if p.get("created") and p["created"] not in open_window["created"]:
                open_window["created"].append(p["created"])
        else:
            if open_window is not None:
                open_window["before"] = p.get("from")
            open_window = {"_key": key, "registrar": p.get("registrar"), "iana_id": p.get("iana_id"),
                           "from": p.get("from"), "to": p.get("to"), "after": prev_to, "before": None,
                           "snapshots": p.get("snapshots") or 0, "name_servers": hits,
                           "created": [p["created"]] if p.get("created") else [],
                           "privacy_services": list(p.get("privacy_services") or [])}
            windows.append(open_window)
        prev_to = p.get("to")
    for w in windows:
        w.pop("_key", None)
    if windows and periods and windows[-1]["before"] is None and windows[-1]["to"] == periods[-1].get("to"):
        windows[-1]["still_current"] = True  # the newest snapshot fetched still shows it
    return windows


def _days_between(a: str | None, b: str | None) -> int | None:
    try:
        return (datetime.strptime(str(b), "%Y-%m-%d") - datetime.strptime(str(a), "%Y-%m-%d")).days
    except (TypeError, ValueError):
        return None


def contact_pivots(snapshots: list[dict[str, Any]], include_privacy: bool = False) -> list[dict[str, Any]]:
    """Hashed / plain registrant values usable to compare domains: not placeholders, not weak, not a
    privacy service's (include_privacy keeps those, marked privacy_value + privacy_service, so a bulk
    job can report which service values its domains share).
    [{field, value, vt_hashed, first_seen, last_seen}]"""
    out: dict[tuple[str, str], dict[str, Any]] = {}
    for s in snapshots:
        for role in ("registrant",):
            for field, item in ((s.get("contacts") or {}).get(role) or {}).items():
                if field not in CONTACT_CHANGE_FIELDS or item.get("weak_pivot"):
                    continue
                if item.get("privacy_value") and not include_privacy:
                    continue
                value = item.get("hash") if field == "email" and item.get("hash") else item.get("value")
                if not value:
                    continue
                key = (f"{role}.{field}", str(value))
                row = out.setdefault(key, {"field": key[0], "value": key[1],
                                           "vt_hashed": bool(item.get("vt_hashed")),
                                           "first_seen": _day(s.get("seen")), "last_seen": _day(s.get("seen"))})
                if item.get("possible_privacy"):
                    row["possible_privacy"] = True
                if item.get("privacy_value"):
                    row["privacy_value"] = True
                    svc = item.get("privacy_service") or (s.get("privacy") or {}).get("service")
                    if svc:
                        row.setdefault("privacy_service", svc)
                day = _day(s.get("seen"))
                if day and (not row["first_seen"] or day < row["first_seen"]):
                    row["first_seen"] = day
                if day and (not row["last_seen"] or day > row["last_seen"]):
                    row["last_seen"] = day
    return sorted(out.values(), key=lambda r: (r["field"], r["value"]))
