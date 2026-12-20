"""Mail authentication records (SPF, DMARC, TLS-RPT, MTA-STS, BIMI, DKIM) read as investigation leads.

Zero project imports.  The point is not a "can this domain be spoofed" report but what the records
say about who runs the domain: a DMARC or TLS-RPT reporting mailbox the operator reads, SPF includes
and address ranges naming the sending infrastructure, a BIMI logo URL.  Values of big mail and DMARC
reporting services are shared by huge numbers of unrelated domains, so they are marked as noise; the
rest are leads, and an identical custom DMARC/SPF string on another domain is a strong link
(record_search finds it: `record_searches`).  Spoofing posture is one line, nothing more.
"""

from __future__ import annotations

import base64
import hashlib
import re
from typing import Any

# Sending services named by SPF include / redirect hosts (suffix match).  Their includes are shared
# by every customer: context, never a pivot.
SPF_SERVICES: dict[str, str] = {
    "google.com": "Google Workspace", "outlook.com": "Microsoft 365", "amazonses.com": "Amazon SES",
    "sendgrid.net": "SendGrid", "mailgun.org": "Mailgun", "mcsv.net": "Mailchimp",
    "mandrillapp.com": "Mailchimp Transactional", "sparkpostmail.com": "SparkPost", "mtasv.net": "Postmark",
    "mailjet.com": "Mailjet", "sendinblue.com": "Brevo", "brevo.com": "Brevo", "zendesk.com": "Zendesk",
    "salesforce.com": "Salesforce", "exacttarget.com": "Salesforce Marketing Cloud",
    "pardot.com": "Salesforce Pardot", "stspg-customer.com": "Atlassian Statuspage",
    "hubspotemail.net": "HubSpot", "freshdesk.com": "Freshdesk", "mimecast.com": "Mimecast",
    "pphosted.com": "Proofpoint", "zoho.com": "Zoho Mail", "zoho.eu": "Zoho Mail",
    "protonmail.ch": "Proton Mail", "secureserver.net": "GoDaddy", "messagingengine.com": "Fastmail",
    "emailsrvr.com": "Rackspace Email", "constantcontact.com": "Constant Contact", "shopify.com": "Shopify",
    "helpscoutemail.com": "Help Scout", "atlassian.net": "Atlassian", "icloud.com": "iCloud Mail",
    "ovh.com": "OVHcloud", "ionos.com": "IONOS", "hostinger.com": "Hostinger",
    "privateemail.com": "Namecheap Private Email", "smtp2go.com": "SMTP2GO",
    "elasticemail.net": "Elastic Email", "yandex.net": "Yandex Mail", "mail.ru": "Mail.ru",
    "qq.com": "Tencent Mail",
}

# DMARC / TLS-RPT report processors: a rua address there is the vendor's mailbox, not the operator's.
REPORT_SERVICES: dict[str, str] = {
    "dmarcian.com": "dmarcian", "dmarcian.eu": "dmarcian", "agari.com": "Agari", "vali.email": "Valimail",
    "valimail.com": "Valimail", "proofpoint.com": "Proofpoint", "mimecast.com": "Mimecast",
    "ondmarc.com": "Red Sift OnDMARC", "redsift.cloud": "Red Sift", "easydmarc.us": "EasyDMARC",
    "easydmarc.eu": "EasyDMARC", "easydmarc.com": "EasyDMARC", "dmarcanalyzer.com": "DMARC Analyzer",
    "postmarkapp.com": "Postmark", "uriports.com": "URIports", "powerdmarc.com": "PowerDMARC",
    "fraudmarc.com": "Fraudmarc", "cloudflare.net": "Cloudflare DMARC Management",
    "dmarc-report.com": "DMARC report service", "mxtoolbox.com": "MXToolbox", "sendmarc.com": "Sendmarc",
    "dmarcadvisor.com": "DMARC Advisor", "google.com": "Google", "microsoft.com": "Microsoft",
}

SPF_LOOKUP_TERMS = ("include", "a", "mx", "ptr", "exists", "redirect")
_TAG_SPLIT = re.compile(r"\s*;\s*")


def unquote_txt(raw: Any) -> str:
    """DoH / dnspython TXT data: quoted, long values split into several strings."""
    text = str(raw or "").strip()
    return re.sub(r'"\s+"', "", text).strip('"').strip()


def service_for(host: str, table: dict[str, str]) -> str | None:
    host = str(host or "").lower().rstrip(".")
    for suffix, name in table.items():
        if host == suffix or host.endswith("." + suffix):
            return name
    return None


def _tags(text: str) -> dict[str, str]:
    out: dict[str, str] = {}
    for part in _TAG_SPLIT.split(text.strip().strip(";")):
        key, sep, value = part.partition("=")
        if sep and key.strip():
            out[key.strip().lower()] = value.strip()
    return out


def _uris(value: str) -> list[dict[str, Any]]:
    """rua= / ruf= values: mailto:addr[!size] or https:// URIs."""
    out = []
    for raw in str(value or "").split(","):
        uri = raw.strip()
        if not uri:
            continue
        item: dict[str, Any] = {"uri": uri}
        if uri.lower().startswith("mailto:"):
            address = uri[7:].split("!", 1)[0].split("?", 1)[0].strip()
            item["address"] = address
            item["domain"] = address.rsplit("@", 1)[-1].lower() if "@" in address else ""
        elif uri.lower().startswith(("https://", "http://")):
            item["url"] = uri
            item["domain"] = re.sub(r"^https?://", "", uri, flags=re.I).split("/", 1)[0].split(":", 1)[0].lower()
        out.append(item)
    return out


def parse_spf(txts: list[Any]) -> dict[str, Any] | None:
    records = [t for t in (unquote_txt(r) for r in txts or []) if t.lower().startswith("v=spf1")]
    if not records:
        return None
    out: dict[str, Any] = {"record": records[0], "includes": [], "redirect": None, "ip4": [], "ip6": [],
                           "a": [], "mx": [], "exists": [], "ptr": False, "all": None, "lookup_terms": 0}
    if len(records) > 1:
        out["multiple_records"] = len(records)  # RFC 7208: permerror, receivers ignore SPF
    for term in records[0].split()[1:]:
        qualifier = term[0] if term[0] in "+-~?" else ""
        body = term[1:] if qualifier else term
        name, _, arg = body.partition(":")
        if "=" in name and not arg:
            name, _, arg = body.partition("=")
        name = name.lower()
        if name == "all":
            out["all"] = (qualifier or "+") + "all"
        elif name == "include" and arg:
            out["includes"].append(arg.lower().rstrip("."))
        elif name == "redirect" and arg:
            out["redirect"] = arg.lower().rstrip(".")
        elif name in ("ip4", "ip6") and arg:
            out[name].append(arg)
        elif name in ("a", "mx"):
            out[name].append(arg.lower().rstrip(".") if arg else "")
        elif name == "exists" and arg:
            out["exists"].append(arg)
        elif name == "ptr":
            out["ptr"] = True
        if name in SPF_LOOKUP_TERMS:
            out["lookup_terms"] += 1
    return out


def parse_dmarc(text: str) -> dict[str, Any]:
    tags = _tags(text)
    out: dict[str, Any] = {"record": text, "p": tags.get("p", "").lower() or None}
    for key in ("sp", "pct", "adkim", "aspf", "fo", "np"):
        if key in tags:
            out[key] = tags[key].lower() if key != "pct" else tags[key]
    out["rua"] = _uris(tags.get("rua", ""))
    out["ruf"] = _uris(tags.get("ruf", ""))
    return out


def parse_tlsrpt(text: str) -> dict[str, Any]:
    return {"record": text, "rua": _uris(_tags(text).get("rua", ""))}


def parse_mtasts(text: str) -> dict[str, Any]:
    return {"record": text, "id": _tags(text).get("id")}


def parse_bimi(text: str) -> dict[str, Any]:
    tags = _tags(text)
    return {"record": text, "logo_url": tags.get("l") or None, "certificate_url": tags.get("a") or None}


def parse_dkim(selector: str, text: str) -> dict[str, Any]:
    tags = _tags(text)
    out: dict[str, Any] = {"selector": selector, "record": text[:300], "key_type": (tags.get("k") or "rsa").lower()}
    key_b64 = re.sub(r"\s+", "", tags.get("p", ""))
    if not key_b64:
        out["revoked"] = True
        return out
    try:
        der = base64.b64decode(key_b64 + "=" * (-len(key_b64) % 4))
    except Exception:
        out["key_error"] = "public key is not valid base64"
        return out
    out["key_sha256"] = hashlib.sha256(der).hexdigest()
    try:
        from cryptography.hazmat.primitives.serialization import load_der_public_key
        out["key_bits"] = getattr(load_der_public_key(der), "key_size", None)
    except Exception:
        pass
    if "y" in str(tags.get("t", "")).lower().split(":"):
        out["testing"] = True
    return out


def _first(records: list[str], prefix: str) -> str | None:
    for text in records:
        if text.lower().replace(" ", "").startswith(prefix):
            return text
    return None


def posture(spf: dict | None, dmarc: dict | None) -> str:
    """One line on how easily the domain's name can be forged in mail."""
    if not dmarc or not dmarc.get("p"):
        base = "no DMARC record: receivers apply no policy to forged mail from this domain"
    elif dmarc["p"] == "none":
        base = "DMARC p=none: monitoring only, forged mail is not rejected"
    else:
        pct = dmarc.get("pct")
        base = f"DMARC p={dmarc['p']}" + (f" for {pct}% of failing mail" if pct and pct != "100" else "")
    if spf and spf.get("all") == "+all":
        base += "; SPF +all lets any server send as this domain"
    elif not spf:
        base += "; no SPF record"
    return base


def build(domain: str, apex_txt: list[Any], records: dict[str, Any]) -> dict[str, Any]:
    """records: {"dmarc": {"name", "txt", "via_parent"}, "tls_rpt": {...}, "mta_sts": {...}, "bimi": {...},
    "dkim": [{"selector", "txt"}], "errors": {...}}; each txt a list of raw TXT values (None = not queried)."""
    def texts(key: str) -> list[str]:
        return [unquote_txt(t) for t in (records.get(key) or {}).get("txt") or []]

    out: dict[str, Any] = {"domain": domain, "spf": parse_spf(apex_txt)}
    dmarc_text = _first(texts("dmarc"), "v=dmarc1")
    out["dmarc"] = parse_dmarc(dmarc_text) if dmarc_text else None
    if out["dmarc"]:
        out["dmarc"]["record_name"] = (records.get("dmarc") or {}).get("name")
        if (records.get("dmarc") or {}).get("via_parent"):
            out["dmarc"]["via_parent"] = True   # a subdomain without its own record inherits the org domain's
    tls_text = _first(texts("tls_rpt"), "v=tlsrptv1")
    out["tls_rpt"] = parse_tlsrpt(tls_text) if tls_text else None
    sts_text = _first(texts("mta_sts"), "v=stsv1")
    out["mta_sts"] = parse_mtasts(sts_text) if sts_text else None
    bimi_text = _first(texts("bimi"), "v=bimi1")
    out["bimi"] = parse_bimi(bimi_text) if bimi_text else None
    dkim = []
    for item in records.get("dkim") or []:
        text = _first([unquote_txt(t) for t in item.get("txt") or []], "v=dkim1") or next(
            (unquote_txt(t) for t in item.get("txt") or [] if "p=" in unquote_txt(t)), None)
        dkim.append(parse_dkim(item["selector"], text) if text else {"selector": item["selector"], "found": False})
    if dkim:
        out["dkim"] = dkim
    out["posture"] = posture(out["spf"], out["dmarc"])
    out["leads"] = leads(out)
    out["record_searches"] = record_searches(out)
    if records.get("errors"):
        out["errors"] = dict(records["errors"])
    return out


def _own(domain: str, host: str) -> bool:
    host, domain = host.lower().rstrip("."), domain.lower().rstrip(".")
    return host == domain or host.endswith("." + domain) or domain.endswith("." + host)


def leads(ea: dict[str, Any]) -> list[dict[str, Any]]:
    """What the records point at, each with why it matters and whether it is a shared service."""
    domain = str(ea.get("domain") or "")
    out: list[dict[str, Any]] = []

    def report_uris(uris: list[dict[str, Any]], what: str) -> None:
        for item in uris:
            host = item.get("domain") or ""
            service = service_for(host, REPORT_SERVICES)
            extra = {"service": service} if service else {}
            if item.get("address"):
                out.append({"kind": "email", "value": item["address"], "why": f"receives {what}", **extra})
            if host and not _own(domain, host):
                out.append({"kind": "domain", "value": host, "why": f"mail domain receiving {what}", **extra})
            if item.get("url"):
                out.append({"kind": "url", "value": item["url"], "why": f"receives {what}", **extra})

    dmarc = ea.get("dmarc") or {}
    report_uris(dmarc.get("rua") or [], "DMARC aggregate reports (rua)")
    report_uris(dmarc.get("ruf") or [], "DMARC failure reports (ruf)")
    report_uris((ea.get("tls_rpt") or {}).get("rua") or [], "TLS-RPT reports")
    spf = ea.get("spf") or {}
    for host in list(spf.get("includes") or []) + ([spf["redirect"]] if spf.get("redirect") else []):
        service = service_for(host, SPF_SERVICES)
        if not _own(domain, host):
            out.append({"kind": "domain", "value": host, "why": "authorized sender (SPF include)",
                        **({"service": service} if service else {})})
    for host in (spf.get("a") or []) + (spf.get("mx") or []):
        if host and not _own(domain, host):
            out.append({"kind": "domain", "value": host, "why": "authorized sender (SPF a/mx host)",
                        **({"service": service_for(host, SPF_SERVICES)} if service_for(host, SPF_SERVICES) else {})})
    for rng in (spf.get("ip4") or []) + (spf.get("ip6") or []):
        out.append({"kind": "ip" if "/" not in rng else "network", "value": rng,
                    "why": "authorized sending address (SPF ip4/ip6)"})
    bimi = ea.get("bimi") or {}
    for key, what in (("logo_url", "BIMI logo"), ("certificate_url", "BIMI certificate (VMC)")):
        if bimi.get(key):
            out.append({"kind": "url", "value": bimi[key], "why": f"{what} (never fetched)"})
    seen: set[tuple[str, str]] = set()
    unique = []
    for item in out:
        key = (item["kind"], item["value"].lower())
        if key not in seen:
            seen.add(key)
            unique.append(item)
    return unique


def record_searches(ea: dict[str, Any]) -> list[dict[str, str]]:
    """Exact-record searches worth running: only when the record carries the operator's own values."""
    out = []
    dmarc = ea.get("dmarc") or {}
    custom_rua = [u for u in (dmarc.get("rua") or []) + (dmarc.get("ruf") or [])
                  if u.get("address") and not service_for(u.get("domain") or "", REPORT_SERVICES)]
    if dmarc.get("record") and custom_rua and not dmarc.get("via_parent"):
        out.append({"tool": "record_search", "kind": "txt", "value": dmarc["record"],
                    "why": "the same DMARC record with this reporting mailbox on another domain"})
    spf = ea.get("spf") or {}
    custom = [h for h in spf.get("includes") or [] if not service_for(h, SPF_SERVICES)
              and not _own(str(ea.get("domain") or ""), h)]
    if spf.get("record") and (custom or spf.get("ip4") or spf.get("ip6")):
        out.append({"tool": "record_search", "kind": "txt", "value": spf["record"],
                    "why": "the same SPF record (own includes / addresses) on another domain"})
    return out


def entities(ea: dict[str, Any], target: str) -> list[dict[str, Any]]:
    """Entity dicts (the shape entities._entity makes) for addresses, hosts and single IPs; ranges and
    URLs stay in leads.  Shared mail / report services are noise."""
    out = []
    for item in ea.get("leads") or []:
        kind = item["kind"]
        if kind not in ("email", "domain", "ip"):
            continue
        entity = {"type": kind, "value": item["value"].lower() if kind != "email" else item["value"],
                  "source": "dns", "relation": f"{item['why']} for {target}"}
        if item.get("service"):
            entity["noise"] = "mail_service"
            entity["noise_reason"] = f"{item['service']}: shared by its customers"
        out.append(entity)
    return out


def format_lines(ea: dict[str, Any], full: bool = False) -> list[str]:
    lines = [f"Posture: {ea.get('posture') or '-'}"]
    dmarc = ea.get("dmarc")
    if dmarc:
        parts = [f"p={dmarc.get('p') or '-'}"] + [f"{k}={dmarc[k]}" for k in ("sp", "pct", "adkim", "aspf") if k in dmarc]
        lines.append("DMARC: " + " | ".join(parts) + ("  (inherited from " + str(dmarc.get("record_name") or "")
                                                    .replace("_dmarc.", "") + ")" if dmarc.get("via_parent") else ""))
        for label in ("rua", "ruf"):
            for uri in dmarc.get(label) or []:
                lines.append(f"  {label}: {uri.get('address') or uri.get('uri')}")
    else:
        lines.append("DMARC: none")
    spf = ea.get("spf")
    if spf:
        lines.append(f"SPF: {spf.get('all') or 'no all term'} | {spf.get('lookup_terms', 0)} lookup terms at top level"
                     + (f" | {spf['multiple_records']} SPF records (invalid)" if spf.get("multiple_records") else ""))
        for host in spf.get("includes") or []:
            lines.append(f"  include: {host}")
        if spf.get("redirect"):
            lines.append(f"  redirect: {spf['redirect']}")
        ranges = (spf.get("ip4") or []) + (spf.get("ip6") or [])
        if ranges:
            shown = ranges if full else ranges[:8]
            lines.append("  ip: " + ", ".join(shown) + (f" (+{len(ranges) - len(shown)} more)" if len(ranges) > len(shown) else ""))
    else:
        lines.append("SPF: none")
    if ea.get("tls_rpt"):
        lines.append("TLS-RPT: " + ", ".join(u.get("address") or u.get("uri") for u in ea["tls_rpt"].get("rua") or []))
    if ea.get("mta_sts"):
        lines.append(f"MTA-STS: present (id={ea['mta_sts'].get('id') or '-'}; policy file not fetched)")
    if ea.get("bimi"):
        lines.append(f"BIMI: logo {ea['bimi'].get('logo_url') or '-'}"
                     + (" | VMC " + ea["bimi"]["certificate_url"] if ea["bimi"].get("certificate_url") else ""))
    for item in ea.get("dkim") or []:
        if item.get("found") is False:
            lines.append(f"DKIM {item['selector']}: not found")
        elif item.get("revoked"):
            lines.append(f"DKIM {item['selector']}: key revoked (empty p=)")
        else:
            lines.append(f"DKIM {item['selector']}: {item.get('key_type')} {item.get('key_bits') or '?'} bits"
                         + (" (testing)" if item.get("testing") else "")
                         + (f" | key sha256 {item['key_sha256']}" if item.get("key_sha256") else ""))
    own = [i for i in ea.get("leads") or [] if not i.get("service") and i["kind"] in ("email", "domain")]
    if own:
        lines.append("Leads (not a shared mail service): " + ", ".join(i["value"] for i in own[:10]))
    for query in ea.get("record_searches") or []:
        lines.append(f'  try: record txt "{query["value"]}"   ({query["why"]})')
    for key, err in (ea.get("errors") or {}).items():
        lines.append(f"{key}_error: {err}")
    return lines
