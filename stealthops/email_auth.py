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
    # hosted SPF (macro includes such as %{i}._ip.%{h}._ehlo.%{d}._spf.vali.email): one include for all customers
    "vali.email": "Valimail (hosted SPF)", "valimail.com": "Valimail (hosted SPF)",
    "ondmarc.com": "Red Sift OnDMARC (hosted SPF)", "easydmarc.email": "EasyDMARC (hosted SPF)",
    "powerspf.com": "PowerDMARC (hosted SPF)", "dmarcly.com": "DMARCLY (hosted SPF)",
}

# Plain-language meanings: shown as hints (console), tooltips and a glossary (web), `meanings` (MCP).
MEANINGS: dict[str, str] = {
    "posture": "How easily mail can be forged in this domain's name, from the DMARC policy and the SPF ending.",
    "-all": "SPF fail: mail from servers not listed should be rejected.",
    "~all": "SPF softfail: mail from servers not listed is accepted but marked suspicious.",
    "?all": "SPF neutral: the record says nothing about servers not listed.",
    "+all": "SPF pass for everyone: any server on the internet may send as this domain (a red flag).",
    "no all term": "The SPF record has no ending: receivers treat unlisted servers as neutral.",
    "p=none": "DMARC monitoring only: mail failing the checks is delivered as normal; reports are still sent.",
    "p=quarantine": "DMARC quarantine: mail failing the checks goes to spam / junk.",
    "p=reject": "DMARC reject: mail failing the checks is refused.",
    "sp": "DMARC policy for subdomains (when absent, subdomains get the main policy p). sp=none leaves forged "
          "mail from subdomains undisturbed.",
    "pct": "Share of failing mail the DMARC policy applies to (100 = all).",
    "adkim": "DKIM alignment: r = relaxed (same organizational domain is enough), s = strict (exact domain).",
    "aspf": "SPF alignment: r = relaxed (same organizational domain is enough), s = strict (exact domain).",
    "rua": "Where receivers send daily aggregate DMARC reports: often a reporting service, sometimes the "
           "operator's own mailbox (a lead).",
    "ruf": "Where receivers send per-message failure reports (few receivers still send them).",
    "lookup terms": "SPF terms that each cost a DNS lookup (include, a, mx, ptr, exists, redirect). SPF allows "
                    "10 in total, nested includes counted; more makes the record fail.",
    "include": "Another domain's SPF record whose servers may also send: usually a mail service (shared by its "
               "customers), sometimes the operator's own infrastructure.",
    "macro": "An include with %{...} macros: a hosted SPF service answers per sending server; the include is the "
             "same for all its customers.",
    "redirect": "The whole SPF policy is taken from another domain's record.",
    "ip": "Addresses allowed to send directly; own ranges (not a mail service) are leads.",
    "TLS-RPT": "Where receivers report failed encrypted (TLS) deliveries to this domain's mail servers.",
    "MTA-STS": "The domain asks senders to require encrypted delivery to its mail servers (policy file not "
               "fetched: that would contact the domain).",
    "BIMI": "A brand logo some mail clients show next to authenticated mail; VMC = a certificate for the logo.",
    "DKIM": "The public key receivers use to check message signatures for this selector; 1024-bit keys are weak, "
            "2048 is normal. The same key on another domain is a strong link.",
    "DNSSEC": "Signed = the zone publishes signatures (a DS record at the parent); validated = the resolver checked "
              "them for this answer.",
    "Leads": "Values that point at the operator's own infrastructure rather than a shared mail service.",
    "try": "An exact search for this record on other domains (record_search): the same custom record elsewhere is "
           "a strong link.",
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
        if dmarc.get("sp") == "none":
            base += "; subdomains sp=none: forged mail from subdomains is not quarantined or rejected"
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
    out["meanings"] = meanings(out)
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
            out.append({"kind": "domain", "value": host, "why": "authorized sender (SPF include)"
                        + (", macro: per-sender check" if "%{" in host else ""),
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


def meanings(ea: dict[str, Any]) -> dict[str, str]:
    """MEANINGS entries for the terms present in this result (DNSSEC is added by the renderers)."""
    keys = ["posture"]
    dmarc, spf = ea.get("dmarc") or {}, ea.get("spf") or {}
    if dmarc:
        keys += [f"p={dmarc.get('p')}"] + [k for k in ("sp", "pct", "adkim", "aspf") if k in dmarc]
        keys += [k for k in ("rua", "ruf") if dmarc.get(k)]
    if spf:
        keys += [spf.get("all") or "no all term", "lookup terms"]
        if spf.get("includes"):
            keys.append("include")
        if any("%{" in h for h in spf.get("includes") or []):
            keys.append("macro")
        if spf.get("redirect"):
            keys.append("redirect")
        if spf.get("ip4") or spf.get("ip6"):
            keys.append("ip")
    keys += [label for label, key in (("TLS-RPT", "tls_rpt"), ("MTA-STS", "mta_sts"), ("BIMI", "bimi"),
                                      ("DKIM", "dkim")) if ea.get(key)]
    if any(not i.get("service") and i["kind"] in ("email", "domain") for i in ea.get("leads") or []):
        keys.append("Leads")
    if ea.get("record_searches"):
        keys.append("try")
    return {k: MEANINGS[k] for k in keys if k in MEANINGS}


def format_items(ea: dict[str, Any], full: bool = False) -> list[dict[str, Any]]:
    """The section as items {text, hint, indent}: hint = the MEANINGS text for the line (web tooltip)."""
    items: list[dict[str, Any]] = []

    def add(text: str, hint: str | None = None, indent: bool = False) -> None:
        items.append({"text": text, "hint": MEANINGS.get(hint or "", None), "indent": indent})
    add(f"Posture: {ea.get('posture') or '-'}", "posture")
    dmarc = ea.get("dmarc")
    if dmarc:
        parts = [f"p={dmarc.get('p') or '-'}"] + [f"{k}={dmarc[k]}" for k in ("sp", "pct", "adkim", "aspf") if k in dmarc]
        add("DMARC: " + " | ".join(parts) + ("  (inherited from " + str(dmarc.get("record_name") or "")
                                             .replace("_dmarc.", "") + ")" if dmarc.get("via_parent") else ""),
            f"p={dmarc.get('p')}")
        for label in ("rua", "ruf"):
            for uri in dmarc.get(label) or []:
                add(f"{label}: {uri.get('address') or uri.get('uri')}", label, True)
    else:
        add("DMARC: none")
    spf = ea.get("spf")
    if spf:
        add(f"SPF: {spf.get('all') or 'no all term'} | {spf.get('lookup_terms', 0)} lookup terms at top level"
            + (f" | {spf['multiple_records']} SPF records (invalid)" if spf.get("multiple_records") else ""),
            spf.get("all") or "no all term")
        for host in spf.get("includes") or []:
            service = service_for(host, SPF_SERVICES)
            add(f"include: {host}" + (f"  ({service})" if service else ""), "macro" if "%{" in host else "include", True)
        if spf.get("redirect"):
            add(f"redirect: {spf['redirect']}", "redirect", True)
        ranges = (spf.get("ip4") or []) + (spf.get("ip6") or [])
        if ranges:
            shown = ranges if full else ranges[:8]
            add("ip: " + ", ".join(shown) + (f" (+{len(ranges) - len(shown)} more)" if len(ranges) > len(shown) else ""),
                "ip", True)
    else:
        add("SPF: none")
    if ea.get("tls_rpt"):
        add("TLS-RPT: " + ", ".join(u.get("address") or u.get("uri") for u in ea["tls_rpt"].get("rua") or []), "TLS-RPT")
    if ea.get("mta_sts"):
        add(f"MTA-STS: present (id={ea['mta_sts'].get('id') or '-'}; policy file not fetched)", "MTA-STS")
    if ea.get("bimi"):
        add(f"BIMI: logo {ea['bimi'].get('logo_url') or '-'}"
            + (" | VMC " + ea["bimi"]["certificate_url"] if ea["bimi"].get("certificate_url") else ""), "BIMI")
    for item in ea.get("dkim") or []:
        if item.get("found") is False:
            add(f"DKIM {item['selector']}: not found", "DKIM")
        elif item.get("revoked"):
            add(f"DKIM {item['selector']}: key revoked (empty p=)", "DKIM")
        else:
            add(f"DKIM {item['selector']}: {item.get('key_type')} {item.get('key_bits') or '?'} bits"
                + (" (testing)" if item.get("testing") else "")
                + (f" | key sha256 {item['key_sha256']}" if item.get("key_sha256") else ""), "DKIM")
    own = [i for i in ea.get("leads") or [] if not i.get("service") and i["kind"] in ("email", "domain")]
    if own:
        add("Leads (not a shared mail service): " + ", ".join(i["value"] for i in own[:10]), "Leads")
    for query in ea.get("record_searches") or []:
        add(f'try: record txt "{query["value"]}"   ({query["why"]})', "try", True)
    for key, err in (ea.get("errors") or {}).items():
        add(f"{key}_error: {err}")
    return items


# The terms people most often forget get a short inline meaning in the console report.
_INLINE = {"-all": "fail: unlisted senders rejected", "~all": "softfail: unlisted senders accepted, marked",
           "?all": "neutral: no statement", "+all": "anyone may send: red flag",
           "none": "monitoring only", "quarantine": "failing mail to spam", "reject": "failing mail refused"}


def format_lines(ea: dict[str, Any], full: bool = False) -> list[str]:
    lines = []
    for item in format_items(ea, full):
        text = item["text"]
        if text.startswith("DMARC: p="):
            p = text[len("DMARC: p="):].split(" ", 1)[0]
            if p in _INLINE:
                text = text.replace(f"p={p}", f"p={p} ({_INLINE[p]})", 1)
        elif text.startswith("SPF: ") and text.split(" ", 2)[1] in _INLINE:
            term = text.split(" ", 2)[1]
            text = text.replace(term, f"{term} ({_INLINE[term]})", 1)
        lines.append(("  " if item["indent"] else "") + text)
    if full:
        present = meanings(ea)
        if present:
            lines.append("What these mean:")
            lines.extend(f"  {term}: {text}" for term, text in present.items() if term != "posture")
    return lines
