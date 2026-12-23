"""Pivot hygiene for reverse_lookup / record_search (zero project imports, no network).

Some values are shared by millions of unrelated domains (registrar default
nameservers, big mail hosts) or are issued per domain (privacy-service
addresses), so a reverse lookup on them is noise or can only return the
domain you started from.  These helpers say so before credits are spent.
"""

from __future__ import annotations

import re

# Registrar / hosting / parking defaults and mass DNS hosts.  A single one of
# these as NS says nothing about who owns a domain.
SHARED_NS: dict[str, str] = {
    "registrar-servers.com": "Namecheap default DNS",
    "domaincontrol.com": "GoDaddy default DNS",
    "name-services.com": "eNom default DNS",
    "porkbun.com": "Porkbun default DNS",
    "dns-parking.com": "Hostinger default DNS",
    "googledomains.com": "Google Domains / Squarespace default DNS",
    "squarespacedns.com": "Squarespace default DNS",
    "wixdns.net": "Wix DNS",
    "dynadot.com": "Dynadot default DNS",
    "namebrightdns.com": "NameBright default DNS",
    "hostgator.com": "HostGator shared hosting",
    "bluehost.com": "Bluehost shared hosting",
    "websitewelcome.com": "HostGator/Bluehost shared hosting",
    "digitalocean.com": "DigitalOcean DNS",
    "linode.com": "Linode/Akamai DNS",
    "vultr.com": "Vultr DNS",
    "your-server.de": "Hetzner DNS",
    "ovh.net": "OVH DNS",
    "azure-dns.com": "Azure DNS", "azure-dns.net": "Azure DNS", "azure-dns.org": "Azure DNS",
    "azure-dns.info": "Azure DNS",
    "nsone.net": "NS1", "dynect.net": "Oracle Dyn", "ultradns.net": "UltraDNS", "ultradns.com": "UltraDNS",
    "akam.net": "Akamai DNS",
    "sedoparking.com": "Sedo parking", "bodis.com": "Bodis parking", "parkingcrew.net": "ParkingCrew parking",
    "above.com": "Above.com parking", "afternic.com": "Afternic parking", "dan.com": "Dan.com parking",
}
# Route 53 single servers host millions of zones; a full set of four is more distinctive.
_AWSDNS_RE = re.compile(r"(?i)^ns-\d+\.awsdns-\d+\.(?:com|net|org|co\.uk)$")
_CLOUDFLARE_RE = re.compile(r"(?i)^[a-z]+\.ns\.cloudflare\.com$")

SHARED_MX: dict[str, str] = {
    "registrar-servers.com": "Namecheap email forwarding",
    "privateemail.com": "Namecheap Private Email",
    "google.com": "Google Workspace / Gmail", "googlemail.com": "Google Workspace / Gmail",
    "outlook.com": "Microsoft 365", "mx.microsoft": "Microsoft 365",
    "secureserver.net": "GoDaddy email",
    "zoho.com": "Zoho Mail", "zoho.eu": "Zoho Mail", "zohomail.com": "Zoho Mail",
    "mx.cloudflare.net": "Cloudflare Email Routing",
    "improvmx.com": "ImprovMX forwarding", "forwardemail.net": "Forward Email",
    "mailgun.org": "Mailgun", "sendgrid.net": "SendGrid", "amazonses.com": "Amazon SES",
    "yandex.net": "Yandex Mail", "yandex.ru": "Yandex Mail", "mail.ru": "Mail.ru",
    "protonmail.ch": "Proton Mail", "messagingengine.com": "Fastmail",
    "pphosted.com": "Proofpoint", "mimecast.com": "Mimecast",
    "titan.email": "Titan Mail", "hostinger.com": "Hostinger Mail", "kundenserver.de": "IONOS Mail",
    "one.com": "one.com Mail", "ovh.net": "OVH Mail",
}

# CNAME targets that a platform gives EVERY customer (its shared entry host).  A per-customer
# target (<distribution>.cloudfront.net, <app>.azurewebsites.net, <user>.github.io,
# <site>.netlify.app) is a good pivot and is NOT listed.
SHARED_CNAME_HOSTS: dict[str, str] = {
    "shops.myshopify.com": "Shopify", "ghs.googlehosted.com": "Google Sites / Blogger",
    "ghs.google.com": "Google Sites / Blogger", "cname.vercel-dns.com": "Vercel",
    "apex-loadbalancer.netlify.com": "Netlify", "domains.tumblr.com": "Tumblr",
    "proxy-ssl.webflow.com": "Webflow", "proxy.webflow.com": "Webflow",
    "readthedocs.io": "Read the Docs", "hosting.gitbook.io": "GitBook",
    "custom.bigcommerce.com": "BigCommerce", "ext-cust.squarespace.com": "Squarespace",
    "ext-sq.squarespace.com": "Squarespace", "cname.wordpress.com": "WordPress.com",
}
SHARED_CNAME_SUFFIXES: dict[str, str] = {
    "wixdns.net": "Wix", "squarespace.com": "Squarespace", "unbouncepages.com": "Unbounce",
    "hubspot.net": "HubSpot", "zendesk.com": "Zendesk",
}

# Privacy services.  Per-domain addresses can only find the domain you started
# from; shared org names match millions of unrelated domains.
_PER_DOMAIN_EMAIL = (
    (re.compile(r"(?i)@withheldforprivacy\.com$"), "Withheld for Privacy (Namecheap) issues one address per domain"),
    (re.compile(r"(?i)@domainsbyproxy\.com$"), "Domains By Proxy (GoDaddy) issues one address per domain"),
    (re.compile(r"(?i)@contactprivacy\.com$"), "Contact Privacy (Tucows) issues one address per domain"),
    (re.compile(r"(?i)@privacyguardian\.org$"), "PrivacyGuardian (NameSilo) issues one address per domain"),
    (re.compile(r"(?i)@whoisguard\.com$"), "WhoisGuard issues one address per domain"),
    (re.compile(r"(?i)@(?:whoisprivacyprotect|privacyprotect|domainprivacygroup|identity-protect)\.(?:com|org)$"),
     "privacy-service address, issued per domain"),
)
_SHARED_WHOIS = re.compile(
    r"(?i)^\s*(?:redacted\s*for\s*privacy|data\s*redacted|not\s*disclosed|withheld\s*for\s*privacy(?:\s*ehf)?|"
    r"domains\s*by\s*proxy(?:,?\s*llc)?|contact\s*privacy\s*inc\.?|privacy\s*guardian|private\s*by\s*design(?:,?\s*llc)?|"
    r"whois\s*privacy(?:\s*protection\s*service)?|perfect\s*privacy(?:,?\s*llc)?|super\s*privacy\s*service.*|"
    r"domain\s*protection\s*services(?:,?\s*inc\.?)?|privacy\s*protect(?:\.org|,?\s*llc)|"
    r"identity\s*protection\s*service|registration\s*private|statutory\s*masking\s*enabled)\s*$")


def _suffix_match(host: str, table: dict[str, str]) -> str | None:
    host = str(host or "").strip().rstrip(".").lower()
    for suffix, label in table.items():
        if host == suffix or host.endswith("." + suffix):
            return label
    return None


def shared_host_warning(kind: str, host: str) -> str | None:
    """Why reverse-NS/MX on host is noise (or weak), else None."""
    host = str(host or "").strip().rstrip(".").lower()
    if kind == "ns":
        if _CLOUDFLARE_RE.match(host):
            return ("Cloudflare nameserver: Cloudflare reuses each name across many accounts; a single name is "
                    "noise and even a shared pair is weak alone")
        if _AWSDNS_RE.match(host):
            return "Route 53 nameserver: each one hosts millions of zones; only the full set of four is distinctive"
        label = _suffix_match(host, SHARED_NS)
        return f"{label} nameserver: shared by huge numbers of unrelated domains; results are noise" if label else None
    if kind == "mx":
        label = _suffix_match(host, SHARED_MX)
        return f"{label} mail host: shared by huge numbers of unrelated domains; results are noise" if label else None
    if kind == "cname":
        label = SHARED_CNAME_HOSTS.get(host) or _suffix_match(host, SHARED_CNAME_SUFFIXES)
        return (f"{label} entry host: every customer of the platform points here; results are noise"
                if label else None)
    return None


def shared_host_is_noise(kind: str, hosts: list[str]) -> bool:
    """True when reverse results on these hosts are noise, not just weak: any registrar-default /
    big-provider host, or a single Cloudflare / Route 53 name (a Cloudflare pair is only weak)."""
    hosts = [str(h or "").strip().rstrip(".").lower() for h in hosts]
    if kind == "cname":
        return any(shared_host_warning("cname", h) for h in hosts)
    table = SHARED_NS if kind == "ns" else SHARED_MX if kind == "mx" else {}
    if any(_suffix_match(h, table) for h in hosts):
        return True
    return kind == "ns" and len(hosts) == 1 and bool(_CLOUDFLARE_RE.match(hosts[0]) or _AWSDNS_RE.match(hosts[0]))


def whois_refusal(query: str) -> str | None:
    """Why a reverse-WHOIS on query is pointless (so no credits are spent), else None."""
    text = str(query or "").strip()
    for pattern, why in _PER_DOMAIN_EMAIL:
        if pattern.search(text):
            return f"{why}: a reverse WHOIS can only return the domain you found it on"
    if _SHARED_WHOIS.match(text):
        return "privacy-service or redaction placeholder: it matches millions of unrelated domains"
    if text.lower().startswith(("http://", "https://")):
        return "a contact-form URL, not a registrant value: nothing to search"
    return None


def split_hosts(query: str | list[str]) -> list[str]:
    """'ns1.x.com, ns2.x.com' / list -> cleaned unique host names."""
    items = query if isinstance(query, list) else re.split(r"[\s,;]+", str(query or ""))
    out: list[str] = []
    for item in items:
        host = str(item).strip().rstrip(".").lower()
        if host and host not in out:
            out.append(host)
    return out
