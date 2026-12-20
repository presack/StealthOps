"""Noise detection for passive results (roadmap F).  Zero project imports.

Two kinds of noise mislead infrastructure pivots:

1. Wildcard DNS: `*.example.com` answers for every label, so passive DNS
   and scanners fill up with names (often random labels) that all share the
   wildcard's IPs.  Those subdomain -> IP links say nothing about real hosts.
2. Shared infrastructure: an IP on a CDN or mass shared hosting serves
   thousands of unrelated sites, so reverse-IP / co-hosting results there are
   not evidence of a relationship.

`assess()` looks only at provider payloads already fetched (no network), and
returns a `noise` block plus a function to tag the entities it affects.
"""

from __future__ import annotations

import ipaddress
import math
import os
import re
import sys
from collections import Counter
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

# CDN / reverse-proxy / large shared-platform ASNs.  An IP here is shared by
# many unrelated customers.
CDN_ASNS: dict[int, str] = {
    13335: "Cloudflare", 209242: "Cloudflare (Spectrum)", 20940: "Akamai", 16625: "Akamai", 32787: "Akamai (Prolexic)",
    54113: "Fastly", 19551: "Imperva Incapsula", 30148: "Sucuri", 200325: "BunnyCDN", 60068: "CDN77/DataCamp",
    20446: "StackPath/Highwinds", 33438: "StackPath", 36459: "GitHub Pages", 15133: "Edgecast/Edgio",
    22822: "Limelight/Edgio",
}
# Deliberately NOT listed: cloud/VPS providers (AWS, Google Cloud, Azure, Hetzner,
# OVH, DigitalOcean...).  Their IPs are usually dedicated to one customer and
# are real attacker infrastructure; mass shared hosting is caught by the
# co-hosting count instead.  (CloudFront and Azure Front Door share AS16509 /
# AS8075 with dedicated hosts, so they are matched by name only.)
_CDN_NAME_RE = re.compile(
    r"(?i)\b(cloudflare|akamai|fastly|cloudfront|incapsula|imperva|sucuri|bunny ?cdn|cdn77|stackpath|highwinds|"
    r"edgecast|limelight|edgio|azure front ?door)\b")
# Cloudflare publishes its ranges (cloudflare.com/ips, snapshot 2026-12-05);
# used when no provider reported the IP's ASN (e.g. historical IPs).
_CLOUDFLARE_NETS = tuple(ipaddress.ip_network(n) for n in (
    "173.245.48.0/20", "103.21.244.0/22", "103.22.200.0/22", "103.31.4.0/22", "141.101.64.0/18",
    "108.162.192.0/18", "190.93.240.0/20", "188.114.96.0/20", "197.234.240.0/22", "198.41.128.0/17",
    "162.158.0.0/15", "104.16.0.0/13", "104.24.0.0/14", "172.64.0.0/13", "131.0.72.0/22",
    "2400:cb00::/32", "2606:4700::/32", "2803:f800::/32", "2405:b500::/32", "2405:8100::/32",
    "2a06:98c0::/29", "2c0f:f248::/32",
))
# Co-hosting counts above this mean mass shared hosting even off-CDN.
SHARED_HOSTING_THRESHOLD = 200
# Subdomain lists that come back at exactly a known provider cap are truncated
# (and on wildcard domains, usually by junk names).
PROVIDER_LIST_CAPS: dict[str, set[int]] = {
    "securitytrails": {2000, 10000}, "validin": {250}, "dnsdb": {60, 500}, "dnsdumpster": {50, 200},
}
_PROBE_LABEL_RE = re.compile(r"(?i)^(?:notexist|nonexist|doesnotexist|wildcard|random|test-?wildcard|nxdomain)")


def label_randomness(label: str) -> float:
    """Shannon entropy per char of a DNS label, boosted for digit/letter mixing."""
    if not label:
        return 0.0
    counts = Counter(label.lower())
    entropy = -sum(c / len(label) * math.log2(c / len(label)) for c in counts.values())
    mixed = bool(re.search(r"\d", label)) and bool(re.search(r"[a-z]", label, re.I))
    return entropy + (0.5 if mixed else 0.0)


def looks_random(label: str) -> bool:
    """A probe or machine-generated label (e.g. notexists123, x7f3kq9z2m1a)."""
    label = label.lower()
    if _PROBE_LABEL_RE.match(label):
        return True
    if len(label) < 10 or "-" in label:
        return False
    vowels = sum(ch in "aeiou" for ch in label)
    return label_randomness(label) >= 3.3 and vowels / len(label) < 0.25


def cdn_for_ip(ip: str, asn: int | None = None, as_owner: str | None = None) -> str | None:
    """Platform name if the IP is CDN/shared-platform address space, else None."""
    if asn is not None and asn in CDN_ASNS:
        return f"AS{asn} {CDN_ASNS[asn]}"
    if as_owner:
        m = _CDN_NAME_RE.search(as_owner)
        if m:
            return f"{as_owner} (CDN/shared platform)"
    try:
        addr = ipaddress.ip_address(ip)
    except ValueError:
        return None
    if any(addr in net for net in _CLOUDFLARE_NETS):
        return "Cloudflare (published ranges)"
    try:  # CloudFront / Fastly / Cloudflare from the downloaded range lists (never waits)
        from stealthops import cloud_ranges
        hit = cloud_ranges.lookup(ip)
    except Exception:
        hit = None
    if hit and (hit.get("cdn") or hit.get("shared_platform")):
        what = "shared website platform" if hit.get("shared_platform") else None
        where = "by AS number" if hit.get("basis") == "asn" else "published ranges"
        return (f"{hit['provider']}{' ' + hit['service'] if hit.get('service') else ''} "
                f"({', '.join(x for x in (what, where) if x)})")
    return None


def _first_label(name: str, apex: str) -> str:
    name = name.lower().rstrip(".")
    if not name.endswith("." + apex):
        return ""
    return name[: -(len(apex) + 1)].split(".")[-1]


def _ip_asn(results: dict[str, Any]) -> tuple[int | None, str | None]:
    """The target IP's ASN / owner as reported by any provider."""
    asn: int | None = None
    owner: str | None = None
    for name in ("ipinfo", "virustotal", "shodan", "spur", "censys", "greynoise"):
        data = (results.get(name) or {}).get("data") or {}
        if not isinstance(data, dict):
            continue
        for key in ("asn", "as_number"):
            raw = str(data.get(key) or "").upper().replace("AS", "").strip()
            if raw.isdigit() and asn is None:
                asn = int(raw)
        for key in ("as_owner", "as_organization", "org", "asn_org"):
            if data.get(key) and owner is None:
                owner = str(data[key])
    return asn, owner


def _wildcard(target: str, results: dict[str, Any]) -> tuple[list[str], list[str]]:
    """(evidence, basis): basis lists the providers whose subdomain / passive-DNS /
    scan data was actually examined; empty means the question wasn't answerable."""
    evidence: list[str] = []
    basis: list[str] = []
    apex = target.lower().rstrip(".")
    names: set[str] = set()
    sub_ips: dict[str, set[str]] = {}
    for provider, entry in results.items():
        data = (entry or {}).get("data") or {}
        if not isinstance(data, dict):
            continue
        if any(isinstance(data.get(k), list) for k in ("subdomains", "subdomain_rrsets", "rrsets", "records",
                                                        "recent_scans", "scans")):
            basis.append(provider)
        subs = data.get("subdomains")
        if isinstance(subs, list):
            count = data.get("subdomain_count") if isinstance(data.get("subdomain_count"), int) else len(subs)
            if count in PROVIDER_LIST_CAPS.get(provider, set()) or (count >= 1000 and count % 1000 == 0):
                evidence.append(f"{provider} returned exactly {count} subdomains (a provider cap: the list is "
                                f"truncated; common on large domains and on wildcard domains)")
            names.update(str(s).split()[0].lower().rstrip(".") for s in subs if str(s).strip())
        for key in ("subdomain_rrsets", "rrsets", "records"):
            rows = data.get(key)
            if not isinstance(rows, list):
                continue
            for row in rows:
                if not isinstance(row, dict):
                    continue
                rrname = str(row.get("rrname") or row.get("key") or "").lower().rstrip(".")
                if rrname.startswith("*.") and rrname.endswith(apex):
                    msg = f"{provider}: passive DNS has a wildcard record {rrname}"
                    if msg not in evidence:
                        evidence.append(msg)
                if rrname and rrname != apex and str(row.get("rrtype") or "").upper() in ("A", "AAAA"):
                    rdata = row.get("rdata")
                    for value in rdata if isinstance(rdata, list) else [rdata]:
                        if value:
                            sub_ips.setdefault(rrname, set()).add(str(value).strip())
                    names.add(rrname)
        for scan in data.get("recent_scans") or data.get("scans") or []:
            if isinstance(scan, dict) and scan.get("domain"):
                names.add(str(scan["domain"]).lower().rstrip("."))
    labels = [lbl for lbl in (_first_label(n, apex) for n in names) if lbl and lbl != "*"]
    randoms = sorted({lbl for lbl in labels if looks_random(lbl)})
    if len(randoms) >= 3 or (randoms and len(randoms) / max(len(labels), 1) >= 0.2):
        evidence.append(f"{len(randoms)} random/probe-looking subdomain labels seen (e.g. {', '.join(randoms[:4])})")
    if len(sub_ips) >= 10:
        shared = Counter(frozenset(v) for v in sub_ips.values()).most_common(1)[0]
        if shared[1] / len(sub_ips) >= 0.8:
            evidence.append(f"{shared[1]} of {len(sub_ips)} subdomains resolve to the same IP set "
                            f"({', '.join(sorted(shared[0])[:3])})")
    return evidence, basis


def assess(target: str, target_type: str, results: dict[str, Any]) -> dict[str, Any]:
    """Noise block for a lookup result: {wildcard_dns_suspected, wildcard_evidence,
    shared_infrastructure, shared_infrastructure_reason, co_hosted_domains}."""
    out: dict[str, Any] = {}
    if target_type == "domain":
        evidence, basis = _wildcard(target, results)
        # One signal alone (e.g. a provider cap on a big legitimate domain) is a
        # hint; two independent signals, or a wildcard record, is a suspicion.
        # No subdomain/passive-DNS data at all means "unknown" (None), not "no".
        strong = any("wildcard record" in e for e in evidence)
        if basis:
            out["wildcard_dns_suspected"] = strong or len(evidence) >= 2
            out["wildcard_basis"] = basis
        else:
            out["wildcard_dns_suspected"] = None
            out["wildcard_basis"] = "no passive-DNS/subdomain provider in this lookup"
        out["wildcard_evidence"] = evidence
    if target_type == "ip":
        asn, owner = _ip_asn(results)
        reason = cdn_for_ip(target, asn, owner)
        co_hosted = 0
        for entry in results.values():
            data = (entry or {}).get("data") or {}
            if isinstance(data, dict):
                for key in ("reverseip_domain_count", "rrname_count", "domain_count"):
                    if isinstance(data.get(key), int):
                        co_hosted = max(co_hosted, data[key])
        if not reason and co_hosted >= SHARED_HOSTING_THRESHOLD:
            reason = f"{co_hosted} co-hosted domains (mass shared hosting)"
        out["shared_infrastructure"] = bool(reason)
        out["shared_infrastructure_reason"] = reason
        out["co_hosted_domains"] = co_hosted or None
        otx = (results.get("otx") or {}).get("data") or {}
        otx_asn = re.match(r"(?i)\s*AS(\d+)", str(otx.get("otx_asn") or "")) if isinstance(otx, dict) else None
        if otx_asn and asn is not None and int(otx_asn.group(1)) != asn:
            out["geo_disagreement"] = (f"OTX says {otx.get('otx_asn')}, other providers say AS{asn}"
                                       + (f" {re.sub(r'(?i)^AS\d+\s*', '', owner)}" if owner else "")
                                       + ": OTX's geolocation is its own view")
        gn = (results.get("greynoise") or {}).get("data") or {}
        if isinstance(gn, dict) and str(gn.get("classification") or "").lower() == "benign":
            out["known_benign_scanner"] = True
            out["known_benign_scanner_reason"] = f"GreyNoise benign: {gn.get('name') or 'unnamed'}"
        else:
            out["known_benign_scanner"] = False
    return out


_SUBDOMAIN_IP_REL = re.compile(r"^\S+ (?:A|AAAA)$")
_COHOST_RELATIONS = {"co-hosted (reverse IP)", "historical A record"}


def tag_entities(entities: list[dict[str, Any]], target: str, block: dict[str, Any]) -> list[dict[str, Any]]:
    """Mark entities the noise block makes unreliable, and sort them last."""
    apex = target.lower().rstrip(".")
    for item in entities:
        rels = item.get("relations") or [item.get("relation", "")]
        if block.get("wildcard_dns_suspected"):
            sub_ip = item.get("type") in ("ip", "domain") and any(
                _SUBDOMAIN_IP_REL.match(str(r)) and not str(r).startswith(apex + " ") for r in rels)
            random_name = item.get("type") == "domain" and looks_random(_first_label(str(item.get("value")), apex))
            if sub_ip or random_name:
                item["noise"] = "wildcard_dns_suspected"
        if block.get("shared_infrastructure") and item.get("type") == "domain" and any(
                str(r) in _COHOST_RELATIONS or "reverse IP" in str(r) or str(r).endswith(" A") for r in rels):
            item["noise"] = "shared_infrastructure"
        if item.get("type") == "ip" and not item.get("noise"):
            platform = cdn_for_ip(str(item.get("value")))
            if platform:
                item["noise"] = "cdn_ip"
                item["platform"] = platform
    tag_known_noise(entities, apex)
    return sorted(entities, key=lambda e: 1 if e.get("noise") else 0)


# ---------------------------------------------------------------------------
# Known-noise list (v1.1.30): bundled resources/known_noise.txt plus the
# user's own known_noise.txt in the key folder.
# ---------------------------------------------------------------------------
_KNOWN: dict[str, Any] | None = None


def _known_noise_files() -> list[Path]:
    base = Path(getattr(sys, "_MEIPASS", Path(__file__).resolve().parent))
    files = [base / "resources" / "known_noise.txt"]
    override = os.environ.get("STEALTHOPS_KNOWN_NOISE")
    if override:
        files.append(Path(override))
    else:
        try:
            from stealthops import keystore
            files.append(keystore._keys_dir() / "known_noise.txt")
        except Exception:
            pass
    return files


_KNOWN_SIGNATURE: tuple | None = None


def _files_signature(files: list[Path]) -> tuple:
    sig = []
    for path in files:
        try:
            st = path.stat()
            sig.append((str(path), st.st_mtime_ns, st.st_size))
        except OSError:
            sig.append((str(path), None, None))
    return tuple(sig)


def load_known_noise(refresh: bool = False) -> dict[str, Any]:
    """{"domains": {suffix: reason}, "labels": [(regex, reason)], "networks": [(ip_network, reason)]}.

    Re-read whenever a list file changes (edits to the user's known_noise.txt apply
    to the next lookup without restarting the MCP server)."""
    global _KNOWN, _KNOWN_SIGNATURE
    files = _known_noise_files()
    signature = _files_signature(files)
    if _KNOWN is not None and not refresh and signature == _KNOWN_SIGNATURE:
        return _KNOWN
    _KNOWN_SIGNATURE = signature
    domains: dict[str, str] = {}
    labels: list[tuple[re.Pattern[str], str]] = []
    networks: list[tuple[Any, str]] = []
    for index, path in enumerate(files):
        origin = "bundled list" if index == 0 else f"local list {path}"
        try:
            text = path.read_text(encoding="utf-8")
        except OSError:
            continue
        for line in text.splitlines():
            body, _, reason = line.partition("#")
            parts = body.split(None, 1)
            if len(parts) == 1 and ("." in parts[0] or ":" in parts[0]):
                # a bare name means "domain <name>", a bare address or CIDR "ip <value>"
                parts = ["ip" if _ip_network(parts[0]) else "domain", parts[0]]
            if len(parts) != 2:
                continue
            kind, value = parts[0].lower(), parts[1].strip()
            reason = reason.strip() or "known noise"
            if kind == "domain" and value:
                domains[value.lower().strip(".")] = f"{reason} ({origin})"
            elif kind == "ip" and _ip_network(value):
                networks.append((_ip_network(value), f"{reason} ({origin})"))
            elif kind == "label" and value:
                try:
                    labels.append((re.compile(value, re.I), f"{reason} ({origin})"))
                except re.error:
                    continue
    _KNOWN = {"domains": domains, "labels": labels, "networks": networks}
    return _KNOWN


def _ip_network(value: str) -> Any:
    try:
        return ipaddress.ip_network(str(value).strip(), strict=False)
    except ValueError:
        return None


def known_noise_ip_reason(ip: str) -> str | None:
    """Why an address is known noise (an `ip <address|CIDR>` entry), or None."""
    try:
        address = ipaddress.ip_address(str(ip or "").strip())
    except ValueError:
        return None
    for network, reason in load_known_noise().get("networks") or []:
        if address.version == network.version and address in network:
            return reason
    return None


def _asn_int(value: Any) -> int | None:
    m = re.search(r"(\d+)", str(value or ""))
    return int(m.group(1)) if m else None


def report_context(result: dict[str, Any]) -> list[str]:
    """CONTEXT lines for the console/CLI core report: popularity, known noise, CDN /
    shared infrastructure and (when enrichment ran) the lookup noise checks.  Each line
    is a caution about how much a result can mean, never a verdict."""
    lines: list[str] = []
    address = result.get("address") or {}
    network = result.get("network_whois") or {}
    host = str(address.get("query") or (result.get("dns") or {}).get("domain") or network.get("ip") or "")
    host = host.lower().strip().rstrip(".")
    try:
        ipaddress.ip_address(host)
        target_type = "ip"
    except ValueError:
        target_type = "domain"
    providers = ((result.get("enrichment") or {}).get("providers") or {})
    results = {name: {"ok": True, "data": payload} for name, payload in providers.items()
               if isinstance(payload, dict) and not payload.get("error")}

    popularity = result.get("popularity")
    if target_type == "domain" and isinstance(popularity, dict):
        if popularity.get("ranked"):
            best = int(popularity.get("best_rank_30d") or popularity.get("rank") or 10**9)
            text = (f"Tranco rank {popularity.get('rank'):,} for {popularity.get('domain')} (best {best:,} in 30 days, "
                    f"listed {popularity.get('days_ranked_30d')} of 30 days)")
            if best <= 10000:
                text += ": popular site, rarely the actor's own infrastructure; think compromise or abuse"
            lines.append(text)
        elif popularity.get("ranked") is False:
            lines.append(f"Not in the Tranco top 1M ({popularity.get('domain')}): no popularity signal")
        elif popularity.get("error"):
            lines.append(f"Tranco: {popularity['error']}")

    reason = known_noise_reason(host) if target_type == "domain" else None
    if reason:
        lines.append(f"Known noise: {reason}")

    if target_type == "ip":
        block = assess(host, "ip", results)
        shared = block.get("shared_infrastructure_reason") or cdn_for_ip(
            host, _asn_int(network.get("asn")), network.get("asn_org") or network.get("organization"))
        if shared:
            lines.append(f"Shared infrastructure: {shared}; co-hosted domains are not evidence of a relationship")
        if block.get("known_benign_scanner"):
            lines.append(f"Known benign scanner ({block['known_benign_scanner_reason']}): abuse reports and scans "
                         "are expected")
        if block.get("geo_disagreement"):
            lines.append(f"ASN disagreement: {block['geo_disagreement']}")
    else:
        cdn = sorted({p for p in (cdn_for_ip(ip) for ip in (result.get("dns") or {}).get("a") or []) if p})
        if cdn:
            lines.append(f"Resolves to shared platform space: {', '.join(cdn)}; other sites on these IPs are "
                         "unrelated")
        if results:
            block = assess(host, "domain", results)
            if block.get("wildcard_dns_suspected"):
                lines.append("Wildcard DNS suspected: subdomain-to-IP links and random-looking names are unreliable")
                lines.extend(f"  - {e}" for e in block.get("wildcard_evidence") or [])
    return lines


def known_noise_reason(name: str) -> str | None:
    """Why a host name is known noise, or None."""
    host = str(name or "").lower().strip().rstrip(".")
    if not host:
        return None
    known = load_known_noise()
    parts = host.split(".")
    for i in range(len(parts) - 1):
        reason = known["domains"].get(".".join(parts[i:]))
        if reason:
            return reason
    if len(parts) > 2:
        for pattern, reason in known["labels"]:
            if pattern.match(parts[0]):
                return reason
    return None


def tag_known_noise(entities: list[dict[str, Any]], target: str = "") -> int:
    """Tag domain/url entities on known-noise names and ip entities on known-noise networks;
    returns how many were tagged.
    The target itself is never tagged (investigating a listed domain is allowed)."""
    apex = str(target or "").lower().rstrip(".")
    count = 0
    for item in entities:
        if item.get("noise") or item.get("type") not in ("domain", "url", "ip"):
            continue
        value = str(item.get("value") or "")
        if item["type"] == "ip":
            reason = None if value == apex else known_noise_ip_reason(value)
            if reason:
                item["noise"] = "known_noise_ip"
                item["noise_reason"] = reason
                count += 1
            continue
        host = (urlparse(value).hostname or "") if item["type"] == "url" else value
        if apex and (host.lower() == apex or apex.endswith("." + host.lower())):
            continue
        reason = known_noise_reason(host)
        if reason:
            item["noise"] = "known_junk_domain"
            item["noise_reason"] = reason
            count += 1
    return count
