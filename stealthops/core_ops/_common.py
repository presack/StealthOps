"""Module-level definitions of stealthops/core_ops (constants, helpers, small classes); re-exported by the package."""

from __future__ import annotations

import socket
from dataclasses import dataclass
from typing import Any, TYPE_CHECKING

import requests.adapters

if TYPE_CHECKING:  # dnspython is imported lazily (plain-DNS fallback only)
    import dns.resolver

DOH_TIMEOUT_SECONDS = 8
DNS_LIFETIME_SECONDS = 5
MX_LIFETIME_SECONDS = 5
RDAP_TIMEOUT_SECONDS = 5
RDAP_DOMAIN_TIMEOUT_SECONDS = 5
HTTP_TIMEOUT_SECONDS = 10
WHOIS_TIMEOUT_SECONDS = 8
WHOIS_RETRY_MAX_ATTEMPTS = 3
WHOIS_RETRY_DELAY_SECONDS = 0.7
NETWORK_WHOIS_BUDGET_SECONDS = 3.0
NETWORK_WHOIS_CACHE_TTL_SECONDS = 300.0


def internet_available(timeout: float = 1.0) -> bool:
    # Fast, DNS-independent connectivity probe.
    probes = [("1.1.1.1", 53), ("8.8.8.8", 53), ("9.9.9.9", 53)]
    for host, port in probes:
        try:
            with socket.create_connection((host, port), timeout=timeout):
                return True
        except OSError:
            continue
    return False


@dataclass
class QueryConfig:
    block_non_tor: bool = False
    route_mode: str = "stealth"
    # Third-party sources only: no live DNS (even via DoH the target's
    # nameservers get asked), no PTR, no header fetch.  RDAP/WHOIS and the
    # Microsoft tenant endpoints still run (only the registry / Microsoft see them).
    passive_only: bool = False


class PassiveOnlySkip(RuntimeError):
    """A resolver/active-class step was requested during a passive-only run."""


PASSIVE_SKIP_NOTE = "skipped (passive-only: live DNS and target contact disabled)"

# Who can observe each core collector (same vocabulary as enrichment
# ProviderSpec.traffic_class).  passive_only runs only "passive-third-party".
COLLECTOR_TRAFFIC_CLASSES: dict[str, str] = {
    "whois": "passive-third-party",          # RDAP registries / port-43 WHOIS
    "network_whois": "passive-third-party",  # RIR RDAP
    "asn_rdap": "passive-third-party",
    "tenant": "passive-third-party",         # Microsoft login endpoints (DNS half skipped when passive)
    "address": "resolver",
    "dns": "resolver",
    "mx": "resolver",
    "ptr": "resolver",
    "headers": "active-target",
}


def routed_get(url: str, proxies: dict[str, str] | None = None, **kwargs: Any) -> requests.Response:
    """requests.get that, when given proxies (Tor), ignores proxy-related
    environment variables (HTTP(S)_PROXY / NO_PROXY / ALL_PROXY) entirely, so
    nothing in the environment can reroute or bypass a Tor-routed request."""
    if not proxies:
        return requests.get(url, proxies=proxies, **kwargs)
    with requests.Session() as session:
        session.trust_env = False
        return session.get(url, proxies=proxies, **kwargs)


# ---------------------------------------------------------------------------
# Routing policy
# ---------------------------------------------------------------------------
# Every network call belongs to a traffic category; each route mode decides
# which categories go through Tor.  Everything else goes direct (DNS is always
# DNS-over-HTTPS, so the local network / ISP never sees plaintext lookups).
#
#   target      connects to target-controlled infrastructure (HTTP header fetch)
#               -> the only step where the target itself can see your IP
#   dns         DoH to Cloudflare; the target's nameservers only ever see the
#               resolver, so Tor here only hides you from Cloudflare
#   registry    RDAP / WHOIS registries and RIRs (ARIN, RIPE, registrars)
#   thirdparty  other keyless third-party lookups (Microsoft tenant discovery)
#
# Keyed enrichment APIs are always direct: the API key identifies you anyway.
ROUTE_MODES = ("public", "stealth", "strict")
DEFAULT_ROUTE_MODE = "stealth"
TOR_CATEGORIES: dict[str, frozenset[str]] = {
    "public": frozenset(),
    "stealth": frozenset({"target"}),
    "strict": frozenset({"target", "dns", "registry", "thirdparty"}),
}
ROUTE_MODE_SUMMARY = {
    "public": "everything direct (DNS via DoH)",
    "stealth": "target contact via Tor; DNS/RDAP/APIs direct",
    "strict": "target, DNS, RDAP and lookups via Tor; APIs direct",
}
_ROUTE_MODE_ALIASES = {
    "stealth-all": "strict", "stealth_all": "strict", "all": "strict",
    "stealth-active": "stealth", "stealth_active": "stealth", "active": "stealth",
    "direct": "public",
}


def normalize_route_mode(value: Any, default: str | None = None) -> str | None:
    """Map user input (incl. aliases like 'stealth-all') to a route mode, or default."""
    text = str(value or "").strip().lower()
    text = _ROUTE_MODE_ALIASES.get(text, text)
    return text if text in ROUTE_MODES else default


def default_block_non_tor(route_mode: str, requested: bool | None = None) -> bool:
    """Block Non-Tor (no direct fallback when Tor is down) for a mode.  Strict means
    "nothing direct", so it blocks unless the user explicitly turned blocking off
    (--no-block-non-tor / `block off`); the other modes block only when asked."""
    if requested is not None:
        return bool(requested)
    return normalize_route_mode(route_mode) == "strict"


NO_PTR_NOTE = "none (no PTR record for this address)"


class DnsNameError(Exception):
    """Authoritative NXDOMAIN — not a transport failure, so never retried."""


_DOH_URL = "https://cloudflare-dns.com/dns-query"
_DNS_TYPE_CODES = {
    "A": 1, "NS": 2, "CNAME": 5, "SOA": 6, "PTR": 12, "MX": 15, "TXT": 16, "AAAA": 28, "CAA": 257,
}
