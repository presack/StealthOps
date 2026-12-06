"""Core investigative operations for StealthOps."""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime
import ipaddress
import re
import socket
import threading
from dataclasses import dataclass
from typing import Any, Callable
from urllib.parse import urlparse

import dns.resolver
import requests
import requests.adapters
import whois

from stealthops import cloud_tenant
from stealthops.tor_engine import TorEngine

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


class DnsNameError(Exception):
    """Authoritative NXDOMAIN — not a transport failure, so never retried."""


_DOH_URL = "https://cloudflare-dns.com/dns-query"
_DNS_TYPE_CODES = {
    "A": 1, "NS": 2, "CNAME": 5, "SOA": 6, "PTR": 12, "MX": 15, "TXT": 16, "AAAA": 28, "CAA": 257,
}


class StealthQueryEngine:
    def __init__(self, tor_engine: TorEngine, config: QueryConfig | None = None) -> None:
        self.tor_engine = tor_engine
        self.config = config or QueryConfig()
        self.config.route_mode = normalize_route_mode(self.config.route_mode, DEFAULT_ROUTE_MODE) or DEFAULT_ROUTE_MODE
        self._network_whois_cache: dict[str, tuple[float, dict[str, Any]]] = {}
        self._last_rdap_mismatch: str | None = None
        self._doh_sessions: dict[bool, requests.Session] = {}
        self._doh_lock = threading.Lock()

    # -- routing ----------------------------------------------------------

    def uses_tor(self, category: str) -> bool:
        """True if this route mode sends *category* traffic through Tor."""
        return category in TOR_CATEGORIES.get(self.config.route_mode, frozenset())

    def _fallback_allowed(self) -> bool:
        """Single policy point: may a Tor-routed step go direct when Tor fails?

        False when Block Non-Tor is on.  Every "non-tor fallback used" path
        checks this, never block_non_tor directly.
        """
        return not self.config.block_non_tor

    def _require_live(self, what: str) -> None:
        """Choke point for resolver/active traffic: refuse during passive-only runs."""
        if self.config.passive_only:
            raise PassiveOnlySkip(f"{what} {PASSIVE_SKIP_NOTE}")

    def _proxies_for(self, category: str) -> dict[str, str] | None:
        """Tor proxies for a category, or None for direct.

        Raises RuntimeError when the category must use Tor, Tor is down, and
        Block Non-Tor is on.  With Block Non-Tor off, a dead Tor falls back to
        direct (callers flag this with a "non-tor fallback used" warning).
        """
        if not self.uses_tor(category):
            return None
        if self.tor_engine.verify_circuit(cached=True):
            proxy = self.tor_engine.proxy_url
            return {"http": proxy, "https": proxy}
        if category == "target":
            # Contacting the target is the one step Tor exists to hide (v1.1.36): when the
            # mode routes it through Tor, a dead Tor means "not sent", never direct.
            raise RuntimeError("Tor unavailable: header fetch not sent (target contact never falls back to "
                               "direct; 'tor status' to check, or 'mode public' to fetch directly)")
        if not self._fallback_allowed():
            why = self.tor_engine.last_error or self.tor_engine.status_text()
            raise RuntimeError(f"Tor routing required but unavailable ({why}); not sent direct because "
                               "Block Non-Tor is on ('block off' allows a direct fallback)")
        return None

    def _proxies(self) -> dict[str, str] | None:
        """Back-compat: proxies for target-facing traffic."""
        return self._proxies_for("target")

    def _tor_failed(self) -> None:
        """A Tor-routed request failed.  Forget the circuit check only when the local Tor proxy
        itself is gone: a timeout, a refused connection at the exit or a 403 from one site says
        nothing about Tor, and forgetting a good check made every parallel strict-mode step
        re-check at once (one slow answer then marked Tor down for all of them)."""
        try:
            if not self.tor_engine.is_proxy_running():
                self.tor_engine.invalidate_verification()
        except Exception:
            pass

    # -- DNS (always DoH; Tor only when the mode routes "dns") ---------------

    def _doh_session(self, tor: bool) -> requests.Session:
        """Keep-alive session per route so repeated DoH queries reuse one TLS
        connection (and, over Tor, one circuit) instead of reconnecting."""
        with self._doh_lock:
            session = self._doh_sessions.get(tor)
            if session is None:
                session = requests.Session()
                if tor:
                    session.trust_env = False  # env proxy vars can't reroute Tor DoH
                adapter = requests.adapters.HTTPAdapter(pool_connections=2, pool_maxsize=16)
                session.mount("https://", adapter)
                self._doh_sessions[tor] = session
            return session

    def _doh_answers(self, name: str, record_type: str, proxies: dict[str, str] | None) -> list[dict[str, Any]]:
        response = self._doh_session(bool(proxies)).get(
            _DOH_URL,
            params={"name": name, "type": record_type},
            headers={"accept": "application/dns-json"},
            proxies=proxies,
            timeout=DOH_TIMEOUT_SECONDS,
        )
        response.raise_for_status()
        payload = response.json()
        if payload.get("Status") == 3:
            raise DnsNameError(f"NXDOMAIN: {name} does not exist")
        answers = payload.get("Answer", [])
        return [a for a in answers if isinstance(a, dict)]

    def _dns_answers(self, name: str, record_type: str) -> tuple[list[dict[str, Any]], str | None]:
        """Resolve with fallbacks: DoH via Tor (if routed) -> DoH direct -> UDP resolver.

        Returns (answers, warning).  Answers are DoH-style dicts
        {"name", "type", "data"}; CNAME chain entries are included.
        """
        self._require_live(f"DNS {record_type} {name}:")
        warning: str | None = None
        if self.uses_tor("dns"):
            proxies = self._proxies_for("dns")  # raises if Tor required + blocked
            if proxies:
                try:
                    return self._doh_answers(name, record_type, proxies), None
                except DnsNameError:
                    raise
                except Exception:
                    self._tor_failed()
                    if not self._fallback_allowed():
                        raise
            warning = "non-tor fallback used"
        try:
            return self._doh_answers(name, record_type, None), warning
        except DnsNameError:
            raise
        except Exception as doh_exc:
            if self.uses_tor("dns") and not self._fallback_allowed():
                raise
            try:
                values = self._resolver_query(name, record_type, lifetime=DNS_LIFETIME_SECONDS)
            except dns.resolver.NXDOMAIN as exc:
                raise DnsNameError(f"NXDOMAIN: {name} does not exist") from exc
            except Exception as dns_exc:
                raise RuntimeError(
                    f"doh={self._short_error(doh_exc)}; resolver={self._short_error(dns_exc)}"
                ) from dns_exc
            code = _DNS_TYPE_CODES.get(record_type.upper(), 0)
            answers = [{"name": name, "type": code, "data": v} for v in values]
            return answers, "DoH unavailable; plain DNS fallback used"

    def _dns(self, name: str, record_type: str) -> tuple[list[str], str | None]:
        """Values of exactly *record_type* (CNAME chain entries filtered out)."""
        answers, warning = self._dns_answers(name, record_type)
        code = _DNS_TYPE_CODES.get(record_type.upper())
        values = [
            str(a.get("data", "")).rstrip(".")
            for a in answers
            if a.get("data") and (code is None or a.get("type") == code)
        ]
        return values, warning

    def _doh_query(self, domain: str, record_type: str) -> list[str]:
        """Back-compat single-call DNS lookup honoring the routing mode."""
        return self._dns(domain, record_type)[0]

    def _resolver_fallback(self) -> dns.resolver.Resolver:
        resolver = dns.resolver.Resolver(configure=True)
        resolver.nameservers = ["1.1.1.1", "8.8.8.8"]
        resolver.port = 53
        return resolver

    def _resolver_query(self, name: str, rtype: str, lifetime: float = DNS_LIFETIME_SECONDS) -> list[str]:
        try:
            answers = self._resolver_fallback().resolve(name, rtype, lifetime=lifetime)
            return [str(record).rstrip(".") for record in answers]
        except dns.resolver.NoAnswer:
            return []

    @staticmethod
    def _short_error(value: Any, max_len: int = 140) -> str:
        text = str(value or "").strip()
        if not text:
            return "request failed"
        line = text.splitlines()[0].strip()
        lower = line.lower()
        if "timed out" in lower or "timeout" in lower:
            return "timed out"
        if "nxdomain" in lower:
            return "domain does not exist"
        if "noanswer" in lower or "no answer" in lower:
            return "no answer returned"
        if "servfail" in lower:
            return "upstream DNS server failed"
        if len(line) > max_len:
            return line[: max_len - 3].rstrip() + "..."
        return line

    @staticmethod
    def _annotate_sparse_whois(result: dict[str, Any]) -> dict[str, Any]:
        """Add whois_sparse_warning if the WHOIS payload is below minimum viable field count.

        A sparse record (e.g. only Domain Name returned) looks like a valid result
        but is actually a deletion or pending-delete signal from the registry.
        """
        if result.get("whois_error"):
            return result
        meaningful = [
            result.get("registrar"),
            result.get("creation_date"),
            result.get("expiration_date") or result.get("expiry_date"),
            result.get("name_servers"),
        ]
        populated = sum(1 for f in meaningful if f)
        if populated < 2:
            result = dict(result)
            result["whois_sparse_warning"] = (
                f"sparse record — only {populated} of 4 core field(s) returned "
                "(domain may be deleted, pending-delete, or registry withheld data)"
            )
        return result

    @staticmethod
    def _is_transient_whois_error(value: Any) -> bool:
        text = str(value or "").lower()
        markers = (
            "connection reset by peer",
            "connection aborted",
            "timed out",
            "timeout",
            "temporary failure",
            "connection refused",
            "try again",
            "network is unreachable",
        )
        return any(marker in text for marker in markers)

    @staticmethod
    def _is_ip(value: str) -> bool:
        try:
            ipaddress.ip_address(value)
            return True
        except ValueError:
            return False

    @staticmethod
    def _as_asn_num(value: str) -> str | None:
        """Return bare ASN number string if value is an ASN ('36963' or 'AS36963'), else None."""
        text = value.strip().upper()
        if text.startswith("AS"):
            text = text[2:].strip()
        if not text.isdigit():
            return None
        number = int(text)
        if number <= 0 or number > 4294967295:
            return None
        return text

    @staticmethod
    def _empty_dns_payload(name: str) -> dict[str, Any]:
        return {
            "domain": name,
            "a": [],
            "aaaa": [],
            "ns": [],
            "txt": [],
            "cname": [],
            "caa": [],
            "soa": [],
            "ptr": [],
        }

    @staticmethod
    def _merge_unique(existing: list[str], incoming: list[str]) -> list[str]:
        out = list(existing)
        for item in incoming:
            if item not in out:
                out.append(item)
        return out

    @staticmethod
    def _guess_domain_from_host(host: str) -> str:
        """Domain to use for registration lookups (Public Suffix List, incl. the
        registry-run private zones such as com.de / us.com)."""
        try:
            from stealthops import psl
            found = psl.registration_domain(host)
            if found:
                return found
        except Exception:
            pass
        labels = [label for label in host.strip(".").split(".") if label]
        if len(labels) < 2:
            return host
        second_level_tokens = {"co", "com", "net", "org", "gov", "edu", "ac"}
        if len(labels) >= 3 and len(labels[-1]) == 2 and labels[-2] in second_level_tokens:
            return ".".join(labels[-3:])
        return ".".join(labels[-2:])

    @staticmethod
    def _first_non_empty(data: dict[str, Any], keys: list[str]) -> str:
        for key in keys:
            if key not in data:
                continue
            value = data.get(key)
            if isinstance(value, list):
                for item in value:
                    text = str(item).strip()
                    if text:
                        return text
                continue
            text = str(value).strip() if value is not None else ""
            if text:
                return text
        return ""

    @staticmethod
    def _list_non_empty(data: dict[str, Any], keys: list[str]) -> list[str]:
        out: list[str] = []
        for key in keys:
            if key not in data:
                continue
            value = data.get(key)
            if isinstance(value, (list, tuple, set)):
                for item in value:
                    text = str(item).strip()
                    if text and text not in out:
                        out.append(text)
            elif value is not None:
                text = str(value).strip()
                if text and text not in out:
                    out.append(text)
        return out

    @staticmethod
    def _format_whois_date(value: Any) -> str:
        if isinstance(value, list):
            value = value[0] if value else ""
        text = str(value).strip() if value is not None else ""
        if not text:
            return ""
        # python-whois may return datelike strings; convert to Central Ops-style DD-Mon-YYYY when possible.
        candidates = [text]
        if " " in text:
            candidates.append(text.split(" ", 1)[0])
        for candidate in candidates:
            try:
                dt = datetime.fromisoformat(candidate.replace("Z", "+00:00"))
                return dt.strftime("%d-%b-%Y")
            except ValueError:
                pass
            for fmt in ("%Y-%m-%d", "%Y/%m/%d", "%d-%b-%Y", "%d-%B-%Y"):
                try:
                    dt = datetime.strptime(candidate, fmt)
                    return dt.strftime("%d-%b-%Y")
                except ValueError:
                    continue
        return text

    @staticmethod
    def _raw_lines(raw_whois: str) -> list[str]:
        return [line.rstrip() for line in str(raw_whois or "").replace("\r\n", "\n").replace("\r", "\n").split("\n")]

    @classmethod
    def _raw_first_value(cls, raw_whois: str, labels: list[str]) -> str:
        if not raw_whois:
            return ""
        labels_lc = [label.strip().lower() for label in labels if label.strip()]
        for line in cls._raw_lines(raw_whois):
            text = line.strip()
            if ":" not in text:
                continue
            key, value = text.split(":", 1)
            if key.strip().lower() in labels_lc:
                out = value.strip()
                if out:
                    return out
        return ""

    @classmethod
    def _raw_all_values(cls, raw_whois: str, labels: list[str]) -> list[str]:
        if not raw_whois:
            return []
        labels_lc = [label.strip().lower() for label in labels if label.strip()]
        out: list[str] = []
        for line in cls._raw_lines(raw_whois):
            text = line.strip()
            if ":" not in text:
                continue
            key, value = text.split(":", 1)
            if key.strip().lower() in labels_lc:
                candidate = value.strip()
                if candidate and candidate not in out:
                    out.append(candidate)
        return out

    @classmethod
    def _raw_section_lines(cls, raw_whois: str, headers: list[str]) -> list[str]:
        if not raw_whois:
            return []

        def is_header(line: str) -> bool:
            text = line.strip().rstrip(":")
            if not text:
                return False
            return bool(re.match(r"^[A-Za-z][A-Za-z0-9 /&_-]{1,80}$", text))

        lines = cls._raw_lines(raw_whois)
        headers_lc = [h.lower().rstrip(":") for h in headers]
        for i, line in enumerate(lines):
            text = line.strip()
            if not text.endswith(":"):
                continue
            candidate = text[:-1].strip().lower()
            if candidate not in headers_lc:
                continue

            out: list[str] = []
            j = i + 1
            started = False
            while j < len(lines):
                nxt = lines[j].rstrip()
                stripped = nxt.strip()
                if not stripped:
                    if started:
                        break
                    j += 1
                    continue
                if is_header(stripped) and stripped.endswith(":"):
                    break
                started = True
                out.append(stripped)
                j += 1
            if out:
                return out
        return []

    @classmethod
    def _raw_name_servers(cls, raw_whois: str) -> list[str]:
        out = cls._raw_all_values(raw_whois, ["Name Server", "nserver"])
        section_values = cls._raw_section_lines(raw_whois, ["Name Servers"])
        for value in section_values:
            candidate = value.split()[0].strip()
            if candidate and candidate not in out:
                out.append(candidate)
        return out

    @classmethod
    def _build_contact_block(
        cls,
        data: dict[str, Any],
        title: str,
        prefixes: list[str],
        raw_whois: str,
        raw_headers: list[str],
        raw_label_roots: list[str],
        contact_role: str,
    ) -> list[str]:
        def k(name: str) -> list[str]:
            out = [name]
            for prefix in prefixes:
                out.append(f"{prefix}{name}")
                if prefix and not prefix.endswith("_"):
                    out.append(f"{prefix}_{name}")
            return out

        section_values = cls._raw_section_lines(raw_whois, raw_headers)
        if section_values:
            lines = [f"{title}:"]
            for value in section_values:
                lines.append(f"\t{value}")
            lines.append("")
            return lines

        contact = {}
        contacts_obj = data.get("contacts")
        if isinstance(contacts_obj, dict):
            candidate = contacts_obj.get(contact_role)
            if isinstance(candidate, dict):
                contact = candidate

        def raw_labels(suffixes: list[str]) -> list[str]:
            labels: list[str] = []
            for root in raw_label_roots:
                for suffix in suffixes:
                    labels.append(f"{root} {suffix}".strip())
            return labels

        name = cls._first_non_empty(contact, ["name"]) or cls._first_non_empty(data, k("name"))
        if not name:
            name = cls._raw_first_value(raw_whois, raw_labels(["Name", "Contact", "Contact Name"]))
        org = cls._first_non_empty(contact, ["organization", "org"]) or cls._first_non_empty(data, k("organization") + k("org"))
        if not org:
            org = cls._raw_first_value(raw_whois, raw_labels(["Organization", "Org"]))
        street = cls._first_non_empty(contact, ["street", "address", "address1"]) or cls._first_non_empty(data, k("street") + k("address"))
        if not street:
            street = cls._raw_first_value(raw_whois, raw_labels(["Street", "Address", "Address1"]))
        city = cls._first_non_empty(contact, ["city"]) or cls._first_non_empty(data, k("city"))
        if not city:
            city = cls._raw_first_value(raw_whois, raw_labels(["City"]))
        state = cls._first_non_empty(contact, ["state", "province"]) or cls._first_non_empty(data, k("state") + k("province"))
        if not state:
            state = cls._raw_first_value(raw_whois, raw_labels(["State", "Province", "State/Province"]))
        postal = (
            cls._first_non_empty(contact, ["postal_code", "postcode", "zipcode", "zip"])
            or cls._first_non_empty(data, k("postal_code") + k("postcode") + k("zipcode"))
        )
        if not postal:
            postal = cls._raw_first_value(raw_whois, raw_labels(["Postal Code", "Postcode", "Zip Code", "Zip"]))
        country = cls._first_non_empty(contact, ["country"]) or cls._first_non_empty(data, k("country"))
        if not country:
            country = cls._raw_first_value(raw_whois, raw_labels(["Country"]))
        phone = cls._first_non_empty(contact, ["phone"]) or cls._first_non_empty(data, k("phone"))
        if not phone:
            phone = cls._raw_first_value(raw_whois, raw_labels(["Phone"]))
        email = cls._first_non_empty(contact, ["email", "emails"]) or cls._first_non_empty(data, k("email"))
        if not email:
            email = cls._raw_first_value(raw_whois, raw_labels(["Email"]))

        rendered = []
        for part in (name, org, street):
            if part:
                rendered.append(part)

        city_line = ""
        if city and state and postal:
            city_line = f"{city}, {state} {postal}"
        elif city and state:
            city_line = f"{city}, {state}"
        elif city and postal:
            city_line = f"{city} {postal}"
        else:
            city_line = city or state or postal
        if city_line:
            rendered.append(city_line)

        for part in (country, phone, email):
            if part:
                rendered.append(part)

        if not rendered:
            return []
        lines: list[str] = [f"{title}:"]
        for part in rendered:
            lines.append(f"\t{part}")
        lines.append("")
        return lines

    @classmethod
    def _build_domain_whois_record(cls, data: dict[str, Any], domain_fallback: str) -> str:
        raw_whois = str(data.get("raw_whois", "") or "")
        domain_name = cls._first_non_empty(data, ["domain_name", "domain"]) or domain_fallback
        if not domain_name:
            domain_name = cls._raw_first_value(raw_whois, ["Domain Name"]) or domain_fallback
        name_servers = cls._list_non_empty(data, ["name_servers"])
        if not name_servers:
            name_servers = cls._raw_name_servers(raw_whois)
        creation = cls._format_whois_date(data.get("creation_date"))
        if not creation:
            creation = cls._format_whois_date(
                cls._raw_first_value(raw_whois, ["Creation Date", "Registered On", "Domain record activated"])
            )
        updated = cls._format_whois_date(data.get("updated_date"))
        if not updated:
            updated = cls._format_whois_date(
                cls._raw_first_value(raw_whois, ["Updated Date", "Last Updated On", "Domain record last updated"])
            )
        expiration = cls._format_whois_date(data.get("expiration_date"))
        if not expiration:
            expiration = cls._format_whois_date(
                cls._raw_first_value(raw_whois, ["Registry Expiry Date", "Expiration Date", "Domain expires"])
            )

        registrar = cls._first_non_empty(data, ["registrar"])
        if not registrar:
            registrar = cls._raw_first_value(raw_whois, ["Registrar", "Registrar Name"])

        lines: list[str] = []
        lines.append(f"Domain Name: {str(domain_name).upper()}")
        if registrar:
            lines.append(f"Registrar:                   {registrar}")
        lines.append("")
        lines.extend(
            cls._build_contact_block(
                data,
                "Registrant",
                ["registrant_", ""],
                raw_whois,
                ["Registrant", "Registrant Contact"],
                ["Registrant"],
                "registrant",
            )
        )
        lines.extend(
            cls._build_contact_block(
                data,
                "Administrative Contact",
                ["admin_", "administrative_", ""],
                raw_whois,
                ["Administrative Contact", "Admin Contact"],
                ["Admin", "Administrative Contact", "Administrative"],
                "admin",
            )
        )
        lines.extend(
            cls._build_contact_block(
                data,
                "Technical Contact",
                ["tech_", "technical_", ""],
                raw_whois,
                ["Technical Contact", "Tech Contact"],
                ["Tech", "Technical Contact", "Technical"],
                "tech",
            )
        )

        lines.append("Name Servers:")
        if name_servers:
            for ns in name_servers:
                lines.append(f"\t{ns}")
        else:
            lines.append("\t")
        lines.append("")

        if creation:
            lines.append(f"{'Domain record activated:':<28} {creation}")
        if updated:
            lines.append(f"{'Domain record last updated:':<28} {updated}")
        if expiration:
            lines.append(f"{'Domain expires:':<28} {expiration}")

        return "\n".join(lines).strip()

    def dns_lookup(self, domain: str) -> dict[str, Any]:
        """All record types in parallel over DoH (routing per mode, see _dns_answers)."""
        out = self._empty_dns_payload(domain)
        record_types = (
            ("A", "a"),
            ("AAAA", "aaaa"),
            ("NS", "ns"),
            ("TXT", "txt"),
            ("CNAME", "cname"),
            ("CAA", "caa"),
            ("SOA", "soa"),
        )
        with ThreadPoolExecutor(max_workers=len(record_types)) as pool:
            futures = {pool.submit(self._dns, domain, rtype): key for rtype, key in record_types}
            for future, key in futures.items():
                try:
                    values, warning = future.result()
                    out[key] = values
                    if warning:
                        out[f"{key}_warning"] = warning
                except DnsNameError as exc:
                    out[f"{key}_error"] = str(exc)
                except Exception as exc:
                    out[f"{key}_error"] = self._short_error(exc)
        return out

    def _route_dns(self, name: str, rtype: str) -> list[str]:
        """Single-record lookup honoring the routing mode (raises on failure)."""
        return self._dns(name, rtype)[0]

    def tenant_probe(self, domain: str) -> dict[str, Any]:
        """Network half of the cloud tenant section (Microsoft endpoints + CNAMEs).

        Microsoft calls use the "thirdparty" route (Tor only in strict mode);
        the CNAME lookups use the "dns" route.
        """
        try:
            proxies = self._proxies_for("thirdparty")
        except RuntimeError as exc:
            return {"domain": domain, "openid": {"error": self._short_error(exc)}, "realm": {}, "tor_routed": False}
        raw = cloud_tenant.probe(domain, proxies, self._route_dns)
        if proxies and (raw.get("openid") or {}).get("error") and (raw.get("realm") or {}).get("error"):
            # Both Microsoft calls failed over Tor (exit blocked?) — retry direct if allowed.
            self._tor_failed()
            if self._fallback_allowed():
                raw = cloud_tenant.probe(domain, None, self._route_dns)
                raw["route_warning"] = "tor blocked/unavailable for Microsoft; direct fallback used"
        elif self.uses_tor("thirdparty") and not proxies:
            raw["route_warning"] = "non-tor fallback used"
        return raw

    def popularity_lookup(self, host: str) -> dict[str, Any]:
        """Tranco rank of the registrable domain (free, keyless, cached a day).  Tranco sees
        which domain we ask about, so it rides the "thirdparty" route (Tor only in strict)."""
        from stealthops import cache as _cache
        from stealthops import psl
        from stealthops.enrichment.providers import tranco
        reg = psl.registration_domain(host) or host
        hit = _cache.get(reg, "tranco", ttl=86400)
        if hit:
            return hit[0]
        try:
            proxies = self._proxies_for("thirdparty")
        except RuntimeError as exc:
            return {"source": "tranco", "domain": reg, "error": self._short_error(exc)}
        out = tranco.rank(reg, proxies=proxies) if proxies else tranco.rank(reg)
        if proxies and out.get("error") and self._fallback_allowed():
            out = dict(tranco.rank(reg), route_warning="tor blocked/unavailable for Tranco; direct fallback used")
        if not out.get("error"):
            _cache.put(reg, "tranco", out)
        return out

    def tenant_lookup(self, domain: str, dns_data: dict[str, Any] | None = None, mx_data: dict[str, Any] | None = None) -> dict[str, Any]:
        """Standalone cloud tenant lookup (console `m365`). Fetches TXT/MX if not supplied."""
        raw = self.tenant_probe(domain)
        if dns_data is None:
            try:
                dns_data = {"txt": self._route_dns(domain, "TXT")}
            except Exception:
                dns_data = {"txt": []}
        if mx_data is None:
            mx_data = self.mx_lookup(domain)
        tenant = cloud_tenant.build(raw, dns_data.get("txt", []), mx_data.get("mx", []))
        return self._tenant_parent_fallback(domain, tenant)

    def _tenant_parent_fallback(self, domain: str, tenant: dict[str, Any]) -> dict[str, Any]:
        """Subdomain targets: if no tenant ID, use the registrable domain's tenant.

        getuserrealm matches subdomains to the parent org, but the OpenID endpoint
        only answers for verified domains, so www.example.com yields no tenant ID.
        """
        ms = tenant.get("microsoft") or {}
        parent = self._guess_domain_from_host(domain)
        if ms.get("tenant_id") or ms.get("consumer") or not parent or parent.lower() == domain.lower():
            return tenant
        parent_raw = self.tenant_probe(parent)
        try:
            parent_txt = self._route_dns(parent, "TXT")
        except Exception:
            parent_txt = []
        parent_tenant = cloud_tenant.build(parent_raw, parent_txt, self.mx_lookup(parent).get("mx", []))
        if parent_tenant["microsoft"].get("tenant_id"):
            tenant["microsoft"] = parent_tenant["microsoft"]
            tenant["microsoft"]["via_parent"] = parent
        return tenant

    def mx_lookup(self, domain: str) -> dict[str, Any]:
        result: dict[str, Any] = {"domain": domain, "mx": []}
        try:
            records, warning = self._dns(domain, "MX")
        except DnsNameError as exc:
            result["mx_error"] = str(exc)
            return result
        except Exception as exc:
            result["mx_error"] = self._short_error(exc)
            return result
        parsed = []
        for record in records:
            parts = record.split(maxsplit=1)
            if len(parts) == 2 and parts[0].isdigit():
                parsed.append({"priority": int(parts[0]), "host": parts[1].rstrip(".")})
            else:
                parsed.append({"priority": None, "host": record})
        result["mx"] = sorted(
            parsed,
            key=lambda item: item["priority"] if item["priority"] is not None else 65535,
        )
        if warning:
            result["mx_warning"] = warning
        return result

    # -- registries (RDAP / WHOIS) ----------------------------------------

    _RDAP_HEADERS = {"accept": "application/rdap+json, application/json"}

    def _registry_get(self, url: str, timeout: Any) -> tuple[requests.Response, str | None]:
        """GET an RDAP URL on the "registry" route.

        Over Tor, a transport failure or a 403/429 (RDAP servers often block Tor
        exits) falls back to direct unless Block Non-Tor is on.  Returns
        (response, warning); raises on hard failure.
        """
        proxies = self._proxies_for("registry")  # raises if Tor required + blocked
        if proxies:
            try:
                response = routed_get(url, proxies, headers=self._RDAP_HEADERS, timeout=timeout)
                if response.status_code not in (403, 429) or not self._fallback_allowed():
                    return response, None
            except Exception:
                self._tor_failed()
                if not self._fallback_allowed():
                    raise
            warning = "tor blocked/unavailable for RDAP; direct fallback used"
        else:
            warning = "non-tor fallback used" if self.uses_tor("registry") else None
        response = requests.get(url, headers=self._RDAP_HEADERS, proxies=None, timeout=timeout)
        return response, warning

    def _port43_allowed(self) -> bool:
        """python-whois speaks raw TCP/43 and cannot use SOCKS, so in modes that
        route registries through Tor it is skipped — unless Tor is down and
        Block Non-Tor is off (then everything is already falling back to direct)."""
        if not self.uses_tor("registry"):
            return True
        if not self._fallback_allowed():
            return False
        return not self.tor_engine.verify_circuit(cached=True)

    PORT43_SKIPPED_NOTE = "port-43 WHOIS skipped in strict mode (cannot be routed through Tor); RDAP only"

    def whois_lookup(
        self,
        domain: str,
        on_retry: Callable[[int, int, str], None] | None = None,
    ) -> dict[str, Any]:
        # Try RDAP first for structural data (cloud-reliable, HTTPS).  Then always
        # attempt port-43 WHOIS regardless, because RDAP omits registrant/admin/tech
        # contact fields under GDPR redaction while the raw WHOIS response often
        # retains org name, state, and country.  When RDAP already succeeded, skip
        # retries on port-43 so a blocked firewall rule fails fast.
        whois_domain = self._guess_domain_from_host(domain) if domain and not self._is_ip(domain) else domain
        self._last_rdap_mismatch = None
        try:
            rdap_first = self._domain_rdap_lookup(whois_domain)
        except RuntimeError as exc:  # Tor required + unavailable
            return {"domain": whois_domain, "whois_error": self._short_error(exc)}
        result = self._whois_lookup_port43(whois_domain, rdap_first, on_retry)
        return self._annotate_registration_scope(domain, whois_domain, result)

    def _annotate_registration_scope(self, queried: str, whois_domain: str, result: dict[str, Any]) -> dict[str, Any]:
        """Warn when the record can't describe the queried name's owner."""
        if not isinstance(result, dict) or not queried or self._is_ip(queried):
            return result
        notes: list[str] = []
        try:
            from stealthops import psl
            info = psl.analyze(queried)
            if info.platform_suffix:
                notes.append(
                    f"{info.private_registrable} is under {info.platform_suffix}, a shared platform suffix "
                    f"(Public Suffix List, private section): it has no registration of its own; the record "
                    f"below is the platform's domain {whois_domain}, not the subdomain owner"
                )
        except Exception:
            pass
        if self._last_rdap_mismatch:
            notes.append(
                f"registry answered for {self._last_rdap_mismatch} instead of {whois_domain}; that answer "
                f"was discarded (it describes the parent zone, not the queried domain)"
            )
        if notes:
            result["registration_scope_warning"] = "; ".join(notes)
        return result

    def _whois_lookup_port43(
        self,
        whois_domain: str,
        rdap_first: dict[str, Any] | None,
        on_retry: Callable[[int, int, str], None] | None,
    ) -> dict[str, Any]:
        try:
            from stealthops import psl
            in_registry_zone = bool(psl.analyze(whois_domain).registry_zone)
        except Exception:
            in_registry_zone = False
        if in_registry_zone:
            # python-whois would ask the TLD's server (whois.denic.de for com.de),
            # which answers for the parent zone.  The zone registry's RDAP is authoritative.
            if rdap_first:
                return rdap_first
            return {"domain": whois_domain,
                    "whois_error": "zone registry RDAP returned no data (port-43 skipped: TLD WHOIS answers for the parent zone)"}

        if not self._port43_allowed():
            if rdap_first:
                rdap_first["whois_warning"] = "; ".join(
                    w for w in (rdap_first.get("whois_warning"), self.PORT43_SKIPPED_NOTE) if w
                )
                return rdap_first
            return {"domain": whois_domain, "whois_error": f"RDAP returned no data; {self.PORT43_SKIPPED_NOTE}"}

        # python-whois does not support SOCKS; only reached when port 43 is allowed.
        max_attempts = 1 if rdap_first else WHOIS_RETRY_MAX_ATTEMPTS
        data = None
        last_exc: Exception | None = None
        for attempt in range(1, max_attempts + 1):
            try:
                data = whois.whois(whois_domain, timeout=WHOIS_TIMEOUT_SECONDS, quiet=True)  # no stderr socket errors
                break
            except Exception as exc:
                last_exc = exc
                if attempt >= max_attempts or not self._is_transient_whois_error(exc):
                    break
                if on_retry:
                    try:
                        on_retry(attempt + 1, WHOIS_RETRY_MAX_ATTEMPTS, self._short_error(exc))
                    except Exception:
                        pass
                delay = WHOIS_RETRY_DELAY_SECONDS * attempt
                try:
                    import time

                    time.sleep(delay)
                except Exception:
                    pass

        if data is None:
            if rdap_first:
                return rdap_first
            rdap_fallback = self._domain_rdap_lookup(whois_domain)
            if rdap_fallback:
                return rdap_fallback
            return {"domain": whois_domain, "whois_error": self._short_error(last_exc or "whois lookup failed")}

        answered = data.get("domain_name") if hasattr(data, "get") else None
        answered_names = {str(v).strip().rstrip(".").lower() for v in (answered if isinstance(answered, (list, tuple, set)) else [answered]) if v}
        def _idna(value: str) -> str:
            try:
                return value.encode("idna").decode("ascii").lower()
            except UnicodeError:
                return value.lower()
        answered_names = {_idna(v) for v in answered_names}
        if answered_names and _idna(whois_domain) not in answered_names:
            self._last_rdap_mismatch = self._last_rdap_mismatch or sorted(answered_names)[0]
            if rdap_first:
                return rdap_first
            return {"domain": whois_domain,
                    "whois_error": f"WHOIS server answered for {sorted(answered_names)[0]}, not {whois_domain}"}

        normalized = {}
        raw_chunks: list[str] = []
        for key, value in data.items():
            if key == "raw":
                if isinstance(value, list):
                    raw_chunks.extend(str(v) for v in value if v)
                elif value:
                    raw_chunks.append(str(value))
                continue
            if isinstance(value, (list, tuple, set)):
                normalized[key] = [str(v) for v in value]
            elif isinstance(value, dict):
                normalized[key] = value
            elif value is None:
                normalized[key] = None
            else:
                normalized[key] = str(value)
        if not raw_chunks:
            text_value = getattr(data, "text", None)
            if text_value:
                raw_chunks.append(str(text_value))
        if "status" in normalized:
            statuses = normalized["status"]
            if not isinstance(statuses, list):
                statuses = [str(statuses)]
            compact = []
            for item in statuses:
                # Keep EPP status token and drop trailing help URL noise.
                token = str(item).strip().split()[0] if item else ""
                if token:
                    compact.append(token)
            if compact:
                normalized["status"] = sorted(set(compact))
        if raw_chunks:
            normalized["raw_whois"] = "\n\n".join(raw_chunks)
        normalized["domain_whois_record"] = self._build_domain_whois_record(normalized, whois_domain)
        normalized["domain"] = whois_domain

        # Backfill structural fields that RDAP has but port-43 WHOIS omitted.
        # python-whois often returns a non-empty object (domain_name is enough to
        # pass the has_material check below) while leaving dates/status/registrar
        # empty — particularly for privacy-protected or non-ARIN registries.
        if rdap_first:
            for field in ("creation_date", "updated_date", "expiration_date", "status", "name_servers", "registrar", "contacts"):
                if not normalized.get(field) and rdap_first.get(field):
                    normalized[field] = rdap_first[field]
            normalized["domain_whois_record"] = self._build_domain_whois_record(normalized, whois_domain)

        # If classic WHOIS returned essentially empty data, use RDAP as fallback.
        has_material = bool(
            str(normalized.get("domain_whois_record", "")).strip()
            or normalized.get("domain_name")
            or normalized.get("name_servers")
            or normalized.get("status")
        )
        if not has_material:
            rdap_fallback = rdap_first or self._domain_rdap_lookup(whois_domain)
            if rdap_fallback:
                return rdap_fallback
        return normalized

    @staticmethod
    def _domain_rdap_event_date(payload: dict[str, Any], action_tokens: tuple[str, ...]) -> str:
        events = payload.get("events", [])
        if not isinstance(events, list):
            return ""
        tokens = tuple(t.lower() for t in action_tokens)
        for event in events:
            if not isinstance(event, dict):
                continue
            action = str(event.get("eventAction", "")).lower()
            if any(token in action for token in tokens):
                return str(event.get("eventDate", "")).strip()
        return ""

    _RDAP_BOOTSTRAP_URL = "https://data.iana.org/rdap/dns.json"
    _rdap_bootstrap: dict[str, str] | None = None  # tld -> base URL (class-wide cache)
    _rdap_bootstrap_lock = threading.Lock()

    def _rdap_registry_base(self, domain: str) -> str:
        """Registry RDAP base URL for the domain's TLD via the IANA bootstrap file.

        Querying the registry directly (instead of the rdap.org redirector, which is
        Cloudflare-fronted and often 403s Tor exits) keeps strict mode on Tor.
        """
        try:
            from stealthops import psl
            zone = psl.analyze(domain).registry_zone
            if zone:
                return psl.REGISTRY_ZONES[zone]  # e.g. CentralNic for *.com.de
        except Exception:
            pass
        cls = type(self)
        with cls._rdap_bootstrap_lock:
            table = cls._rdap_bootstrap
        if table is None:
            table = {}
            try:
                response, _ = self._registry_get(self._RDAP_BOOTSTRAP_URL, RDAP_DOMAIN_TIMEOUT_SECONDS)
                response.raise_for_status()
                for entry in response.json().get("services", []):
                    if isinstance(entry, list) and len(entry) == 2 and entry[1]:
                        base = str(entry[1][0]).rstrip("/") + "/"
                        for tld in entry[0]:
                            table[str(tld).lower()] = base
            except Exception:
                return ""  # don't cache failures
            with cls._rdap_bootstrap_lock:
                cls._rdap_bootstrap = table
        tld = domain.rsplit(".", 1)[-1].lower()
        return table.get(tld, "")

    def _domain_rdap_lookup(self, domain: str) -> dict[str, Any] | None:
        cls = type(self)
        urls = []
        registry_base = self._rdap_registry_base(domain)
        if registry_base:
            urls.append(f"{registry_base}domain/{domain}")
        urls.append(f"https://rdap.org/domain/{domain}")
        payload: dict[str, Any] | None = None
        used_url = ""
        route_warning: str | None = None

        mismatch: str | None = None
        for url in urls:
            try:
                response, route_warning = self._registry_get(url, RDAP_DOMAIN_TIMEOUT_SECONDS)
                response.raise_for_status()
                candidate = response.json()
                answered = str(candidate.get("ldhName") or "").strip().rstrip(".").lower()
                if answered and answered != domain.lower():
                    # The registry answered for a different (parent) domain,
                    # e.g. DENIC returning com.de for <name>.com.de.
                    mismatch = answered
                    continue
                payload = candidate
                used_url = url
                break
            except RuntimeError as exc:
                if "Tor routing required" in str(exc):
                    raise
                continue
            except Exception:
                continue

        if not payload:
            if mismatch:
                self._last_rdap_mismatch = mismatch
            return None

        name_servers: list[str] = []
        for ns in payload.get("nameservers", []):
            if isinstance(ns, dict):
                value = str(ns.get("ldhName", "")).strip().rstrip(".")
                if value and value not in name_servers:
                    name_servers.append(value)

        registrar = ""
        for entity in payload.get("entities", []):
            if not isinstance(entity, dict):
                continue
            roles = [str(r).lower() for r in entity.get("roles", [])]
            if "registrar" not in roles:
                continue
            registrar = (
                cls._extract_vcard_field(entity, "fn")
                or cls._extract_vcard_field(entity, "org")
                or str(entity.get("handle", ""))
            ).strip()
            if registrar:
                break

        normalized: dict[str, Any] = {
            "domain": domain,
            "domain_name": str(payload.get("ldhName", domain)).strip() or domain,
            "name_servers": name_servers,
            "status": payload.get("status", []),
            "creation_date": cls._domain_rdap_event_date(payload, ("registration", "registered", "create")),
            "updated_date": cls._domain_rdap_event_date(payload, ("last changed", "last update", "update")),
            "expiration_date": cls._domain_rdap_event_date(payload, ("expiration", "expiry", "expire")),
            "whois_warning": f"domain WHOIS fallback via RDAP ({used_url})"
            + (f"; {route_warning}" if route_warning else ""),
        }
        if registrar:
            normalized["registrar"] = registrar

        # Follow registrar RDAP link to get registrant/admin/tech entity data.
        # Registry RDAP omits these; the registrar RDAP carries them (even when
        # the registrant is a privacy proxy, that data is still useful to show).
        registrar_rdap_url = ""
        for link in payload.get("links", []):
            if isinstance(link, dict) and str(link.get("rel", "")).lower() == "related":
                href = str(link.get("href", "")).strip()
                if href.startswith("https://"):
                    registrar_rdap_url = href
                    break
        if registrar_rdap_url:
            try:
                r2, _ = self._registry_get(registrar_rdap_url, RDAP_DOMAIN_TIMEOUT_SECONDS)
                if r2.status_code < 400:
                    reg_payload = r2.json()
                    contacts: dict[str, dict[str, str]] = {}
                    for entity in reg_payload.get("entities", []):
                        if not isinstance(entity, dict):
                            continue
                        roles = [str(r).lower() for r in entity.get("roles", [])]
                        # Map RDAP role names to the keys _build_contact_block expects.
                        rdap_to_contact_key = {"registrant": "registrant", "administrative": "admin", "technical": "tech"}
                        for rdap_role, contact_key in rdap_to_contact_key.items():
                            if rdap_role in roles and contact_key not in contacts:
                                contact_data = cls._vcard_contact(entity)
                                if contact_data:
                                    contacts[contact_key] = contact_data
                    if contacts:
                        normalized["contacts"] = contacts
            except Exception:
                pass

        normalized["domain_whois_record"] = cls._build_domain_whois_record(normalized, domain)
        return normalized

    @staticmethod
    def _reverse_name(ip: str) -> str:
        try:
            return ipaddress.ip_address(ip).reverse_pointer
        except ValueError:
            return ".".join(reversed(ip.split("."))) + ".in-addr.arpa"

    def address_lookup(self, domain: str, dns_data: dict[str, Any]) -> dict[str, Any]:
        result: dict[str, Any] = {
            "query": domain,
            "canonical_name": "",
            "aliases": [],
            "addresses": [],
        }
        if self._is_ip(domain):
            result["addresses"] = [domain]
            special_context = self._special_ip_context(domain)
            if special_context:
                class_name, rfc_ref = special_context
                result["canonical_name"] = domain
                result["address_lookup_error"] = (
                    f"reverse lookup unavailable for {class_name} ({rfc_ref})"
                )
                return result
            try:
                reverse_name = self._reverse_name(domain)
                ptr_values = self._route_dns(reverse_name, "PTR")
                if ptr_values:
                    result["canonical_name"] = str(ptr_values[0]).rstrip(".")
                    if len(ptr_values) > 1:
                        result["aliases"] = [str(v).rstrip(".") for v in ptr_values[1:]]
                else:
                    result["canonical_name"] = domain
                    result["address_lookup_error"] = "host not found"
            except Exception as exc:
                result["canonical_name"] = domain
                result["address_lookup_error"] = self._short_error(exc)
        else:
            # DoH (not the OS resolver) so the lookup follows the routing mode and
            # never leaks as plaintext DNS. Mirrors gethostbyname_ex(): canonical
            # name = end of the CNAME chain, aliases = names that pointed to it.
            try:
                answers, _warning = self._dns_answers(domain, "A")
                chain = [a for a in answers if a.get("type") == _DNS_TYPE_CODES["CNAME"]]
                addresses = [
                    str(a.get("data", "")).strip()
                    for a in answers
                    if a.get("type") == _DNS_TYPE_CODES["A"] and a.get("data")
                ]
                if chain:
                    result["canonical_name"] = str(chain[-1].get("data", "")).rstrip(".")
                    result["aliases"] = [str(a.get("name", "")).rstrip(".") for a in chain if a.get("name")]
                else:
                    result["canonical_name"] = domain
                result["addresses"] = addresses
                if not addresses:
                    result["address_lookup_error"] = "no A record"
            except Exception as exc:
                result["address_lookup_error"] = self._short_error(exc)

        # Merge in DNS answers to avoid empty or incomplete address sets.
        merged = []
        for value in result.get("addresses", []):
            if value not in merged:
                merged.append(value)
        for value in dns_data.get("a", []):
            if value not in merged:
                merged.append(value)
        for value in dns_data.get("aaaa", []):
            if value not in merged:
                merged.append(value)
        result["addresses"] = merged

        if not result.get("canonical_name"):
            cname = dns_data.get("cname", [])
            if cname:
                result["canonical_name"] = str(cname[0]).rstrip(".")
            else:
                result["canonical_name"] = domain

        return result

    @staticmethod
    def _first_ip(dns_data: dict[str, Any]) -> str | None:
        for key in ("a", "aaaa"):
            values = dns_data.get(key, [])
            for value in values:
                try:
                    ipaddress.ip_address(str(value))
                    return str(value)
                except ValueError:
                    continue
        return None

    def _ripestat_origin(self, ip: str, proxies: dict[str, str] | None) -> dict[str, Any]:
        """Origin ASN + announced prefix from RIPEstat network-info (registry route)."""
        try:
            response = routed_get("https://stat.ripe.net/data/network-info/data.json", proxies,
                                  params={"resource": ip}, headers={"accept": "application/json"},
                                  timeout=(1.5, RDAP_TIMEOUT_SECONDS))
            response.raise_for_status()
            data = (response.json() or {}).get("data") or {}
        except Exception:
            return {}
        asns = [str(a) for a in data.get("asns") or [] if str(a).isdigit()]
        if not asns:
            return {}
        out: dict[str, Any] = {"asn": asns[0], "asn_source": "ripestat"}
        if data.get("prefix"):
            out["routed_prefix"] = data["prefix"]
        return out

    def _ip_whois_fallback(self, ip: str) -> dict[str, Any]:
        """Port-43 WHOIS for IPs: RIPE/AFRINIC/APNIC/LACNIC RDAP omits route objects,
        so the ASN (origin:) and network description (descr:) only appear in WHOIS."""
        cls = type(self)
        if not self._port43_allowed():
            return {}
        try:
            import whois as _whois
            data = _whois.whois(ip, timeout=WHOIS_TIMEOUT_SECONDS, quiet=True)
        except Exception:
            return {}

        raw_chunks: list[str] = []
        if hasattr(data, "get"):
            raw_val = data.get("raw")
            if isinstance(raw_val, list):
                raw_chunks.extend(str(v) for v in raw_val if v)
            elif raw_val:
                raw_chunks.append(str(raw_val))
        text_val = getattr(data, "text", None)
        if text_val:
            raw_chunks.append(str(text_val))
        raw_text = "\n".join(raw_chunks).strip()
        if not raw_text:
            return {}

        out: dict[str, Any] = {}
        for line in raw_text.splitlines():
            line = line.strip()
            if not line or line.startswith("%") or line.startswith("#"):
                continue
            if ":" not in line:
                continue
            key, _, value = line.partition(":")
            key = key.strip().lower()
            value = value.strip()
            if not value:
                continue
            if key == "origin" and "asn" not in out:
                stripped = value.upper()
                if stripped.startswith("AS"):
                    stripped = stripped[2:]
                if stripped.isdigit():
                    out["asn"] = stripped
            if key == "descr" and "descr" not in out:
                out["descr"] = value
            if key == "orgname" and "org_name" not in out:
                out["org_name"] = value
            if key in ("abuse-mailbox", "orgabuseemail") and "abuse_email" not in out:
                if "@" in value:
                    out["abuse_email"] = value
        return out

    @classmethod
    def _vcard_contact(cls, entity: dict[str, Any]) -> dict[str, str]:
        out: dict[str, str] = {}
        vcard = entity.get("vcardArray")
        if not isinstance(vcard, list) or len(vcard) < 2 or not isinstance(vcard[1], list):
            return out
        for item in vcard[1]:
            if not isinstance(item, list) or len(item) < 4:
                continue
            field = str(item[0]).lower()
            value = item[3]
            if field == "fn" and not out.get("name"):
                out["name"] = str(value).strip()
            elif field == "org" and not out.get("organization"):
                out["organization"] = str(value).strip()
            elif field in ("tel", "phone") and not out.get("phone"):
                val = str(value).strip()
                out["phone"] = val[4:] if val.startswith("tel:") else val
            elif field == "email" and not out.get("email"):
                out["email"] = str(value).strip()
            elif field == "adr" and isinstance(value, list) and len(value) >= 7:
                def _nv(v: Any) -> str:
                    return str(v).strip() if v else ""
                if _nv(value[2]) and not out.get("street"):
                    out["street"] = _nv(value[2])
                if _nv(value[3]) and not out.get("city"):
                    out["city"] = _nv(value[3])
                if _nv(value[4]) and not out.get("state"):
                    out["state"] = _nv(value[4])
                if _nv(value[5]) and not out.get("postal_code"):
                    out["postal_code"] = _nv(value[5])
                if _nv(value[6]) and not out.get("country"):
                    out["country"] = _nv(value[6])
        return out

    @staticmethod
    def _extract_vcard_field(entity: dict[str, Any], field_name: str) -> str | None:
        vcard = entity.get("vcardArray")
        if not isinstance(vcard, list) or len(vcard) < 2 or not isinstance(vcard[1], list):
            return None
        for item in vcard[1]:
            if isinstance(item, list) and len(item) >= 4 and str(item[0]).lower() == field_name:
                value = item[3]
                if isinstance(value, list):
                    return " ".join(str(v) for v in value if v)
                return str(value)
        return None

    @staticmethod
    def _format_network_whois_record(payload: dict[str, Any], source_url: str) -> str:
        lines: list[str] = []
        lines.append(f"Source: {source_url}")
        lines.append("")

        def add(label: str, key: str) -> None:
            value = payload.get(key)
            if value not in (None, ""):
                lines.append(f"{label}: {value}")

        add("Handle", "handle")
        add("Net Name", "name")
        add("Start Address", "startAddress")
        add("End Address", "endAddress")
        add("IP Version", "ipVersion")
        add("ASN", "asn")
        add("ASN Organization", "asn_org")
        add("Type", "type")
        add("Country", "country")
        add("Parent Handle", "parentHandle")

        cidr_values: list[str] = []
        for cidr_item in payload.get("cidr0_cidrs", []):
            if not isinstance(cidr_item, dict):
                continue
            prefix = cidr_item.get("v4prefix") or cidr_item.get("v6prefix")
            length = cidr_item.get("length")
            if prefix and length is not None:
                cidr_values.append(f"{prefix}/{length}")
        if cidr_values:
            lines.append(f"CIDR: {', '.join(cidr_values)}")

        events = payload.get("events", [])
        if isinstance(events, list) and events:
            lines.append("")
            lines.append("Events:")
            for event in events:
                if not isinstance(event, dict):
                    continue
                action = event.get("eventAction", "event")
                date = event.get("eventDate", "")
                actor = event.get("eventActor", "")
                suffix = f" ({actor})" if actor else ""
                lines.append(f"- {action}: {date}{suffix}")

        entities = payload.get("entities", [])
        if isinstance(entities, list) and entities:
            lines.append("")
            lines.append("Entities:")
            for entity in entities:
                if not isinstance(entity, dict):
                    continue
                handle = str(entity.get("handle", "")).strip() or "-"
                roles = ", ".join(str(r) for r in entity.get("roles", []) if r) or "-"
                name = (
                    StealthQueryEngine._extract_vcard_field(entity, "fn")
                    or StealthQueryEngine._extract_vcard_field(entity, "org")
                    or "-"
                )
                email = StealthQueryEngine._extract_vcard_field(entity, "email") or "-"
                phone = StealthQueryEngine._extract_vcard_field(entity, "tel") or "-"
                lines.append(f"- Handle: {handle}")
                lines.append(f"  Name: {name}")
                lines.append(f"  Roles: {roles}")
                lines.append(f"  Email: {email}")
                lines.append(f"  Phone: {phone}")

        return "\n".join(lines).strip()

    @staticmethod
    def _extract_asn(payload: dict[str, Any]) -> str | None:
        def normalize(candidate: Any) -> str | None:
            text = str(candidate or "").strip().upper()
            if not text:
                return None
            if text.startswith("AS") and text[2:].isdigit():
                return text[2:]
            if text.isdigit():
                return text
            return None

        candidates: list[str] = []
        for key in (
            "asn",
            "asNumber",
            "originAutnum",
            "origin_autnum",
            "arin_originas0_originautnums",
            "originAutnums",
        ):
            value = payload.get(key)
            if isinstance(value, list):
                for item in value:
                    found = normalize(item)
                    if found and found not in candidates:
                        candidates.append(found)
            else:
                found = normalize(value)
                if found and found not in candidates:
                    candidates.append(found)

        for section in ("remarks", "notices"):
            values = payload.get(section, [])
            if not isinstance(values, list):
                continue
            for entry in values:
                if not isinstance(entry, dict):
                    continue
                for line in entry.get("description", []):
                    text = str(line or "")
                    for match in re.findall(r"\bAS(\d{1,10})\b", text, flags=re.IGNORECASE):
                        token = str(match).strip()
                        if token and token not in candidates:
                            candidates.append(token)

        return candidates[0] if candidates else None

    @staticmethod
    def _special_ip_context(ip_value: str) -> tuple[str, str] | None:
        try:
            ip_obj = ipaddress.ip_address(ip_value)
        except ValueError:
            return None

        def in_net(cidr: str) -> bool:
            return ip_obj in ipaddress.ip_network(cidr)

        if ip_obj.version == 4:
            if in_net("10.0.0.0/8") or in_net("172.16.0.0/12") or in_net("192.168.0.0/16"):
                return ("private-use address space", "RFC 1918")
            if in_net("100.64.0.0/10"):
                return ("shared address space (carrier-grade NAT)", "RFC 6598")
            if in_net("169.254.0.0/16"):
                return ("link-local address space", "RFC 3927")
            if in_net("127.0.0.0/8"):
                return ("loopback address space", "RFC 1122")
            if in_net("198.18.0.0/15"):
                return ("benchmark testing address space", "RFC 2544")
            if in_net("192.0.2.0/24") or in_net("198.51.100.0/24") or in_net("203.0.113.0/24"):
                return ("documentation address space", "RFC 5737")
            if in_net("240.0.0.0/4"):
                return ("reserved address space", "RFC 1112")
        else:
            if in_net("fc00::/7"):
                return ("unique-local address space", "RFC 4193")
            if in_net("fe80::/10"):
                return ("link-local address space", "RFC 4291")
            if in_net("::1/128"):
                return ("loopback address", "RFC 4291")
            if in_net("2001:db8::/32"):
                return ("documentation address space", "RFC 3849")

        if ip_obj.is_multicast:
            if ip_obj.version == 4:
                return ("multicast address space", "RFC 5771")
            return ("multicast address space", "RFC 4291")
        if ip_obj.is_reserved:
            return ("reserved address space", "IANA special-purpose registries")

        return None

    def network_whois_lookup(self, dns_data: dict[str, Any], ip_override: str | None = None) -> dict[str, Any]:
        ip_value = ip_override or self._first_ip(dns_data)
        if not ip_value:
            return {"network_whois_error": "no A/AAAA record available for network whois"}

        now = datetime.utcnow().timestamp()
        cached = self._network_whois_cache.get(ip_value)
        if cached and (now - cached[0]) <= NETWORK_WHOIS_CACHE_TTL_SECONDS:
            return dict(cached[1])

        result: dict[str, Any] = {"ip": ip_value}
        special_context = self._special_ip_context(ip_value)
        if special_context:
            class_name, rfc_ref = special_context
            result["network_whois_error"] = f"RDAP unavailable for {class_name} ({rfc_ref})"
            result["asn_unavailable_reason"] = f"ASN is unavailable for {class_name} ({rfc_ref})"
            self._network_whois_cache[ip_value] = (datetime.utcnow().timestamp(), dict(result))
            return result

        try:
            proxies = self._proxies_for("registry")
        except RuntimeError as exc:
            result["network_whois_error"] = self._short_error(exc)
            return result
        if not proxies and self.uses_tor("registry"):
            result["network_whois_warning"] = "non-tor fallback used"

        urls = [
            f"https://rdap.org/ip/{ip_value}",
            f"https://rdap.arin.net/registry/ip/{ip_value}",
        ]
        errors: list[str] = []
        payload: dict[str, Any] | None = None
        used_url: str | None = None
        deadline = datetime.utcnow().timestamp() + NETWORK_WHOIS_BUDGET_SECONDS

        pool = ThreadPoolExecutor(max_workers=min(2, len(urls)))
        future_map = {}
        try:
            remaining = max(0.5, min(RDAP_TIMEOUT_SECONDS, deadline - datetime.utcnow().timestamp()))
            for url in urls:
                future_map[
                    pool.submit(
                        routed_get,
                        url,
                        proxies,
                        headers={"accept": "application/rdap+json, application/json"},
                        timeout=(1.5, remaining),
                    )
                ] = url

            while future_map and datetime.utcnow().timestamp() < deadline:
                remaining_wait = max(0.0, deadline - datetime.utcnow().timestamp())
                if remaining_wait <= 0:
                    break
                try:
                    future = next(as_completed(list(future_map.keys()), timeout=remaining_wait))
                except Exception:
                    break
                url = future_map.pop(future)
                try:
                    response = future.result()
                    response.raise_for_status()
                    payload = response.json()
                    used_url = url
                    break
                except Exception as exc:
                    err = self._short_error(exc)
                    if err and err not in errors:
                        errors.append(err)
        finally:
            # Do not wait on slower sibling request once we have a winner or timeout budget is reached.
            pool.shutdown(wait=False, cancel_futures=True)

        if payload is None:
            # Some RDAP providers block/rate-limit Tor exits; retry network WHOIS over public route once.
            should_public_retry = (
                bool(proxies)
                and self._fallback_allowed()
                and any(
                    marker in "; ".join(errors).lower()
                    for marker in ("403", "forbidden", "429", "timed out", "timeout")
                )
            )
            if should_public_retry:
                public_errors: list[str] = []
                for url in urls:
                    try:
                        response = requests.get(
                            url,
                            headers={"accept": "application/rdap+json, application/json"},
                            proxies=None,
                            timeout=(1.5, RDAP_TIMEOUT_SECONDS),
                        )
                        response.raise_for_status()
                        payload = response.json()
                        used_url = url
                        result["network_whois_warning"] = "tor blocked/unavailable for RDAP; public fallback used"
                        break
                    except Exception as exc:
                        err = self._short_error(exc)
                        if err and err not in public_errors:
                            public_errors.append(err)
                if payload is None and public_errors:
                    errors = errors + public_errors

        if payload is None:
            if errors:
                result["network_whois_error"] = "; ".join(errors[:2])
            else:
                result["network_whois_error"] = "network whois lookup timed out"
            self._network_whois_cache[ip_value] = (datetime.utcnow().timestamp(), dict(result))
            return result

        asn = self._extract_asn(payload)
        whois_extra: dict[str, Any] = {}
        if not asn:
            # RIPE/APNIC/LACNIC RDAP omits the origin ASN.  RIPEstat's routing view answers for
            # every registry over HTTPS in ~0.7 s; port-43 WHOIS (referral chain, up to ~5 s and
            # often without an origin: line) is only the last resort.
            whois_extra = self._ripestat_origin(ip_value, proxies) or self._ip_whois_fallback(ip_value)
            if whois_extra.get("asn"):
                asn = whois_extra["asn"]
                try:
                    asn_rdap = self.asn_rdap_lookup(asn)
                    if asn_rdap.get("org_name"):
                        result["asn_org"] = asn_rdap["org_name"]
                except Exception:
                    pass

        if asn:
            result["asn"] = asn
            if whois_extra.get("routed_prefix"):
                result["routed_prefix"] = whois_extra["routed_prefix"]
        else:
            result["asn_unavailable_reason"] = "RDAP response does not include origin ASN data for this IP"

        result["rdap_url"] = used_url
        payload_for_render = dict(payload)
        if asn:
            payload_for_render["asn"] = asn
        if result.get("asn_org"):
            payload_for_render["asn_org"] = result["asn_org"]
        result["network_whois_record"] = self._format_network_whois_record(payload_for_render, used_url or "unknown")
        for src_key, dst_key in (
            ("name", "net_name"),
            ("handle", "net_handle"),
            ("startAddress", "start_address"),
            ("endAddress", "end_address"),
            ("ipVersion", "ip_version"),
            ("type", "net_type"),
            ("country", "country"),
            ("parentHandle", "parent_handle"),
        ):
            value = payload.get(src_key)
            if value:
                result[dst_key] = str(value)

        cidr_values = []
        for cidr_item in payload.get("cidr0_cidrs", []):
            if isinstance(cidr_item, dict):
                v4pref = cidr_item.get("v4prefix")
                v4len = cidr_item.get("length")
                v6pref = cidr_item.get("v6prefix")
                v6len = cidr_item.get("length")
                if v4pref and v4len is not None:
                    cidr_values.append(f"{v4pref}/{v4len}")
                elif v6pref and v6len is not None:
                    cidr_values.append(f"{v6pref}/{v6len}")
        if cidr_values:
            result["cidr"] = ", ".join(cidr_values)

        entities = payload.get("entities", [])
        if isinstance(entities, list):
            chosen_org = None
            abuse_email = None
            abuse_phone = None
            for entity in entities:
                if not isinstance(entity, dict):
                    continue
                roles = [str(r).lower() for r in entity.get("roles", [])]
                org_name = (
                    self._extract_vcard_field(entity, "fn")
                    or self._extract_vcard_field(entity, "org")
                    or entity.get("handle")
                )
                email = self._extract_vcard_field(entity, "email")
                phone = self._extract_vcard_field(entity, "tel")
                if not chosen_org and org_name:
                    chosen_org = str(org_name)
                if "abuse" in roles:
                    if email:
                        abuse_email = str(email)
                    if phone:
                        abuse_phone = str(phone)
            # For non-ARIN RIRs the RDAP entity is often a contact person rather
            # than the network org. If port-43 WHOIS provided a descr (network
            # description from the inetnum block), prefer it as the org name.
            whois_org = whois_extra.get("descr") or whois_extra.get("org_name")
            if whois_org:
                result["organization"] = whois_org
            elif chosen_org:
                result["organization"] = chosen_org
            if abuse_email:
                result["abuse_email"] = abuse_email
            elif whois_extra.get("abuse_email"):
                result["abuse_email"] = whois_extra["abuse_email"]
            if abuse_phone:
                result["abuse_phone"] = abuse_phone

        self._network_whois_cache[ip_value] = (datetime.utcnow().timestamp(), dict(result))
        return result

    @staticmethod
    def _format_asn_rdap_record(payload: dict[str, Any], source_url: str) -> str:
        lines: list[str] = [f"Source: {source_url}", ""]

        def add(label: str, key: str) -> None:
            value = payload.get(key)
            if value not in (None, ""):
                lines.append(f"{label}: {value}")

        add("Handle", "handle")
        add("Name", "name")
        add("Type", "type")
        add("Country", "country")

        start = payload.get("startAutnum")
        end = payload.get("endAutnum")
        if start is not None and end is not None and int(start) != int(end):
            lines.append(f"Autnum Range: {start}-{end}")

        events = payload.get("events", [])
        if isinstance(events, list) and events:
            lines.append("")
            lines.append("Events:")
            for event in events:
                if not isinstance(event, dict):
                    continue
                action = event.get("eventAction", "event")
                date = event.get("eventDate", "")
                lines.append(f"- {action}: {date}")

        entities = payload.get("entities", [])
        if isinstance(entities, list) and entities:
            lines.append("")
            lines.append("Entities:")
            for entity in entities:
                if not isinstance(entity, dict):
                    continue
                handle = str(entity.get("handle", "")).strip() or "-"
                roles = ", ".join(str(r) for r in entity.get("roles", []) if r) or "-"
                name = (
                    StealthQueryEngine._extract_vcard_field(entity, "fn")
                    or StealthQueryEngine._extract_vcard_field(entity, "org")
                    or "-"
                )
                email = StealthQueryEngine._extract_vcard_field(entity, "email") or "-"
                phone = StealthQueryEngine._extract_vcard_field(entity, "tel") or "-"
                lines.append(f"- Handle: {handle}")
                lines.append(f"  Name: {name}")
                lines.append(f"  Roles: {roles}")
                lines.append(f"  Email: {email}")
                lines.append(f"  Phone: {phone}")

        return "\n".join(lines).strip()

    def asn_rdap_lookup(self, asn: str) -> dict[str, Any]:
        urls = [
            f"https://rdap.org/autnum/{asn}",
            f"https://rdap.arin.net/registry/autnum/{asn}",
        ]
        payload: dict[str, Any] | None = None
        used_url = ""
        errors: list[str] = []

        for url in urls:
            try:
                response, _ = self._registry_get(url, RDAP_TIMEOUT_SECONDS)
                response.raise_for_status()
                payload = response.json()
                used_url = url
                break
            except Exception as exc:
                err = self._short_error(exc)
                if err and err not in errors:
                    errors.append(err)
                if "Tor routing required" in err:
                    break

        if payload is None:
            return {
                "asn": asn,
                "asn_rdap_error": "; ".join(errors) if errors else "RDAP lookup failed",
            }

        result: dict[str, Any] = {"asn": asn, "rdap_url": used_url}

        for src, dst in (
            ("name", "name"),
            ("type", "type"),
            ("handle", "handle"),
            ("country", "country"),
        ):
            value = payload.get(src)
            if value:
                result[dst] = str(value)

        start = payload.get("startAutnum")
        end = payload.get("endAutnum")
        if start is not None and end is not None and int(start) != int(end):
            result["autnum_range"] = f"{start}-{end}"

        creation = self._domain_rdap_event_date(payload, ("registration", "registered", "create"))
        updated = self._domain_rdap_event_date(payload, ("last changed", "last update", "update"))
        if creation:
            result["creation_date"] = creation
        if updated:
            result["updated_date"] = updated

        entities = payload.get("entities", [])
        if isinstance(entities, list):
            # First pass: registrant role gets priority for org_name.
            for entity in entities:
                if not isinstance(entity, dict):
                    continue
                roles = [str(r).lower() for r in entity.get("roles", [])]
                if "registrant" not in roles:
                    continue
                org_name = (
                    self._extract_vcard_field(entity, "fn")
                    or self._extract_vcard_field(entity, "org")
                    or entity.get("handle")
                )
                if org_name:
                    result["org_name"] = str(org_name)
                    break
            # Second pass: abuse contact + fallback org_name.
            for entity in entities:
                if not isinstance(entity, dict):
                    continue
                roles = [str(r).lower() for r in entity.get("roles", [])]
                email = self._extract_vcard_field(entity, "email")
                phone = self._extract_vcard_field(entity, "tel")
                if "abuse" in roles:
                    if email:
                        result["abuse_email"] = str(email)
                    if phone:
                        result["abuse_phone"] = str(phone)
                if not result.get("org_name"):
                    org_name = (
                        self._extract_vcard_field(entity, "fn")
                        or self._extract_vcard_field(entity, "org")
                        or entity.get("handle")
                    )
                    if org_name:
                        result["org_name"] = str(org_name)

        result["asn_rdap_record"] = self._format_asn_rdap_record(payload, used_url)
        return result

    def header_inspect(self, url: str) -> dict[str, Any]:
        target = url if url.startswith(("http://", "https://")) else f"https://{url}"
        if self.config.passive_only:
            return {"url": target, "skipped": True, "skip_reason": PASSIVE_SKIP_NOTE}
        try:
            proxies = self._proxies_for("target")
        except RuntimeError as exc:
            return {"url": target, "header_error": self._short_error(exc), "tor_routed": False}
        tor_routed = bool(proxies)
        route_warning = "non-tor fallback used" if (self.uses_tor("target") and not proxies) else None

        try:
            parsed = urlparse(target)
            if parsed.scheme not in {"http", "https"}:
                return {
                    "url": target,
                    "header_error": "unsupported URL scheme for header inspection",
                    "tor_routed": tor_routed,
                }
            host = str(parsed.hostname or "").strip()
            if not host:
                return {"url": target, "header_error": "invalid URL host", "tor_routed": tor_routed}
            if host.lower() == "localhost" or host.endswith(".local"):
                return {
                    "url": target,
                    "header_error": "blocked: local hostnames are not allowed",
                    "tor_routed": tor_routed,
                }

            resolved_ips: set[str] = set()
            try:
                # Resolve via DoH (routing-aware) rather than the OS resolver,
                # which would leak the target hostname as plaintext DNS.
                if self._is_ip(host):
                    resolved_ips.add(host)
                else:
                    for rtype in ("A", "AAAA"):
                        try:
                            resolved_ips.update(self._route_dns(host, rtype))
                        except Exception:
                            pass
            except OSError:
                # If DNS resolution fails here, allow requests.get to return the canonical error.
                pass

            def blocked_ip_reason(value: str) -> str | None:
                try:
                    ip_obj = ipaddress.ip_address(value)
                except ValueError:
                    return None
                if ip_obj.is_loopback:
                    return "blocked: loopback targets are not allowed"
                if ip_obj.is_private:
                    return "blocked: private IP targets are not allowed"
                if ip_obj.is_link_local:
                    return "blocked: link-local targets are not allowed"
                if ip_obj.is_multicast:
                    return "blocked: multicast targets are not allowed"
                if ip_obj.is_reserved:
                    return "blocked: reserved IP targets are not allowed"
                if ip_obj.is_unspecified:
                    return "blocked: unspecified IP targets are not allowed"
                if str(ip_obj) in {"169.254.169.254", "100.100.100.200"}:
                    return "blocked: cloud metadata endpoint targets are not allowed"
                return None

            host_block = blocked_ip_reason(host)
            if host_block:
                return {"url": target, "header_error": host_block, "tor_routed": tor_routed}

            for resolved in resolved_ips:
                reason = blocked_ip_reason(resolved)
                if reason:
                    return {"url": target, "header_error": reason, "tor_routed": tor_routed}
        except Exception:
            # Continue and surface canonical request failure below.
            pass

        try:
            response = routed_get(
                target,
                proxies,
                timeout=HTTP_TIMEOUT_SECONDS,
                allow_redirects=True,
            )
            out = {
                "url": target,
                "status_code": response.status_code,
                "final_url": response.url,
                "headers": dict(response.headers),
                "tor_routed": tor_routed,
            }
            if tor_routed and self._looks_like_tor_challenge(response):
                out["header_warning"] = (
                    "site appears to block or challenge Tor exits; headers may reflect "
                    "the challenge page, not the real site"
                )
            if route_warning:
                out["header_warning"] = "; ".join(w for w in (route_warning, out.get("header_warning")) if w)
            return out
        except Exception as exc:
            if tor_routed:
                self._tor_failed()
            return {"url": target, "header_error": self._short_error(exc), "tor_routed": tor_routed}

    @staticmethod
    def _looks_like_tor_challenge(response: requests.Response) -> bool:
        headers = {k.lower(): str(v).lower() for k, v in response.headers.items()}
        if headers.get("cf-mitigated") == "challenge":
            return True
        if response.status_code in (403, 429, 503) and (
            "cloudflare" in headers.get("server", "") or "akamai" in headers.get("server", "")
            or "x-amzn-waf-action" in headers or "x-sucuri-id" in headers
        ):
            return True
        return False

    def run_all(self, target: str, include_headers: bool = True) -> dict[str, Any]:
        return self.run_all_staged(target, include_headers=include_headers)

    def run_all_staged(
        self,
        target: str,
        on_update: Callable[[dict[str, Any]], None] | None = None,
        include_headers: bool = True,
    ) -> dict[str, Any]:
        def emit(snapshot: dict[str, Any]) -> None:
            if not on_update:
                return
            try:
                on_update(dict(snapshot))
            except Exception:
                pass

        lookup_target = self._normalize_lookup_target(target)
        is_ip = self._is_ip(lookup_target)
        passive = self.config.passive_only
        if passive:
            include_headers = False
        out: dict[str, Any] = {}

        # ASN targets skip DNS/WHOIS/MX/headers — only RDAP autnum lookup applies.
        asn_num = self._as_asn_num(lookup_target)
        if asn_num:
            asn_data = self.asn_rdap_lookup(asn_num)
            final: dict[str, Any] = {
                "asn_query": asn_num,
                "asn_rdap": asn_data,
                "address": {"query": target, "canonical_name": "", "aliases": [], "addresses": []},
                "dns": self._empty_dns_payload(target),
                "mx": {"domain": target, "mx": []},
                "whois": {"whois_error": "not applicable for ASN targets"},
                "network_whois": {},
                "headers": {"url": target, "skipped": True},
            }
            emit(final)
            return final

        # Short-circuit special-purpose IPs before resolver/WHOIS work.
        if is_ip:
            special_context = self._special_ip_context(lookup_target)
            if special_context:
                class_name, rfc_ref = special_context
                address_data = {
                    "query": lookup_target,
                    "canonical_name": lookup_target,
                    "aliases": [],
                    "addresses": [lookup_target],
                    "address_lookup_error": f"reverse lookup unavailable for {class_name} ({rfc_ref})",
                }
                dns_data = self._empty_dns_payload(lookup_target)
                whois_data = {"whois_error": f"WHOIS unavailable for {class_name} ({rfc_ref})"}
                mx_data = {"domain": lookup_target, "mx": []}
                network_whois_data = self.network_whois_lookup({}, ip_override=lookup_target)
                # For special-purpose IPs, skip HTTP probing to avoid avoidable connection timeouts.
                headers_data = {"url": target, "skipped": True}
                final = {
                    "address": address_data,
                    "dns": dns_data,
                    "mx": mx_data,
                    "whois": whois_data,
                    "network_whois": network_whois_data,
                    "headers": headers_data,
                }
                emit(final)
                return final

        dns_target = lookup_target
        whois_target = lookup_target
        network_ip = lookup_target if is_ip else None

        if is_ip and passive:
            # Reverse DNS asks the IP's (possibly attacker-run) reverse zone: skip.
            address_data = {
                "query": lookup_target,
                "canonical_name": lookup_target,
                "aliases": [],
                "addresses": [lookup_target],
                "address_lookup_error": f"reverse DNS {PASSIVE_SKIP_NOTE}",
            }
            dns_target = lookup_target
            whois_target = ""
        elif is_ip:
            # For IP targets, use reverse DNS host for DNS/WHOIS context when available.
            placeholder_dns = self._empty_dns_payload(lookup_target)
            address_data = self.address_lookup(lookup_target, placeholder_dns)
            canonical = str(address_data.get("canonical_name", "")).strip().rstrip(".")
            if canonical and canonical != lookup_target:
                dns_target = canonical
                whois_target = self._guess_domain_from_host(canonical)
                address_data["derived_domain"] = whois_target
            else:
                dns_target = lookup_target
                whois_target = ""
        else:
            dns_target = lookup_target
            whois_target = lookup_target
            # Emit an immediate placeholder so the panel appears instantly.
            address_data = {
                "query": lookup_target,
                "canonical_name": lookup_target,
                "aliases": [],
                "addresses": [],
            }
            out["address"] = address_data

        emit({"address": address_data} if address_data else {})

        with ThreadPoolExecutor(max_workers=6) as pool:
            live = not passive
            dns_future = pool.submit(self.dns_lookup, dns_target) if live and not self._is_ip(dns_target) else None
            # Cloud tenant (M365 / Google) — domain targets only; free + keyless.
            tenant_future = pool.submit(self.tenant_probe, lookup_target) if not is_ip else None
            popularity_future = pool.submit(self.popularity_lookup, lookup_target) if not is_ip else None
            mx_future = (
                pool.submit(self.mx_lookup, whois_target or dns_target)
                if live and not self._is_ip(whois_target or dns_target)
                else None
            )

            def on_whois_retry(next_attempt: int, total_attempts: int, reason: str) -> None:
                retry_snapshot = dict(out)
                retry_snapshot["whois"] = {
                    "domain": whois_target,
                    "whois_warning": f"Retrying... ({next_attempt}/{total_attempts}) after: {reason}",
                }
                emit(retry_snapshot)

            whois_future = (
                pool.submit(self.whois_lookup, whois_target, on_retry=on_whois_retry)
                if whois_target
                else None
            )
            header_future = pool.submit(self.header_inspect, target) if include_headers else None
            network_future = pool.submit(self.network_whois_lookup, {}, network_ip) if network_ip else None
            address_future = (
                pool.submit(self.address_lookup, lookup_target, self._empty_dns_payload(lookup_target))
                if live and not is_ip
                else None
            )

            future_map = {}
            if dns_future:
                future_map[dns_future] = "dns"
            if mx_future:
                future_map[mx_future] = "mx"
            if whois_future:
                future_map[whois_future] = "whois"
            if header_future:
                future_map[header_future] = "headers"
            if network_future:
                future_map[network_future] = "network_whois"
            if address_future:
                future_map[address_future] = "address"
            if tenant_future:
                future_map[tenant_future] = "tenant_raw"
            if popularity_future:
                future_map[popularity_future] = "popularity"

            if not header_future:
                out["headers"] = {"url": target, "skipped": True}
                if passive:
                    out["headers"]["skip_reason"] = PASSIVE_SKIP_NOTE
                emit(out)
            else:
                # Placeholder until the (possibly Tor-routed, slower) fetch lands.
                out["headers"] = {"url": target, "pending": True, "tor_routed": self.uses_tor("target")}
            if not dns_future:
                out["dns"] = self._empty_dns_payload(dns_target)
                if passive:
                    out["dns"]["dns_error"] = PASSIVE_SKIP_NOTE
                emit(out)
            if not mx_future:
                out["mx"] = {"domain": dns_target, "mx": []}
                if passive and not is_ip:
                    out["mx"]["mx_error"] = PASSIVE_SKIP_NOTE
                emit(out)
            if not whois_future:
                out["whois"] = {"whois_error": "unable to derive domain for whois from IP target"}
                emit(out)

            for future in as_completed(list(future_map.keys())):
                key = future_map[future]
                try:
                    result = future.result()
                    if key == "whois" and isinstance(result, dict):
                        result = self._annotate_sparse_whois(result)
                    out[key] = result
                except Exception as exc:
                    if key == "headers":
                        out[key] = {"url": target, "header_error": self._short_error(exc), "tor_routed": self.uses_tor("target")}
                    elif key == "whois":
                        out[key] = {"whois_error": self._short_error(exc)}
                    elif key == "mx":
                        out[key] = {"domain": dns_target, "mx_error": self._short_error(exc), "mx": []}
                    elif key == "network_whois":
                        out[key] = {"ip": network_ip, "network_whois_error": self._short_error(exc)}
                    elif key == "tenant_raw":
                        out[key] = {"domain": lookup_target, "openid": {"error": self._short_error(exc)}, "realm": {}}
                    elif key == "address":
                        out[key] = {
                            "query": lookup_target,
                            "canonical_name": lookup_target,
                            "aliases": [],
                            "addresses": [],
                            "address_lookup_error": self._short_error(exc),
                        }
                    else:
                        out[key] = self._empty_dns_payload(dns_target)
                        out[key]["dns_error"] = self._short_error(exc)
                if key != "tenant_raw":
                    emit(out)

        dns_data = out.get("dns", self._empty_dns_payload(dns_target))
        mx_data = out.get("mx", {"domain": dns_target, "mx": []})
        whois_data = out.get("whois", {"whois_error": "unable to derive domain for whois from IP target"})
        headers_data = out.get(
            "headers",
            {"url": target, "skipped": True} if not include_headers else {"url": target, "tor_routed": self.uses_tor("target")},
        )

        if is_ip and not passive:
            try:
                dns_data["ptr"] = self._route_dns(self._reverse_name(lookup_target), "PTR")
            except Exception as ptr_exc:
                dns_data["ptr_error"] = self._short_error(ptr_exc)

            # Pull authoritative context from derived registrable domain where possible.
            if whois_target:
                root_dns = self.dns_lookup(whois_target)
                for key in ("ns", "soa", "txt", "caa"):
                    dns_data[key] = self._merge_unique(dns_data.get(key, []), root_dns.get(key, []))
                for err_key in (k for k in root_dns.keys() if k.endswith("_error")):
                    dns_data.setdefault(err_key, root_dns[err_key])
            out["dns"] = dns_data
            emit(out)

        if not is_ip and passive:
            address_data = dict(address_data)
            address_data["address_lookup_error"] = PASSIVE_SKIP_NOTE
            out["address"] = address_data
        elif not is_ip:
            existing_address = out.get("address", address_data if isinstance(address_data, dict) else {})
            if not isinstance(existing_address, dict):
                existing_address = {}
            # Merge resolved DNS addresses without waiting on another lookup call.
            merged = []
            for value in existing_address.get("addresses", []):
                text = str(value).strip()
                if text and text not in merged:
                    merged.append(text)
            for value in dns_data.get("a", []):
                text = str(value).strip()
                if text and text not in merged:
                    merged.append(text)
            for value in dns_data.get("aaaa", []):
                text = str(value).strip()
                if text and text not in merged:
                    merged.append(text)
            existing_address["addresses"] = merged
            if not str(existing_address.get("canonical_name", "")).strip():
                cname = dns_data.get("cname", [])
                existing_address["canonical_name"] = str(cname[0]).rstrip(".") if cname else lookup_target
            address_data = existing_address
            out["address"] = address_data
            emit(out)

        if passive and not network_ip:
            network_whois_data = {"network_whois_error": "no IP (live DNS not queried in passive-only mode)"}
        else:
            network_whois_data = out.get("network_whois") or self.network_whois_lookup(dns_data, ip_override=network_ip)
        out["network_whois"] = network_whois_data
        emit(out)

        final = {
            "address": address_data,
            "dns": dns_data,
            "mx": mx_data,
            "whois": whois_data,
            "network_whois": network_whois_data,
            "headers": headers_data,
        }
        tenant_raw = out.pop("tenant_raw", None)
        if tenant_raw is not None:
            tenant = cloud_tenant.build(tenant_raw, dns_data.get("txt", []), mx_data.get("mx", []))
            final["tenant"] = self._tenant_parent_fallback(lookup_target, tenant)
            if passive and isinstance(final["tenant"], dict):
                final["tenant"]["dns_skipped"] = True
        if isinstance(out.get("popularity"), dict):
            final["popularity"] = out["popularity"]
        if passive:
            final["passive_only"] = True
        emit(final)
        return final
    @staticmethod
    def _normalize_lookup_target(target: str) -> str:
        value = target.strip()
        if not value:
            return value
        if value.startswith(("http://", "https://")):
            parsed = urlparse(value)
            return parsed.hostname or value
        if "/" in value:
            return value.split("/", 1)[0]
        return value
