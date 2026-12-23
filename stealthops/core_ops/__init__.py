"""Core investigative operations for StealthOps.

Layout (2026-12-13 refactor): this package keeps routing (uses_tor, _proxies_for, fallbacks),
small shared utilities, tenant/popularity lookups and the orchestration (run_all, run_all_staged);
DNS, registration, network registration and header inspection are mixins (dns.py, registration.py,
network.py, headers.py).  Module-level definitions live in _common.py and are re-exported here.
"""

from __future__ import annotations

import ipaddress
import threading
from concurrent.futures import as_completed, ThreadPoolExecutor
from typing import Any, Callable
from urllib.parse import urlparse

import requests.adapters

from stealthops import cloud_ranges, cloud_tenant, email_auth
from stealthops.tor_engine import TorEngine

from stealthops.core_ops._common import (
    DEFAULT_ROUTE_MODE,
    PASSIVE_SKIP_NOTE,
    PassiveOnlySkip,
    QueryConfig,
    TOR_CATEGORIES,
    normalize_route_mode,
)

from stealthops.core_ops.dns import DnsMixin
from stealthops.core_ops.registration import RegistrationMixin
from stealthops.core_ops.network import NetworkMixin
from stealthops.core_ops.headers import HeadersMixin

import whois  # noqa: E402,F401  (callers/tests reach the library as core_ops.whois)

# Re-exports: `from stealthops.core_ops import X` keeps working for every module-level name.
from stealthops.core_ops._common import (  # noqa: E402,F401  (re-exports)
    COLLECTOR_TRAFFIC_CLASSES,
    default_block_non_tor,
    DNS_LIFETIME_SECONDS,
    DnsNameError,
    DOH_TIMEOUT_SECONDS,
    HTTP_TIMEOUT_SECONDS,
    internet_available,
    MX_LIFETIME_SECONDS,
    NETWORK_WHOIS_BUDGET_SECONDS,
    NETWORK_WHOIS_CACHE_TTL_SECONDS,
    RDAP_DOMAIN_TIMEOUT_SECONDS,
    RDAP_TIMEOUT_SECONDS,
    ROUTE_MODE_SUMMARY,
    ROUTE_MODES,
    routed_get,
    WHOIS_RETRY_DELAY_SECONDS,
    WHOIS_RETRY_MAX_ATTEMPTS,
    WHOIS_TIMEOUT_SECONDS,
)


class StealthQueryEngine(
    DnsMixin,
    RegistrationMixin,
    NetworkMixin,
    HeadersMixin,
):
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
    def _merge_unique(existing: list[str], incoming: list[str]) -> list[str]:
        out = list(existing)
        for item in incoming:
            if item not in out:
                out.append(item)
        return out

    @staticmethod
    def _public_host(host: str) -> bool:
        """True when the name ends in an ICANN public suffix (PTRs to .local / .lan / bare names are not)."""
        try:
            from stealthops import psl
            return psl.has_known_suffix(host)
        except Exception:
            return True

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

    GEOLITE_TTL = 7 * 86400

    def geolite_location(self, prefix: str, ip: str) -> dict[str, Any] | None:
        """Country / city of an IP from RIPEstat's MaxMind GeoLite data, asked per announced prefix
        (one call covers every IP in it; cached 7 days).  RIPEstat sees the prefix, so it rides the
        "registry" route (Tor in strict).  None when unknown or unavailable."""
        from stealthops import cache as _cache
        key = prefix.encode().hex()
        hit = _cache.get(key, "geolite:prefix", ttl=self.GEOLITE_TTL)
        if hit:
            located = hit[0]
        else:
            try:
                proxies = self._proxies_for("registry")
            except RuntimeError:
                return None
            try:
                response = routed_get("https://stat.ripe.net/data/maxmind-geo-lite/data.json", proxies,
                                      params={"resource": prefix, "sourceapp": "stealthops"},
                                      headers={"accept": "application/json"}, timeout=(3, 15))
                response.raise_for_status()
                data = (response.json() or {}).get("data") or {}
            except Exception:
                return None
            located = []
            for res in data.get("located_resources") or []:
                for loc in res.get("locations") or []:
                    located.append({"country": loc.get("country"), "city": loc.get("city"),
                                    "resources": list(loc.get("resources") or [])})
            _cache.put(key, "geolite:prefix", located)
        try:
            addr = ipaddress.ip_address(ip)
        except ValueError:
            return None
        best: tuple[int, dict[str, Any]] | None = None
        for loc in located or []:
            for res in loc.get("resources") or []:
                try:
                    net = ipaddress.ip_network(res, strict=False)
                except ValueError:
                    continue
                if addr.version == net.version and addr in net and (best is None or net.prefixlen > best[0]):
                    best = (net.prefixlen, loc)
        if not best or not (best[1].get("country") or best[1].get("city")):
            return None
        return {"country": best[1].get("country") or None, "city": best[1].get("city") or None}

    def add_cloud_regions(self, cloud: dict[str, Any]) -> None:
        """Fill region for matches attributed by AS number (no published list): GeoLite city/country."""
        todo = [m for m in cloud.get("matches") or [] if m.get("basis") == "asn" and not m.get("region")]
        if not todo:
            return
        with ThreadPoolExecutor(max_workers=min(4, len(todo))) as pool:
            found = list(pool.map(lambda m: self.geolite_location(m["prefix"], m["ip"]), todo))
        for match, loc in zip(todo, found):
            if loc:
                match["region"] = " ".join(v for v in (loc.get("country"), loc.get("city")) if v)
                match["region_basis"] = "geolite"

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
        cnames, ns = [], []
        try:
            cnames = [str(v) for v in self._route_dns(domain, "CNAME")]
        except Exception:
            pass
        try:
            ns = [str(v) for v in self._route_dns(domain, "NS")]
        except Exception:
            pass
        tenant = cloud_tenant.build(raw, dns_data.get("txt", []), mx_data.get("mx", []), cnames=cnames, ns=ns)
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
            if canonical and canonical != lookup_target and not self._public_host(canonical):
                # PTR names like fileserver.local or router.lan: nothing to look up on the internet.
                address_data["ptr_note"] = "PTR name is not a public DNS name (local/private suffix): not looked up"
                dns_target = lookup_target
                whois_target = ""
            elif canonical and canonical != lookup_target:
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

        cloud_ranges.ensure_loading()  # background; the lists are matched locally at the end
        with ThreadPoolExecutor(max_workers=9) as pool:
            live = not passive
            # Mail authentication records (DMARC / TLS-RPT / MTA-STS / BIMI) and DNSSEC: domains, live DNS.
            mail_future = pool.submit(self.email_auth_probe, lookup_target) if live and not is_ip else None
            dnssec_future = pool.submit(self.dnssec_status, lookup_target) if live and not is_ip else None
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
            if mail_future:
                future_map[mail_future] = "email_auth_raw"
            if dnssec_future:
                future_map[dnssec_future] = "dnssec"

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
                    elif key == "email_auth_raw":
                        out[key] = {"errors": {"lookup": self._short_error(exc)}}
                    elif key == "dnssec":
                        out[key] = {"error": self._short_error(exc)}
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
                if key not in ("tenant_raw", "email_auth_raw"):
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
            except DnsNameError:
                dns_data["ptr"] = []  # no PTR record: the address section says so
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
            chain = [str(v) for v in dns_data.get("cname", []) or []]
            if isinstance(address_data, dict):
                chain += [str(address_data.get("canonical_name") or "")] + [str(a) for a in address_data.get("aliases") or []]
            tenant = cloud_tenant.build(tenant_raw, dns_data.get("txt", []), mx_data.get("mx", []),
                                        cnames=[c for c in chain if c], ns=dns_data.get("ns", []))
            final["tenant"] = self._tenant_parent_fallback(lookup_target, tenant)
            if passive and isinstance(final["tenant"], dict):
                final["tenant"]["dns_skipped"] = True
        if isinstance(out.get("popularity"), dict):
            final["popularity"] = out["popularity"]
        mail_raw = out.pop("email_auth_raw", None)
        if isinstance(mail_raw, dict):
            final["email_auth"] = email_auth.build(lookup_target, dns_data.get("txt", []), mail_raw)
        elif passive and not is_ip:
            final["email_auth"] = {"domain": lookup_target, "skipped": PASSIVE_SKIP_NOTE}
        if isinstance(out.get("dnssec"), dict):
            final["dnssec"] = out["dnssec"]
        cloud_ips = [lookup_target] if is_ip else list((address_data or {}).get("addresses") or [])
        cloud = cloud_ranges.describe(cloud_ips)
        if cloud.get("checked"):
            self.add_cloud_regions(cloud)
            final["cloud_hosting"] = cloud
        if cloud_ips:
            from stealthops.enrichment.providers import torproject  # downloaded lists only: no per-IP call
            final["tor"] = dict(torproject.check(cloud_ips), target_is_ip=is_ip)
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
