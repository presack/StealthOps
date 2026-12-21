"""StealthQueryEngine mixin: DoH/DNS answers (Tor-routed per mode, UDP fallback), DNS/MX/address lookups.

Moved verbatim from the old single-file module; the class is assembled in
stealthops/core_ops/__init__.py.
"""

from __future__ import annotations

import ipaddress
import re
from concurrent.futures import ThreadPoolExecutor
from typing import TYPE_CHECKING, Any

import requests.adapters

from stealthops.core_ops._common import (
    DNS_LIFETIME_SECONDS,
    DOH_TIMEOUT_SECONDS,
    DnsNameError,
    NO_PTR_NOTE,
    _DNS_TYPE_CODES,
    _DOH_URL,
)


if TYPE_CHECKING:  # dnspython is imported lazily (plain-DNS fallback only)
    import dns.resolver


class DnsMixin:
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

    def _doh_payload(self, name: str, record_type: str, proxies: dict[str, str] | None) -> dict[str, Any]:
        response = self._doh_session(bool(proxies)).get(
            _DOH_URL,
            params={"name": name, "type": record_type},
            headers={"accept": "application/dns-json"},
            proxies=proxies,
            timeout=DOH_TIMEOUT_SECONDS,
        )
        response.raise_for_status()
        payload = response.json()
        return payload if isinstance(payload, dict) else {}

    def _doh_answers(self, name: str, record_type: str, proxies: dict[str, str] | None) -> list[dict[str, Any]]:
        payload = self._doh_payload(name, record_type, proxies)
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
            import dns.resolver  # fallback only: dnspython costs ~140 ms to import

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
        import dns.resolver

        resolver = dns.resolver.Resolver(configure=True)
        resolver.nameservers = ["1.1.1.1", "8.8.8.8"]
        resolver.port = 53
        return resolver

    def _resolver_query(self, name: str, rtype: str, lifetime: float = DNS_LIFETIME_SECONDS) -> list[str]:
        import dns.resolver

        try:
            answers = self._resolver_fallback().resolve(name, rtype, lifetime=lifetime)
            return [str(record).rstrip(".") for record in answers]
        except dns.resolver.NoAnswer:
            return []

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

    # -- mail authentication records + DNSSEC (domain targets, live DNS) ----------

    def _txt_or_empty(self, name: str) -> list[str]:
        try:
            return self._dns(name, "TXT")[0]
        except DnsNameError:
            return []

    def email_auth_probe(self, domain: str, dkim_selectors: list[str] | None = None) -> dict[str, Any]:
        """TXT at _dmarc / _smtp._tls / _mta-sts / default._bimi (+ <selector>._domainkey on request),
        in parallel, routed like every other DNS query.  A subdomain without its own DMARC record
        inherits the organizational domain's: asked as well (via_parent)."""
        domain = domain.lower().rstrip(".")
        names = {"dmarc": f"_dmarc.{domain}", "tls_rpt": f"_smtp._tls.{domain}",
                 "mta_sts": f"_mta-sts.{domain}", "bimi": f"default._bimi.{domain}"}
        selectors = [s.strip().lower() for s in dkim_selectors or [] if re.fullmatch(r"[A-Za-z0-9._-]{1,63}", s.strip())]
        out: dict[str, Any] = {"errors": {}}
        jobs = dict(names, **{f"dkim:{s}": f"{s}._domainkey.{domain}" for s in selectors})
        with ThreadPoolExecutor(max_workers=min(8, len(jobs))) as pool:
            futures = {key: pool.submit(self._txt_or_empty, name) for key, name in jobs.items()}
            for key, future in futures.items():
                try:
                    txt = future.result()
                except Exception as exc:
                    out["errors"][key] = self._short_error(exc)
                    txt = []
                if key.startswith("dkim:"):
                    out.setdefault("dkim", []).append({"selector": key[5:], "txt": txt})
                else:
                    out[key] = {"name": jobs[key], "txt": txt}
        has_dmarc = any("v=dmarc1" in str(t).lower() for t in out["dmarc"]["txt"])
        parent = self._guess_domain_from_host(domain)
        if not has_dmarc and parent and parent != domain and "dmarc" not in out["errors"]:
            try:
                txt = self._txt_or_empty(f"_dmarc.{parent}")
                if any("v=dmarc1" in str(t).lower() for t in txt):
                    out["dmarc"] = {"name": f"_dmarc.{parent}", "txt": txt, "via_parent": True}
            except Exception as exc:
                out["errors"]["dmarc_parent"] = self._short_error(exc)
        if not out["errors"]:
            out.pop("errors")
        return out

    def dnssec_status(self, domain: str) -> dict[str, Any]:
        """Is the registrable domain signed (DS at the parent) and does it validate (the resolver's AD
        flag on its SOA)?  Two DoH queries, routed like DNS."""
        self._require_live(f"DNSSEC {domain}:")
        zone = self._guess_domain_from_host(domain.lower().rstrip(".")) or domain.lower().rstrip(".")
        proxies = self._proxies_for("dns") if self.uses_tor("dns") else None

        def ask(rtype: str) -> dict[str, Any]:
            try:
                return self._doh_payload(zone, rtype, proxies)
            except Exception:
                if proxies and self._fallback_allowed():
                    return self._doh_payload(zone, rtype, None)
                raise
        ds, soa = ask("DS"), ask("SOA")
        ds_records = [a for a in ds.get("Answer") or [] if isinstance(a, dict) and a.get("type") == 43]
        out: dict[str, Any] = {"zone": zone, "ds_records": len(ds_records), "resolver": "Cloudflare DoH"}
        if soa.get("Status") == 2:
            out.update(signed=bool(ds_records), validated=False,
                       status="validation failed (SERVFAIL): broken or expired signatures, or a server error")
        elif ds_records:
            validated = bool(soa.get("AD"))
            out.update(signed=True, validated=validated,
                       status="signed and validated" if validated else "signed (DS at parent), not validated")
        else:
            out.update(signed=False, validated=False, status="not signed (no DS record at the parent)")
        return out

    def _route_dns(self, name: str, rtype: str) -> list[str]:
        """Single-record lookup honoring the routing mode (raises on failure)."""
        return self._dns(name, rtype)[0]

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
        if [str(r).strip().rstrip(".").strip() for r in records] == ["0"]:
            # RFC 7505 null MX ("0 ."): the domain accepts no mail.  Not a host.
            result["null_mx"] = True
            if warning:
                result["mx_warning"] = warning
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
                    result["reverse_dns"] = NO_PTR_NOTE
            except DnsNameError:
                # No PTR record is a normal answer for many addresses, not a failure.
                result["canonical_name"] = domain
                result["reverse_dns"] = NO_PTR_NOTE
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
