"""StealthQueryEngine mixin: IP/ASN registration: network WHOIS/RDAP, RIPEstat origin, special-purpose IP context.

Moved verbatim from the old single-file module; the class is assembled in
stealthops/core_ops/__init__.py.
"""

from __future__ import annotations

import ipaddress
import re
import time
from concurrent.futures import as_completed, ThreadPoolExecutor
from typing import Any

import requests.adapters

from stealthops.core_ops._common import (
    NETWORK_WHOIS_BUDGET_SECONDS,
    NETWORK_WHOIS_CACHE_TTL_SECONDS,
    RDAP_TIMEOUT_SECONDS,
    WHOIS_TIMEOUT_SECONDS,
    routed_get,
)


class NetworkMixin:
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
                    NetworkMixin._extract_vcard_field(entity, "fn")
                    or NetworkMixin._extract_vcard_field(entity, "org")
                    or "-"
                )
                email = NetworkMixin._extract_vcard_field(entity, "email") or "-"
                phone = NetworkMixin._extract_vcard_field(entity, "tel") or "-"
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

        now = time.time()
        cached = self._network_whois_cache.get(ip_value)
        if cached and (now - cached[0]) <= NETWORK_WHOIS_CACHE_TTL_SECONDS:
            return dict(cached[1])

        result: dict[str, Any] = {"ip": ip_value}
        special_context = self._special_ip_context(ip_value)
        if special_context:
            class_name, rfc_ref = special_context
            result["network_whois_error"] = f"RDAP unavailable for {class_name} ({rfc_ref})"
            result["asn_unavailable_reason"] = f"ASN is unavailable for {class_name} ({rfc_ref})"
            self._network_whois_cache[ip_value] = (time.time(), dict(result))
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
        deadline = time.time() + NETWORK_WHOIS_BUDGET_SECONDS

        pool = ThreadPoolExecutor(max_workers=min(2, len(urls)))
        future_map = {}
        try:
            remaining = max(0.5, min(RDAP_TIMEOUT_SECONDS, deadline - time.time()))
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

            while future_map and time.time() < deadline:
                remaining_wait = max(0.0, deadline - time.time())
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
            self._network_whois_cache[ip_value] = (time.time(), dict(result))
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

        self._network_whois_cache[ip_value] = (time.time(), dict(result))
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
                    NetworkMixin._extract_vcard_field(entity, "fn")
                    or NetworkMixin._extract_vcard_field(entity, "org")
                    or "-"
                )
                email = NetworkMixin._extract_vcard_field(entity, "email") or "-"
                phone = NetworkMixin._extract_vcard_field(entity, "tel") or "-"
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
