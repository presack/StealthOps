"""StealthQueryEngine mixin: domain registration: RDAP (IANA bootstrap first) and port-43 WHOIS, parsing, scope annotation.

Moved verbatim from the old single-file module; the class is assembled in
stealthops/core_ops/__init__.py.
"""

from __future__ import annotations

import re
import threading
from datetime import datetime
from typing import Any, Callable

import requests.adapters
import whois

from stealthops.core_ops._common import (
    RDAP_DOMAIN_TIMEOUT_SECONDS,
    WHOIS_RETRY_DELAY_SECONDS,
    WHOIS_RETRY_MAX_ATTEMPTS,
    WHOIS_TIMEOUT_SECONDS,
    routed_get,
)


class RegistrationMixin:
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
        from stealthops import whois_history as wh
        raw_whois = str(data.get("raw_whois", "") or "")
        tci = wh.parse_tci(raw_whois)
        domain_name = cls._first_non_empty(data, ["domain_name", "domain"]) or domain_fallback
        if not domain_name:
            domain_name = cls._raw_first_value(raw_whois, ["Domain Name"]) or domain_fallback
        name_servers = cls._list_non_empty(data, ["name_servers"])
        if not name_servers:
            name_servers = cls._raw_name_servers(raw_whois)
        if tci:  # TCI glue after the host: "ns1.x.ru. 192.0.2.1, 2001:db8::1"
            name_servers = list(dict.fromkeys(h for h in (wh.tci_ns_host(n) for n in name_servers) if h))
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
            lines.append(f"{'Registrar:':<12} {registrar}")
        lines.append("")
        tci_reg = wh.tci_registrant(tci) if tci else None
        if tci_reg:
            # .ru/.su/.рф: RDAP has no registrant; the TCI registry's own WHOIS names one.
            lines.append("Registrant:  [source: TCI registry WHOIS]")
            for key in ("organization", "name", "taxpayer_id"):
                if tci_reg.get(key):
                    lines.append(f"\t{tci_reg[key]}" + (" (taxpayer ID)" if key == "taxpayer_id" else ""))
            if tci_reg.get("registry_default"):
                lines.append(f"\t[{wh.PRIVATE_PERSON_NOTE}]")
            lines.append("")
        lines.extend(
            [] if tci_reg else cls._build_contact_block(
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
        if tci:
            if tci.get("state"):
                lines.append(f"{'Registry state:':<28} {', '.join(tci['state'])}")
            if tci.get("paid_till") and not expiration:
                lines.append(f"{'Paid till:':<28} {tci['paid_till']}")
            if tci.get("free_date"):
                lines.append(f"{'Free date (released):':<28} {tci['free_date']}")
            if tci.get("admin_contact"):
                lines.append(f"{'Admin contact:':<28} {tci['admin_contact']}")

        return "\n".join(lines).strip()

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
        from stealthops import whois_history as wh
        tci = wh.parse_tci(normalized.get("raw_whois"))
        if tci:
            # .ru/.su/.рф: name servers carry glue IPs; state is one comma list
            if tci.get("name_servers"):
                normalized["name_servers"] = tci["name_servers"]
            if tci.get("state"):
                normalized["status"] = tci["state"]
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
