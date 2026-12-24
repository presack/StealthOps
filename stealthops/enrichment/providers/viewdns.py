"""ViewDNS enrichment adapter."""

from __future__ import annotations

import re
from datetime import datetime
from typing import Any

import requests

from ._shared import ENRICHMENT_TIMEOUT_SECONDS, classify_target, env_flag, extract_domain_from_url, passive_only_active, short_http_error


_EPP_URL_RE = re.compile(r"\s*\(?\s*https?://\S*\)?\s*$")


def epp_statuses(value: Any) -> list[str]:
    """EPP status codes from a WHOIS status field: "clientTransferProhibited https://icann.org/epp#...",
    "client Transfer Prohibited" or comma / newline separated lists -> camelCase tokens, deduplicated."""
    parts = value if isinstance(value, list) else re.split(r"[\n,;]+", str(value or ""))
    out: list[str] = []
    for part in parts:
        text = _EPP_URL_RE.sub("", str(part or "")).strip()
        if not text:
            continue
        words = [w for w in re.split(r"[\s_-]+", text) if w]
        token = words[0][:1].lower() + words[0][1:] + "".join(w[:1].upper() + w[1:] for w in words[1:])
        if token and token not in out:
            out.append(token)
    return out


def run(target: str, key: str) -> dict[str, Any]:
    target_type, normalized = classify_target(target)
    if target_type == "ip":
        out: dict[str, Any] = {"source": "viewdns", "target_type": target_type}
        payload, error = _get("iplocation", {"ip": normalized}, key)
        if error:
            out["error"] = error
        else:
            node = payload.get("response", {}) if isinstance(payload, dict) else {}
            if isinstance(node, dict):
                out.update({
                    "country_name": node.get("country_name"),
                    "region_name": node.get("region_name"),
                    "city": node.get("city"),
                    "latitude": node.get("latitude"),
                    "longitude": node.get("longitude"),
                })

        # reversedns / dnsrecord are live lookups (ViewDNS queries the target's
        # nameservers), so passive-only runs skip them.
        live_ok = not passive_only_active()
        rdns_payload, rdns_error = _get("reversedns", {"ip": normalized}, key) if live_ok else ({}, "skipped")
        if live_ok and not rdns_error and isinstance(rdns_payload, dict):
            response_node = rdns_payload.get("response", {})
            records = response_node.get("rdns", []) if isinstance(response_node, dict) else []
            if isinstance(records, list):
                hostnames: list[str] = []
                for row in records:
                    if isinstance(row, dict):
                        value = str(row.get("name") or row.get("ptr") or "").strip()
                        if value and value not in hostnames:
                            hostnames.append(value)
                if hostnames:
                    out["reverse_dns_hostnames"] = hostnames

        rev_ip_payload, rev_ip_error = _get("reverseip", {"host": normalized}, key)
        if not rev_ip_error and isinstance(rev_ip_payload, dict):
            out.update(_reverse_ip(rev_ip_payload))

        spam_payload, spam_error = _get("spamdblookup", {"ip": normalized}, key)  # IP-only endpoint
        if not spam_error and isinstance(spam_payload, dict):
            out.update(_spam_db(spam_payload))
        elif spam_error:
            out["spam_db_error"] = spam_error

        abuse_payload, abuse_error = _get("abuselookup", {"domain": normalized}, key)
        if not abuse_error and isinstance(abuse_payload, dict):
            contacts = _extract_contact_emails(abuse_payload)
            if contacts:
                out["abuse_contacts"] = contacts
                out["abuse_contact_count"] = len(contacts)
        elif abuse_error:
            out["abuse_contact_error"] = abuse_error

        return out

    domain = normalized if target_type == "domain" else extract_domain_from_url(normalized)
    if not domain:
        return {"source": "viewdns", "target_type": target_type, "error": "unable_to_extract_domain"}

    out = {"source": "viewdns", "target_type": target_type, "domain": domain}

    whois_payload, whois_error = _get("whois/v2", {"domain": domain}, key)
    if whois_error:
        fallback = None if passive_only_active() else _domain_dnsrecord_fallback(domain, key, target_type)
        if fallback:
            out.update(fallback)
        # The other sub-calls still run; the result is an error only if all fail
        # (decided at the end), so reverse-IP/subdomain data isn't thrown away.
        out["partial_whois_error"] = whois_error
    else:
        node = whois_payload.get("response", {}) if isinstance(whois_payload, dict) else {}
        reg = node.get("registryData", {}) if isinstance(node, dict) else {}
        reg_dict = reg if isinstance(reg, dict) else {}
        contacts = {role: _contact(reg_dict.get(field)) for role, field in
                    (("registrant", "registrant"), ("admin", "administrativeContact"), ("tech", "technicalContact"))}
        registrant = contacts["registrant"] or {}
        ns_node = reg_dict.get("nameServers") if isinstance(reg_dict.get("nameServers"), dict) else {}
        name_servers = []
        for row in ns_node.get("hostNames") or []:
            host = str((row.get("Address") or row.get("address") or "") if isinstance(row, dict) else row).strip().rstrip(".").lower()
            if host and host not in name_servers:
                name_servers.append(host)
        status = epp_statuses(reg_dict.get("status"))
        out.update({
            "registrar_iana_id": (node.get("registrarIANAID") or None) if isinstance(node, dict) else None,
            "whois_name_servers": name_servers,
            "domain_status": status,
            "registrant_contact": registrant or None,
            "admin_contact": contacts["admin"],
            "tech_contact": contacts["tech"],
        })
        out.update({
            "domain_name": node.get("domainName") if isinstance(node, dict) else None,
            "registrar_name": node.get("registrarName") if isinstance(node, dict) else None,
            "created_date": reg.get("standardCreatedDate") or reg.get("createdDate") if isinstance(reg, dict) else None,
            "updated_date": reg.get("standardUpdatedDate") or reg.get("updatedDate") if isinstance(reg, dict) else None,
            "expires_date": reg.get("standardExpiresDate") or reg.get("expiresDate") if isinstance(reg, dict) else None,
            "abuse_email": reg.get("abuseEmail") if isinstance(reg, dict) else None,
            "registrant_name": registrant.get("name")
            or _pick_value(node, reg, keys=("registrantName", "registrant_name")),
            "registrant_organization": registrant.get("organization")
            or _pick_value(node, reg, keys=("registrantOrganization", "registrant_organization")),
            "registrant_email": registrant.get("email")
            or _pick_value(node, reg, keys=("registrantEmail", "registrant_email")),
        })

    if passive_only_active():
        out["dnsrecord_skipped"] = "passive-only (live DNS lookup)"
    else:
        dnsrecord_payload, dnsrecord_error = _get("dnsrecord", {"domain": domain}, key)
        if not dnsrecord_error and isinstance(dnsrecord_payload, dict):
            out.update(_extract_dns_records(dnsrecord_payload))
        elif dnsrecord_error:
            out["dnsrecord_error"] = dnsrecord_error

    sub_payload, sub_error = _get("subdomains", {"domain": domain}, key)
    if not sub_error and isinstance(sub_payload, dict):
        subs = _extract_subdomains(sub_payload)
        if subs:
            node = sub_payload.get("response") if isinstance(sub_payload.get("response"), dict) else {}
            total = _as_int(node.get("subdomain_count"))
            out["subdomain_count"] = max(total or 0, len(subs))
            out["subdomains"] = subs
            if (_as_int(node.get("total_pages")) or 1) > 1:
                out["subdomains_more"] = (f"{out['subdomain_count']} subdomains, first page of 1000 kept "
                                          "(ViewDNS pages by 1000)")
    elif sub_error:
        out["subdomains_error"] = sub_error

    ip_hist_payload, ip_hist_error = _get("iphistory", {"domain": domain}, key)
    if not ip_hist_error and isinstance(ip_hist_payload, dict):
        ip_history = _extract_ip_history(ip_hist_payload)
        if ip_history:
            out["ip_history_count"] = len(ip_history)
            out["ip_history"] = ip_history
    elif ip_hist_error:
        out["ip_history_error"] = ip_hist_error

    rev_payload, rev_error = _get("reverseip", {"host": domain}, key)
    if not rev_error and isinstance(rev_payload, dict):
        out.update(_reverse_ip(rev_payload))
    elif rev_error:
        out["reverseip_error"] = rev_error

    # spamdblookup is IP-only (a domain/`host` parameter returns HTTP 400
    # "IP address parameter is required"), so it is not called for domains.

    abuse_payload, abuse_error = _get("abuselookup", {"domain": domain}, key)
    if not abuse_error and isinstance(abuse_payload, dict):
        contacts = _extract_contact_emails(abuse_payload)
        if contacts:
            out["abuse_contacts"] = contacts
            out["abuse_contact_count"] = len(contacts)
    elif abuse_error:
        out["abuse_contact_error"] = abuse_error

    if env_flag("VIEWDNS_ENABLE_PIVOTS", default=False):
        mx_hosts = [str(v).strip() for v in out.get("mx_records", []) if str(v).strip()]
        if mx_hosts:
            reverse_mx_rows: list[dict[str, Any]] = []
            for host in mx_hosts[:3]:
                mx_payload, mx_error = _get("reversemx", {"mx": host}, key)
                if mx_error:
                    continue
                for row in _extract_domains_with_context(mx_payload, "mx", host):
                    if row not in reverse_mx_rows:
                        reverse_mx_rows.append(row)
            if reverse_mx_rows:
                out["reverse_mx_domains"] = reverse_mx_rows
                out["reverse_mx_domain_count"] = len(reverse_mx_rows)

        ns_hosts = [str(v).strip() for v in out.get("ns_records", []) if str(v).strip()]
        if ns_hosts:
            reverse_ns_rows: list[dict[str, Any]] = []
            for host in ns_hosts[:3]:
                ns_payload, ns_error = _get("reversens", {"ns": host}, key)
                if ns_error:
                    continue
                for row in _extract_domains_with_context(ns_payload, "ns", host):
                    if row not in reverse_ns_rows:
                        reverse_ns_rows.append(row)
            if reverse_ns_rows:
                out["reverse_ns_domains"] = reverse_ns_rows
                out["reverse_ns_domain_count"] = len(reverse_ns_rows)

        reverse_whois_query = (
            str(out.get("registrant_email") or "").strip()
            or str(out.get("abuse_email") or "").strip()
            or str(out.get("registrant_organization") or "").strip()
            or str(out.get("registrant_name") or "").strip()
        )
        if reverse_whois_query:
            rw_payload, rw_error = _get("reversewhois", {"q": reverse_whois_query}, key)
            if not rw_error and isinstance(rw_payload, dict):
                rw_rows = _extract_domains_with_context(rw_payload, "query", reverse_whois_query)
                if rw_rows:
                    out["reverse_whois_query"] = reverse_whois_query
                    out["reverse_whois_domains"] = rw_rows
                    out["reverse_whois_domain_count"] = len(rw_rows)
            elif rw_error:
                out["reverse_whois_error"] = rw_error
    else:
        out["pivot_lookups_skipped"] = True

    meta = {"source", "target_type", "domain", "pivot_lookups_skipped"}
    has_data = any(v not in (None, "", [], {}) for k, v in out.items()
                   if k not in meta and not k.endswith("_error"))
    if not has_data and out.get("partial_whois_error"):
        out["error"] = out.pop("partial_whois_error")
    return out


def summary(payload: dict[str, Any]) -> str:
    domain = payload.get("domain") or "-"
    sub_count = payload.get("subdomain_count") or 0
    return f"viewdns domain={domain} subdomains={sub_count}"


# whois/v2 asks the registry/registrar live: often slower than the default timeout.
WHOIS_TIMEOUT = (6, 20)
SLOW_ENDPOINTS = {"whois/v2": (WHOIS_TIMEOUT, 1)}  # endpoint -> (timeout, retries after a timeout)


def _get(endpoint: str, params: dict[str, Any], api_key: str) -> tuple[dict[str, Any], str]:
    query = {"apikey": api_key, "output": "json"}
    query.update(params)
    timeout, retries = SLOW_ENDPOINTS.get(endpoint, (ENRICHMENT_TIMEOUT_SECONDS, 0))
    for attempt in range(retries + 1):
        try:
            response = requests.get(
                f"https://api.viewdns.info/{endpoint}/",
                params=query,
                headers={"accept": "application/json"},
                timeout=timeout,
            )
            break
        except (requests.Timeout, requests.ConnectionError) as exc:
            # A read timeout during the body arrives as ConnectionError("Read timed out").
            timed_out = isinstance(exc, requests.Timeout) or "timed out" in str(exc).lower()
            if timed_out and attempt < retries:
                continue
            return {}, f"{endpoint}: {exc}"
        except requests.RequestException as exc:
            return {}, f"{endpoint}: {exc}"
    if response.status_code >= 400:
        return {}, short_http_error(response)
    try:
        payload = response.json()
    except ValueError:
        return {}, f"{endpoint}: unexpected_non_json_response"
    if not isinstance(payload, dict):
        return {}, "unexpected_non_json_response"
    if payload.get("error"):
        err = payload.get("error")
        if isinstance(err, dict):
            return payload, str(err.get("message") or err.get("code") or "viewdns_error")
        return payload, str(err)
    return payload, ""


def _extract_subdomains(payload: dict[str, Any]) -> list[str]:
    response_node = payload.get("response", {})
    rows = response_node.get("subdomains", []) if isinstance(response_node, dict) else []
    out: list[str] = []
    if isinstance(rows, list):
        for row in rows:
            if not isinstance(row, dict):
                continue
            value = str(row.get("subdomain") or row.get("name") or "").strip()
            if not value or any(o.split(" ", 1)[0] == value for o in out):
                continue
            ips = [str(i).strip() for i in (row.get("ips") or []) if str(i).strip()]
            seen = str(row.get("last_resolved") or "").strip()
            note = "; ".join(x for x in (", ".join(ips[:5]), seen) if x)
            out.append(f"{value} ({note})" if note else value)
    priority_roots = {
        "www", "api", "app", "mail", "mx", "ns", "vpn", "sso", "portal", "login",
        "auth", "owa", "webmail", "cdn", "edge", "gateway", "admin", "prod", "staging", "stage", "dev", "test",
    }

    def score(hostname: str) -> tuple[int, int, int, str]:
        host = hostname.strip().lower()
        labels = [part for part in host.split(".") if part]
        depth = len(labels)
        left = labels[0] if labels else host
        left_root = left.split("-", 1)[0]
        bonus = 0
        if left in priority_roots or left_root in priority_roots:
            bonus += 100
        if any(ch.isdigit() for ch in left):
            bonus -= 15
        if len(left) >= 20:
            bonus -= 10
        return (-bonus, depth, len(host), host)

    return sorted(out, key=score)


def _extract_ip_history(payload: dict[str, Any]) -> list[str]:
    response_node = payload.get("response", {})
    rows = response_node.get("records", []) if isinstance(response_node, dict) else []
    grouped: dict[str, list[str]] = {}
    owners: dict[str, list[str]] = {}
    if isinstance(rows, list):
        for row in rows:
            if not isinstance(row, dict):
                continue
            ip = str(row.get("ip") or row.get("address") or "").strip()
            date = str(row.get("lastseen") or row.get("date") or "").strip()
            if not ip:
                continue
            grouped.setdefault(ip, [])
            owner = str(row.get("owner") or "").strip()
            if owner and owner.lower() != "unknown":
                owners.setdefault(ip, [])
                if owner not in owners[ip]:
                    owners[ip].append(owner)
            if date:
                grouped[ip].append(date)

    def parse_date(text: str) -> datetime | None:
        text = str(text or "").strip()
        if not text:
            return None
        for fmt in ("%Y-%m-%d", "%Y-%m-%d %H:%M:%S", "%Y/%m/%d"):
            try:
                return datetime.strptime(text, fmt)
            except ValueError:
                continue
        try:
            return datetime.fromisoformat(text.replace("Z", "+00:00"))
        except Exception:
            return None

    summaries: list[tuple[datetime, str]] = []
    for ip, dates in grouped.items():
        clean_dates = sorted({d for d in dates if d})
        parsed = [parse_date(d) for d in clean_dates]
        parsed_ok = [d for d in parsed if d is not None]
        if parsed_ok:
            first_seen_dt = min(parsed_ok)
            last_seen_dt = max(parsed_ok)
            first_seen = first_seen_dt.strftime("%Y-%m-%d")
            last_seen = last_seen_dt.strftime("%Y-%m-%d")
            count = len(clean_dates)
            owner = f"; {' / '.join(owners[ip])}" if owners.get(ip) else ""  # after the dates: entities read them
            summary_str = (
                f"{ip} ({last_seen}, hits={count}{owner})" if first_seen == last_seen
                else f"{ip} ({first_seen}..{last_seen}, hits={count}{owner})"
            )
            summaries.append((last_seen_dt, summary_str))
        else:
            summaries.append((datetime.min, f"{ip} ({' / '.join(owners[ip])})" if owners.get(ip) else ip))

    summaries.sort(key=lambda item: item[0], reverse=True)
    return [s for _, s in summaries]


def _extract_domains(payload: dict[str, Any]) -> list[str]:
    response_node = payload.get("response", {})
    rows = response_node.get("domains", []) if isinstance(response_node, dict) else []
    out: list[str] = []
    if isinstance(rows, list):
        for row in rows:
            if isinstance(row, dict):
                value = str(row.get("name") or row.get("domain") or "").strip()
            else:
                value = str(row).strip()
            if value and value not in out:
                out.append(value)
    return out


def _as_int(value: Any) -> int | None:
    try:
        return int(str(value).replace(",", ""))
    except (TypeError, ValueError):
        return None


_CONTACT_FIELDS = ("name", "organization", "email", "street1", "city", "state", "postalCode", "country",
                   "telephone", "fax")


def _contact(node: Any) -> dict[str, str] | None:
    """A whois/v2 contact object without its empty fields (rawText dropped)."""
    if not isinstance(node, dict):
        return None
    out = {k: str(node[k]).strip() for k in _CONTACT_FIELDS if str(node.get(k) or "").strip()}
    return out or None


def _spam_db(payload: dict[str, Any]) -> dict[str, Any]:
    """spamdblookup: response.dbs = [{name: <blacklist>, result: "ok" | listing text}]."""
    node = payload.get("response") if isinstance(payload.get("response"), dict) else {}
    dbs = node.get("dbs")
    if not isinstance(dbs, list):  # older / unknown shape
        rows = _extract_rows(payload, ("spams", "spamdb", "records", "entries"))
        return {"spam_db_listed": bool(rows), **({"spam_db_hits": rows, "spam_db_hit_count": len(rows)} if rows else {})}
    hits = [{"name": str(d.get("name") or ""), "result": str(d.get("result") or "")}
            for d in dbs if isinstance(d, dict) and str(d.get("result") or "").strip().lower() not in ("ok", "")]
    out: dict[str, Any] = {"spam_db_checked": len(dbs), "spam_db_listed": bool(hits)}
    if hits:
        out["spam_db_hits"] = hits
        out["spam_db_hit_count"] = len(hits)
    return out


def _reverse_ip(payload: dict[str, Any]) -> dict[str, Any]:
    """reverseip: response {domain_count, domains: [{name, last_resolved}]} (first 10,000)."""
    node = payload.get("response") if isinstance(payload.get("response"), dict) else {}
    rows: list[dict[str, Any]] = []
    seen: set[str] = set()
    for row in node.get("domains") or []:
        name = str((row.get("name") or row.get("domain")) if isinstance(row, dict) else row or "").strip().rstrip(".")
        if not name or name.lower() in seen:
            continue
        seen.add(name.lower())
        item: dict[str, Any] = {"domain": name}
        if isinstance(row, dict) and row.get("last_resolved"):
            item["last_seen"] = str(row["last_resolved"])  # ViewDNS keeps one date: the last resolution
        rows.append(item)
    if not rows:
        return {}
    rows.sort(key=lambda r: r.get("last_seen") or "", reverse=True)
    total = max(_as_int(node.get("domain_count")) or 0, len(rows))
    out: dict[str, Any] = {"reverseip_domains": rows, "reverseip_domain_count": total}
    if total > len(rows):
        out["reverseip_more"] = f"{total} domains, {len(rows)} returned (ViewDNS pages by 10,000)"
    return out


def _pick_value(*sources: object, keys: tuple[str, ...]) -> str | None:
    for source in sources:
        if not isinstance(source, dict):
            continue
        for key in keys:
            value = source.get(key)
            if isinstance(value, dict):
                for nested_key in ("value", "name", "organization", "email"):
                    nested = str(value.get(nested_key) or "").strip()
                    if nested:
                        return nested
            text = str(value or "").strip()
            if text:
                return text
    return None


def _extract_rows(payload: dict[str, Any], keys: tuple[str, ...]) -> list[dict[str, Any]]:
    response_node = payload.get("response", {})
    if not isinstance(response_node, dict):
        return []
    for key in keys:
        rows = response_node.get(key)
        if isinstance(rows, list):
            return [row for row in rows if isinstance(row, dict)]
    return []


def _extract_contact_emails(payload: dict[str, Any]) -> list[str]:
    rows = _extract_rows(payload, ("contacts", "abusecontacts", "abuse_contacts", "records"))
    out: list[str] = []
    for row in rows:
        for key in ("email", "contact", "abuse_contact", "abuse_email"):
            value = str(row.get(key) or "").strip()
            if value and value not in out:
                out.append(value)
    response_node = payload.get("response", {})
    if isinstance(response_node, dict):
        direct_contact = str(response_node.get("abusecontact") or "").strip()
        if direct_contact and direct_contact not in out:
            out.append(direct_contact)
        for key in ("email", "abuse_contact", "abuse_email"):
            value = str(response_node.get(key) or "").strip()
            if value and value not in out:
                out.append(value)
    return out


def _extract_domains_with_context(payload: dict[str, Any], label: str, label_value: str) -> list[dict[str, Any]]:
    rows = _extract_rows(payload, ("domains", "records", "results"))
    out: list[dict[str, Any]] = []
    for row in rows:
        domain = str(row.get("name") or row.get("domain") or "").strip()
        if not domain:
            continue
        entry: dict[str, Any] = {"domain": domain, label: label_value}
        last_resolved = str(row.get("last_resolved") or row.get("lastseen") or row.get("date") or "").strip()
        if last_resolved:
            entry["last_resolved"] = last_resolved
        if entry not in out:
            out.append(entry)
    return out


def _extract_dns_records(payload: dict[str, Any]) -> dict[str, Any]:
    response_node = payload.get("response", {})
    records = response_node.get("records", []) if isinstance(response_node, dict) else []
    if not isinstance(records, list):
        return {}
    a_records: list[str] = []
    ns_records: list[str] = []
    mx_records: list[str] = []
    txt_records: list[str] = []
    for row in records:
        if not isinstance(row, dict):
            continue
        record_type = str(row.get("type") or "").strip().upper()
        value = str(row.get("data") or row.get("value") or "").strip()
        if not value:
            continue
        if record_type == "A" and value not in a_records:
            a_records.append(value)
        elif record_type == "NS":
            ns_host = value.rstrip(".")
            if ns_host and ns_host not in ns_records:
                ns_records.append(ns_host)
        elif record_type == "MX":
            parts = value.split()
            mx_host = (parts[-1] if parts else value).rstrip(".")
            if mx_host and mx_host not in mx_records:
                mx_records.append(mx_host)
        elif record_type == "TXT" and value not in txt_records:
            txt_records.append(value)
    return {
        "record_count": len(records),
        "a_records": a_records[:8],
        "ns_records": ns_records[:8],
        "mx_records": mx_records[:8],
        "txt_records": txt_records[:8],
    }


def _domain_dnsrecord_fallback(domain: str, api_key: str, target_type: str) -> dict[str, Any] | None:
    response = requests.get(
        "https://api.viewdns.info/dnsrecord/",
        params={"apikey": api_key, "domain": domain, "output": "json"},
        headers={"accept": "application/json"},
        timeout=ENRICHMENT_TIMEOUT_SECONDS,
    )
    if response.status_code >= 400:
        return None
    payload = response.json()
    out = {"source": "viewdns", "target_type": target_type, "domain": domain, "fallback_used": "dnsrecord"}
    out.update(_extract_dns_records(payload))
    return out


# ---------------------------------------------------------------------------
# Standalone reverse lookups for reverse_lookup (v1.1.31).  Responses carry
# domain_count / result_count, total_pages, current_page; pages hold up to
# 10,000 rows.  Each call spends ViewDNS credits.
# ---------------------------------------------------------------------------
_REVERSE = {"ns": ("reversens", "ns"), "mx": ("reversemx", "mx"), "whois": ("reversewhois", "q")}


def reverse(kind: str, query: str, key: str, page: int = 1) -> dict[str, Any]:
    endpoint, param = _REVERSE.get(kind, (None, None))
    if not endpoint:
        return {"source": "viewdns", "error": f"unsupported_kind:{kind}"}
    payload, error = _get(endpoint, {param: query, "page": max(1, int(page or 1))}, key)
    response = payload.get("response") if isinstance(payload.get("response"), dict) else {}
    rows = response.get("domains") or response.get("matches") or []
    domains = []
    for row in rows if isinstance(rows, list) else []:
        if isinstance(row, dict):
            name = str(row.get("domain") or row.get("name") or "").strip().rstrip(".").lower()
            item = {"domain": name}
            if row.get("created_date"):
                item["created"] = row["created_date"]
            if row.get("registrar"):
                item["registrar"] = row["registrar"]
        else:
            name = str(row).strip().rstrip(".").lower()
            item = {"domain": name}
        if name:
            domains.append(item)

    def as_int(value: Any) -> int | None:
        try:
            return int(str(value).replace(",", ""))
        except (TypeError, ValueError):
            return None

    out: dict[str, Any] = {"source": "viewdns", "kind": kind, "query": query, "domains": domains,
                           "total": as_int(response.get("domain_count") or response.get("result_count")),
                           "total_pages": as_int(response.get("total_pages")), "page": as_int(response.get("current_page"))}
    if error and not domains:
        out["error"] = error
    return out
