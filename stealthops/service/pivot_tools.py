"""StealthService mixin: Reverse lookups, record search, baseline checks, certificate transparency.

Methods move here unchanged from the old single-file service.py; the class is
assembled in stealthops/service/__init__.py.
"""

from __future__ import annotations

import ipaddress
import re
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from typing import Any, Callable

from stealthops import budget, cache, entities as ent, noise, pivots
from stealthops.enrichment.manager import PROVIDER_ALIASES
from stealthops.utils import refang

from stealthops.service._common import (
    CT_MASS_ISSUANCE,
    DEFAULT_LIST_CAP,
    URLSCAN_RESULT_LIST_CAP,
    _ct_link,
    _host,
    _iso,
)


class PivotToolsMixin:

    # ------------------------------------------------------------ pivots

    _PIVOT_SOURCES = {"ns": ("dnsdb", "viewdns", "securitytrails"), "mx": ("dnsdb", "viewdns", "securitytrails"),
                      "whois": ("viewdns", "securitytrails"), "txt": ("dnsdb", "securitytrails"), "cname": ("dnsdb",)}

    def _pivot_sources(self, kind: str, sources: list[str] | str | None,
                       warnings: list[str]) -> tuple[list[str], list[dict[str, Any]]]:
        """Sources to query and the ones skipped.  Default: DNSDB for DNS values (dated,
        usually unmetered), else ViewDNS; SecurityTrails only when named (scarce quota)."""
        allowed = self._PIVOT_SOURCES[kind]
        if isinstance(sources, str):
            sources = [s for s in re.split(r"[\s,]+", sources) if s]
        named = [str(s).strip().lower() for s in sources or [] if str(s).strip()]
        named = [PROVIDER_ALIASES.get(s, s) for s in named]
        skipped: list[dict[str, Any]] = []
        for name in named:
            if name not in allowed:
                skipped.append({"provider": name, "reason": f"unsupported_for:{kind}"})
        ready = [p for p in allowed if not self._skip_reason(p, "domain")]
        for p in allowed:
            reason = self._skip_reason(p, "domain")
            if reason and (not named or p in named):
                skipped.append({"provider": p, "reason": reason})
        if named:
            chosen = [p for p in named if p in ready]
        else:
            chosen = [p for p in ready if p != "securitytrails"][:1]
        if not chosen and "securitytrails" in ready and not named:
            chosen = ["securitytrails"]
        if not named and "securitytrails" in ready and "securitytrails" not in chosen:
            warnings.append("SecurityTrails is configured but not used by default (scarce quota): "
                            "pass sources=[\"securitytrails\"] to add it")
        return chosen, skipped

    @staticmethod
    def _since_epoch(seen_after: str | None, name: str = "seen_after") -> int | None:
        """UTC epoch of an ISO date (YYYY-MM-DD = start of that day) or date-time (YYYY-MM-DDTHH:MM[:SS][Z])."""
        if not seen_after:
            return None
        m = re.match(r"^(\d{4})-(\d{2})-(\d{2})(?:[T ](\d{2}):(\d{2})(?::(\d{2}))?(?:\.\d+)?)?\s*(Z|[+-]00:?00)?$",
                     str(seen_after).strip(), re.I)
        if not m:
            raise ValueError(f"{name} must be an ISO date (YYYY-MM-DD) or UTC date-time (YYYY-MM-DDTHH:MMZ)")
        try:
            return int(datetime(int(m.group(1)), int(m.group(2)), int(m.group(3)), int(m.group(4) or 0),
                                int(m.group(5) or 0), int(m.group(6) or 0), tzinfo=timezone.utc).timestamp())
        except ValueError as exc:
            raise ValueError(f"{name}: {exc}") from None

    def _pivot_fetch(self, source: str, kind: str, value: str, max_results: int, since: int | None,
                     fresh: bool, call: Callable[[str], dict[str, Any]],
                     first_since: int | None = None,
                     window: dict[str, int] | None = None) -> tuple[dict[str, Any], str | None]:
        # cache.py lower-cases keys; hex keeps case-sensitive values (TXT tokens) distinct
        cache_key = (f"{source}\x1f{kind}\x1f{value.encode('utf-8').hex()}\x1f{max_results}\x1f{since or ''}"
                     f"\x1f{first_since or ''}")
        extra_window = {k: v for k, v in (window or {}).items() if v}
        if extra_window:
            cache_key += "\x1f" + ",".join(f"{k}={v}" for k, v in sorted(extra_window.items()))
        hit = None if fresh else cache.get(cache_key, "pivot:search")
        if hit:
            payload, fetched = hit
            return payload, _iso(fetched)
        payload = self._keyed_call(source, call)
        if not payload.get("error"):
            cache.put(cache_key, "pivot:search", payload)
        return payload, None

    def _pivot_one(self, source: str, kind: str, value: str, max_results: int, since: int | None,
                   fresh: bool, first_since: int | None = None,
                   window: dict[str, int] | None = None) -> tuple[dict[str, Any], str | None]:
        """window: extra DNSDB time filters, {time_first_before, time_last_before} (epoch seconds)."""
        from stealthops.enrichment.providers import dnsdb, securitytrails, viewdns
        if source == "dnsdb":
            w = {k: v for k, v in (window or {}).items() if v}
            return self._pivot_fetch(source, kind, value, max_results, since, fresh,
                                     lambda key: dnsdb.value_search(kind, value, key, max_results, since,
                                                                    first_since, **w),
                                     first_since, w)
        if source == "viewdns":
            return self._pivot_fetch(source, kind, value, max_results, None, fresh,
                                     lambda key: viewdns.reverse(kind, value, key))
        return self._pivot_fetch(source, kind, value, max_results, None, fresh,
                                 lambda key: securitytrails.domain_search(kind, value, key))

    def _pivot_envelope(self, tool: str, query: str, kind: str, results: dict[str, Any],
                        per_value: dict[str, dict[str, dict[str, Any]]], relation: str, warnings: list[str],
                        skipped: list[dict[str, Any]], limit: int, offset: int, defang: bool,
                        intersect: bool, extra: dict[str, Any]) -> dict[str, Any]:
        """Merge per-value domain sets (intersection for NS/MX pairs) into domain entities."""
        sets = [set(v) for v in per_value.values()]
        names = set.intersection(*sets) if intersect and sets else set().union(*sets) if sets else set()
        found: list[dict[str, Any]] = []
        for name in sorted(names):
            for value, rows in per_value.items():
                row = rows.get(name)
                if not row:
                    continue
                item = ent._entity("domain", name, row["_source"], relation,
                                   first_seen=row.get("first_seen"), last_seen=row.get("last_seen"))
                item["matched"] = value
                if intersect:
                    item["weak_alone"] = True
                found.append(item)
        entities = ent.dedupe(found)
        shared_reason = extra.pop("_shared_noise", None)
        if shared_reason:
            for item in entities:
                item.setdefault("noise", "shared_host")
                item.setdefault("noise_reason", shared_reason)
        noise.tag_known_noise(entities)
        entities.sort(key=lambda e: str(e.get("last_seen") or ""), reverse=True)  # most recent first
        entities.sort(key=lambda e: 1 if e.get("noise") else 0)  # stable: noise last
        extra = {**extra, "domain_count": len(names)}
        return self._envelope(tool, query, target_type=kind, results=results, entities=entities,
                              warnings=warnings, offset=offset, cap=limit, defang=defang, skipped=skipped,
                              quota={p: budget.snapshot(p) for p in results}, **extra)

    def reverse_lookup(self, kind: str, query: str | list[str], limit: int = 50, offset: int = 0,
                       sources: list[str] | str | None = None, seen_after: str | None = None,
                       max_results: int = 2000, defang: bool = False, fresh: bool = False,
                       first_seen_after: str | None = None, first_seen_before: str | None = None,
                       last_seen_before: str | None = None,
                       _tool: str = "reverse_lookup") -> dict[str, Any]:
        """Domains sharing a nameserver (or NS pair/set), MX host, CNAME target or registrant value.
        DNSDB time window: seen_after / last_seen_before filter on the record's LAST sighting,
        first_seen_after / first_seen_before on its FIRST sighting (dates or UTC date-times)."""
        def run() -> dict[str, Any]:
            k = str(kind or "").strip().lower()
            if k not in ("ns", "mx", "cname", "whois"):
                return self._envelope(_tool, str(query), error="kind must be 'ns', 'mx', 'cname' or 'whois'")
            self._refresh_keys()
            warnings: list[str] = []
            try:
                since = self._since_epoch(seen_after)
                first_since = self._since_epoch(first_seen_after, "first_seen_after")
                first_before = self._since_epoch(first_seen_before, "first_seen_before")
                last_before = self._since_epoch(last_seen_before, "last_seen_before")
            except ValueError as exc:
                return self._envelope(_tool, str(query), error=str(exc))
            for lo, hi, lo_name, hi_name in ((first_since, first_before, "first_seen_after", "first_seen_before"),
                                             (since, last_before, "seen_after", "last_seen_before")):
                if lo and hi and hi <= lo:
                    return self._envelope(_tool, str(query), error=f"{hi_name} must be later than {lo_name}")
            window = {"time_first_before": first_before, "time_last_before": last_before}
            if k == "whois":
                values = [refang(str(query if not isinstance(query, list) else query[0]).strip())]
                refusal = pivots.whois_refusal(values[0])
                if refusal:
                    return self._envelope(_tool, values[0], target_type=k, error="pivot_refused",
                                          reason=refusal, sent=False)
            else:
                values = pivots.split_hosts(refang(query) if isinstance(query, str) else [refang(str(q)) for q in query])
                if not values or len(values) > 4:
                    return self._envelope(_tool, str(query), error="give 1-4 host names (an NS pair or set)")
                if k == "cname" and len(values) > 1:
                    return self._envelope(_tool, str(query), error="give one CNAME target host")
                for host in values:
                    if ent.classify(host) != "domain":
                        return self._envelope(_tool, host, error=f"not a host name: {host}")
                    why = pivots.shared_host_warning(k, host)
                    if why:
                        warnings.append(f"{host}: {why}")
            chosen, skipped = self._pivot_sources(k, sources, warnings)
            label = ", ".join(values)
            if not chosen:
                return self._envelope(_tool, label, target_type=k, error="no_source_available", skipped=skipped)
            cap_rows = max(1, min(int(max_results or 2000), 10000))
            results: dict[str, Any] = {}
            per_value: dict[str, dict[str, dict[str, Any]]] = {v: {} for v in values}
            limit_hits: dict[str, list[str]] = {}

            def fetch(source: str, value: str, fs: int | None) -> tuple[dict[str, Any], str | None]:
                return self._pivot_one(source, k, value, cap_rows, since, fresh, fs if source == "dnsdb" else None,
                                       window if source == "dnsdb" else None)

            # A busy NS/MX pair overflows the row limit on each name, so the intersection of two
            # truncated lists misses real matches.  DNSDB can instead return only names FIRST
            # delegated after a date (time_first_after): far fewer rows, and new actor domains
            # are exactly those.  Used when asked, or automatically when a pair overflows.
            strategy = "first_seen_after" if first_since else "seen_after" if since else "all"
            if first_before or last_before:
                strategy = "window: " + ", ".join(
                    f"{n} {v}" for n, v in (("first seen after", first_seen_after), ("first seen before", first_seen_before),
                                            ("last seen after", seen_after), ("last seen before", last_seen_before)) if v)
            if (k in ("ns", "mx") and len(values) > 1 and not first_since and not first_before
                    and since and "dnsdb" in chosen):
                probe = [fetch("dnsdb", v, None)[0] for v in values]
                if any(p.get("limit_hit") for p in probe if not p.get("error")):
                    first_since, strategy = since, "first_seen_after (auto: the pair overflowed the row limit)"
                    warnings.append(f"the pair overflowed {cap_rows} rows per name; switched to domains FIRST "
                                    f"delegated to it after {seen_after} (time_first_after), which finds newly "
                                    "set-up domains completely but misses older ones that moved onto the pair")
            for source in chosen:
                per_source: list[dict[str, Any]] = []
                errors = []
                cached_at = None
                for value in values:
                    payload, cached_at = fetch(source, value, first_since)
                    if payload.get("error"):
                        errors.append(f"{value}: {payload['error']}")
                        if payload["error"] == "budget_exhausted":
                            break
                        continue
                    for row in payload.get("domains") or []:
                        prev = per_value[value].get(row["domain"])
                        if prev is None or (row.get("last_seen") or "") > (prev.get("last_seen") or ""):
                            per_value[value][row["domain"]] = {**row, "_source": source}
                    meta = {kk: payload.get(kk) for kk in ("total", "total_pages", "rows_returned", "limit_hit")
                            if payload.get(kk) is not None}
                    per_source.append({"value": value, "domains_returned": len(payload.get("domains") or []), **meta})
                    if payload.get("limit_hit"):
                        limit_hits.setdefault(source, []).append(value)
                        warnings.append(f"{source} {value}: stopped at {cap_rows} rows; raise max_results (up to 10000) "
                                        "or narrow the window (first_seen_after + first_seen_before, a day or two "
                                        "around the date of interest)" + (
                                            "; the intersection may be incomplete" if len(values) > 1 else ""))
                    if (payload.get("total_pages") or 0) > 1:
                        warnings.append(f"{source} {value}: page 1 of {payload['total_pages']} "
                                        f"({payload.get('total')} domains); this value is very common")
                if (since or first_since or first_before or last_before) and source != "dnsdb":
                    warnings.append(f"{source}: date filters are not supported by this source (unfiltered)")
                error = "; ".join(errors) or None
                results[source] = {"ok": not error or bool(per_source), "class": "passive-third-party",
                                   "cached_at": cached_at, "data": {"queries": per_source}, "error": error}
                if error:
                    warnings.append(f"{source}: {error}")
            intersect = len(values) > 1
            relation = {"ns": "shares nameserver" + ("s " if intersect else " ") + label,
                        "mx": "shares MX host" + ("s " if intersect else " ") + label,
                        "cname": f"CNAME to {label}",
                        "whois": f"same registrant value: {label}"}[k]
            extra: dict[str, Any] = {"kind": k, "values": values, "strategy": strategy,
                                     "complete": not limit_hits}
            if limit_hits and intersect:
                warnings.insert(0, "INCOMPLETE: a name in the set hit the row limit, so domain_count is a lower "
                                "bound and real matches can be missing. This pair is too busy for a plain "
                                "intersection: pass first_seen_after=<date> plus first_seen_before=<date> (domains "
                                "first delegated inside that window) or a narrower seen_after / last_seen_before.")
            if k == "cname":
                warnings.append("names whose CNAME pointed at this host (DNSDB sensors' first/last seen, not the "
                                "change date); a per-customer target links its customers, a platform's shared "
                                "entry host does not")
            if k in ("ns", "mx", "cname") and pivots.shared_host_is_noise(k, values):
                extra["_shared_noise"] = "results of a reverse lookup on a shared provider host (see warnings)"
            if intersect:
                extra["intersection"] = True
                warnings.append("domains matching ALL given hosts; a shared NS/MX pair is weak alone (providers "
                                "reuse pairs across customers): corroborate with registration, hosting or content")
            return self._pivot_envelope(_tool, label, k, results, per_value, relation, warnings, skipped,
                                        limit, offset, defang, intersect, extra)
        return self._safe(_tool, str(query), run)

    def record_search(self, rtype: str, value: str, limit: int = 50, offset: int = 0,
                      sources: list[str] | str | None = None, seen_after: str | None = None,
                      variants: bool = True, max_results: int = 2000, defang: bool = False,
                      fresh: bool = False) -> dict[str, Any]:
        """Domains whose DNS records carry a value: a TXT token (exact, case-sensitive, plus
        case/containing variants), or an NS / MX / CNAME target host (same as reverse_lookup)."""
        def run() -> dict[str, Any]:
            t = str(rtype or "").strip().lower()
            if t in ("ns", "mx", "cname"):
                return self.reverse_lookup(t, value, limit=limit, offset=offset, sources=sources,
                                           seen_after=seen_after, max_results=max_results, defang=defang,
                                           fresh=fresh, _tool="record_search")
            if t != "txt":
                return self._envelope("record_search", value, error="type must be 'txt', 'ns', 'mx' or 'cname'")
            self._refresh_keys()
            from stealthops.enrichment.providers import dnsdb
            clean = str(value or "").strip().strip('"')
            if len(clean) < 8:
                return self._envelope("record_search", clean, error="value too short: give the full token (8+ characters)")
            try:
                since = self._since_epoch(seen_after)
            except ValueError as exc:
                return self._envelope("record_search", clean, error=str(exc))
            warnings: list[str] = []
            if clean.lower().startswith("v=spf1") or clean.lower().startswith("v=dmarc1"):
                warnings.append("SPF/DMARC strings are usually provider boilerplate shared by many domains: weak")
            chosen, skipped = self._pivot_sources("txt", sources, warnings)
            if not chosen:
                return self._envelope("record_search", clean, target_type="txt", error="no_source_available",
                                      skipped=skipped)
            cap_rows = max(1, min(int(max_results or 2000), 10000))
            results: dict[str, Any] = {}
            per_value: dict[str, dict[str, dict[str, Any]]] = {}
            variant_values: list[str] = []
            for source in chosen:
                if source == "dnsdb":
                    exact, cached_at = self._pivot_one("dnsdb", "txt", clean, cap_rows, since, fresh)
                    per_value[clean] = {r["domain"]: {**r, "_source": "dnsdb"} for r in exact.get("domains") or []}
                    data: dict[str, Any] = {"exact": {kk: exact.get(kk) for kk in ("rows_returned", "limit_hit")}}
                    errors = [f"exact: {exact['error']}"] if exact.get("error") else []
                    if variants and not exact.get("error"):
                        found, _ = self._pivot_fetch("dnsdb", "txt-variants", clean, 20, None, fresh,
                                                     lambda key: dnsdb.txt_variants(clean, key, 20))
                        if found.get("error"):
                            errors.append(f"variants: {found['error']}")
                        others = [v for v in found.get("values") or [] if v.get("rdata") != clean][:10]
                        for v in others:
                            rows, _ = self._pivot_fetch("dnsdb", "txt-raw", v["raw_rdata"], cap_rows, since, fresh,
                                                        lambda key, raw=v["raw_rdata"]: dnsdb.raw_search(raw, key, cap_rows, since))
                            per_value[v["rdata"]] = {r["domain"]: {**r, "_source": "dnsdb"} for r in rows.get("domains") or []}
                            variant_values.append(v["rdata"])
                        data["variants"] = [{"value": v, "domains": len(per_value.get(v, {}))} for v in variant_values]
                    if exact.get("limit_hit"):
                        warnings.append(f"dnsdb: stopped at {cap_rows} rows; raise max_results or set seen_after")
                    error = "; ".join(errors) or None
                    results["dnsdb"] = {"ok": not exact.get("error"), "class": "passive-third-party",
                                        "cached_at": cached_at, "data": data, "error": error}
                else:
                    payload, cached_at = self._pivot_one(source, "txt", clean, cap_rows, None, fresh)
                    rows = {r["domain"]: {**r, "_source": source} for r in payload.get("domains") or []}
                    per_value.setdefault(clean, {}).update({kk: vv for kk, vv in rows.items()
                                                            if kk not in per_value.get(clean, {})})
                    results[source] = {"ok": not payload.get("error"), "class": "passive-third-party",
                                       "cached_at": cached_at, "data": {"total": payload.get("total")},
                                       "error": payload.get("error")}
                if results[source].get("error"):
                    warnings.append(f"{source}: {results[source]['error']}")
            if variant_values:
                warnings.append(f"{len(variant_values)} variant value(s) (different case or a longer string containing "
                                "the token) found; their domains carry matched=<variant>: verification tokens are "
                                "case-sensitive, so a case variant is a different token")
            entities_input = {v: rows for v, rows in per_value.items() if rows}
            out = self._pivot_envelope("record_search", clean, "txt", results, entities_input or {clean: {}},
                                       f"TXT record value {clean[:80]}", warnings, skipped, limit, offset, defang,
                                       False, {"type": "txt", "value": clean, "variants": variant_values})
            for item in out.get("entities") or []:
                item["match"] = "exact" if item.get("matched") == clean else "variant"
            return out
        return self._safe("record_search", value, run)

    # ------------------------------------------------------------ Baseline (background rate) check

    @staticmethod
    def _name_matcher(pattern: str) -> Callable[[str], bool] | None:
        p = str(pattern or "").strip().lower().rstrip(".")
        if not p or len(p) > 200 or not re.fullmatch(r"[a-z0-9*?._-]+", p):
            return None
        if "*" in p or "?" in p:
            import fnmatch
            return lambda name: fnmatch.fnmatchcase(name, p)
        return lambda name: name == p or name.endswith("." + p)

    def _sample_ips(self, asn: str | None, count: int, rng: Any) -> tuple[list[str], str | None]:
        if not asn:
            out: list[str] = []
            while len(out) < count:
                addr = ipaddress.IPv4Address(rng.getrandbits(32))
                if addr.is_global and not addr.is_multicast:
                    out.append(str(addr))
            return out, None
        from stealthops.enrichment.providers.ripestat import _get as ripestat_get
        data, err = ripestat_get("announced-prefixes", f"AS{asn}")
        if err:
            return [], f"RIPEstat announced-prefixes: {err}"
        nets = []
        for item in data.get("prefixes") or []:
            try:
                net = ipaddress.ip_network(str(item.get("prefix")), strict=False)
            except ValueError:
                continue
            if net.version == 4 and net.prefixlen <= 30:
                nets.append(net)
        if not nets:
            return [], f"AS{asn} announces no IPv4 prefixes"
        weights = [n.num_addresses for n in nets]
        out = []
        for net in rng.choices(nets, weights=weights, k=count):
            out.append(str(net.network_address + rng.randrange(1, net.num_addresses - 1)))
        return out, None

    def baseline_check(self, name_pattern: str, asn: str | int | None = None, n: int = 20,
                       observed: str | float | None = None, seen_after: str | None = None,
                       max_queries: int | None = None, observed_basis: str = "all_ips") -> dict[str, Any]:
        """How often does a recurring name appear on random IPs (same ASN or global)?  Reverse passive
        DNS (DNSDB) on a random sample; compares with the rate seen on the investigation set."""
        def run() -> dict[str, Any]:
            import random as _random
            from stealthops.enrichment.providers import dnsdb
            self._refresh_keys()
            match = self._name_matcher(name_pattern)
            if not match:
                return self._envelope("baseline_check", name_pattern, error="name_pattern: a domain suffix "
                                      "(example.com) or glob (*.example.com, *bank*.com)")
            reason = self._skip_reason("dnsdb", "ip")
            if reason:
                return self._envelope("baseline_check", name_pattern, error=f"dnsdb: {reason}")
            asn_clean = re.sub(r"(?i)^as", "", str(asn).strip()) if asn not in (None, "") else None
            if asn_clean is not None and not asn_clean.isdigit():
                return self._envelope("baseline_check", name_pattern, error="asn must be a number like 13335 or AS13335")
            size = max(5, min(int(n or 20), 50))
            basis = str(observed_basis or "all_ips").lower()
            if basis not in ("all_ips", "ips_with_dns_data"):
                return self._envelope("baseline_check", name_pattern,
                                      error="observed_basis: 'all_ips' (your hits / all your IPs) or "
                                            "'ips_with_dns_data' (your hits / your IPs that had any passive DNS)")
            obs_rate, obs_text = None, None
            if observed not in (None, ""):
                m = re.fullmatch(r"\s*(\d+)\s*/\s*(\d+)\s*", str(observed))
                try:
                    obs_rate = int(m.group(1)) / int(m.group(2)) if m else float(observed)
                except (ValueError, ZeroDivisionError):
                    return self._envelope("baseline_check", name_pattern, error="observed: 'hits/total' like 12/150")
                obs_text = str(observed)
            since = self._since_epoch(seen_after) if seen_after else None
            rng = _random.SystemRandom()
            sampled: list[dict[str, Any]] = []
            errors: list[str] = []
            tries = 0
            # Each sampled IP is one DNSDB query; global samples need many tries to find IPs with data.
            max_tries = max(1, min(int(max_queries), 400)) if max_queries else size * (8 if not asn_clean else 3)
            while sum(1 for s in sampled if s["names"]) < size and tries < max_tries:
                batch, err = self._sample_ips(asn_clean, min(size, max_tries - tries), rng)
                if err:
                    return self._envelope("baseline_check", name_pattern, error=err)
                tries += len(batch)
                with ThreadPoolExecutor(max_workers=5) as pool:
                    for res in pool.map(lambda ip: self._keyed_call(
                            "dnsdb", lambda key: dnsdb.ip_names(ip, key, 200, since)), batch):
                        if res.get("error"):
                            errors.append(str(res["error"]))
                            continue
                        sampled.append({"ip": res["ip"], "names": res.get("names") or []})
                if len(errors) > size:
                    break
            with_data = [s for s in sampled if s["names"]]
            hits = [{"ip": s["ip"], "names": [x for x in s["names"] if match(x)][:5]} for s in with_data]
            hits = [h for h in hits if h["names"]]
            bg_data = len(hits) / len(with_data) if with_data else None
            bg_all = len(hits) / len(sampled) if sampled else None
            # Compare like with like: the observed rate's denominator decides which background rate.
            bg = bg_all if basis == "all_ips" else bg_data
            verdict, why = "inconclusive", ""
            if not with_data or bg is None:
                why = "no sampled IP had passive-DNS data"
            elif obs_rate is not None:
                if hits and obs_rate <= 2 * bg:
                    verdict, why = "consistent_with_background", "observed rate is no more than 2x the rate on random IPs"
                elif not hits and obs_rate > 3 / len(with_data):
                    verdict, why = "above_background", f"0 of {len(with_data)} random IPs matched"
                elif hits and obs_rate > 3 * bg:
                    verdict, why = "above_background", "observed rate is over 3x the random-IP rate"
                else:
                    why = "rates too close or sample too small: raise n"
            elif hits and (bg_data or 0) >= 0.05:
                verdict, why = "likely_noise", "the name appears on 5% or more of random IPs"
            elif not hits:
                verdict, why = "not_seen_on_random_ips", f"0 of {len(with_data)} random IPs with DNS data matched"
            warnings = [f"spent {tries} DNSDB queries (one per sampled IP; cap {max_tries}, set max_queries)"]
            if errors:
                warnings.append(f"{len(errors)} DNSDB lookups failed (first: {errors[0]})")
            if len(with_data) < size:
                warnings.append(f"only {len(with_data)} of the wanted {size} sampled IPs had passive-DNS data "
                                f"({tries} tried)")
            if verdict in ("consistent_with_background", "likely_noise"):
                warnings.append("treat names matching this pattern as noise; to tag them automatically add the "
                                "domain to known_noise.txt in the StealthOps key folder")
            if not asn_clean:
                warnings.append("global sample: random addresses skew to unused space; an ASN sample (asn=) matches "
                                "the hosting of the investigation set better")
            return self._envelope(
                "baseline_check", name_pattern, target_type="pattern", warnings=warnings,
                quota={"dnsdb": budget.snapshot("dnsdb")},
                baseline={"pattern": name_pattern, "scope": f"AS{asn_clean}" if asn_clean else "global",
                          "ips_tried": tries, "ips_with_dns_data": len(with_data), "matching_ips": len(hits),
                          "background_rate": round(bg, 4) if bg is not None else None,
                          "background_rate_all_ips": round(bg_all, 4) if bg_all is not None else None,
                          "background_rate_ips_with_dns_data": round(bg_data, 4) if bg_data is not None else None,
                          "observed": obs_text, "observed_basis": basis,
                          "observed_rate": round(obs_rate, 4) if obs_rate is not None else None,
                          "dnsdb_queries": tries, "max_queries": max_tries,
                          "verdict": verdict, "reason": why, "examples": hits[:10],
                          "seen_after": seen_after})
        return self._safe("baseline_check", name_pattern, run)

    # ------------------------------------------------------------ Certificate transparency

    def ct_search(self, domain: str, include_expired: bool = False, fresh: bool = False, defang: bool = False,
                  offset: int = 0, limit: int = DEFAULT_LIST_CAP) -> dict[str, Any]:
        """Names in CT-logged certificates for a domain and its subdomains (crt.sh), with validity windows,
        issuers, and other names sharing those certificates."""
        def run() -> dict[str, Any]:
            from stealthops.enrichment.providers import crtsh
            clean = refang(str(domain or "").strip()).lower().rstrip(".")
            host = _host(clean) if "/" in clean else clean
            host = host.lstrip("*.")
            if ent.classify(host) != "domain":
                return self._envelope("ct_search", domain, error="ct_search needs a domain")
            key = f"{host}\x1f{int(bool(include_expired))}"
            hit = None if fresh else cache.get(key, "crtsh")
            cached_at = None
            if hit:
                payload, fetched = hit
                cached_at = _iso(fetched)
            else:
                payload = crtsh.search(host, include_expired)
                if not payload.get("error"):
                    cache.put(key, "crtsh", payload)
            error = payload.get("error")
            if error:
                return self._envelope("ct_search", host, target_type="domain", error=error,
                                      warnings=["crt.sh is often slow or overloaded and the Cert Spotter "
                                                "fallback failed too: retry later"])
            found: list[dict[str, Any]] = []
            children: dict[str, int] = {}
            for item in payload.get("names") or []:
                parent = item["name"].lstrip("*.").split(".", 1)[-1]
                children[parent] = children.get(parent, 0) + 1
            mass = 0
            for item in payload.get("names") or []:
                name = item["name"].lstrip("*.")
                etype = ent.classify(name)  # SANs may carry e-mail addresses (S/MIME, rfc822Name)
                if etype not in ("domain", "email"):
                    continue
                e = ent._entity(etype, name, "crtsh",
                                "wildcard name in a CT-logged certificate" if item["name"].startswith("*.")
                                else "name in a CT-logged certificate", first_seen=item.get("first_seen"),
                                last_seen=item.get("last_seen"), link=_ct_link(item))
                parent = name.split(".", 1)[-1] if "." in name else name
                label = name.split(".", 1)[0]
                if etype == "domain" and not item["name"].startswith("*.") and name != host and (
                        (children.get(parent, 0) > CT_MASS_ISSUANCE and (item.get("certificates") or 0) <= 1)
                        or noise.looks_random(label)):
                    e["noise"] = "ct_mass_issuance"
                    e["noise_reason"] = (f"one of {children.get(parent, 0)} names with their own certificate under "
                                         f"{parent}: on-demand TLS answering scanner-chosen labels, not real hosts")
                    mass += 1
                found.append(e)
            shared = 0
            for item in payload.get("co_certificate_names") or []:
                etype = ent.classify(item["name"].lstrip("*."))
                if etype not in ("domain", "email"):
                    continue
                e = ent._entity(etype, item["name"].lstrip("*."), "crtsh", f"shares a certificate with {host}",
                                first_seen=item.get("first_seen"), last_seen=item.get("last_seen"),
                                link=_ct_link(item))
                if (item.get("shared_cert_names") or 0) > 10:
                    e["noise"] = "shared_certificate"
                    e["noise_reason"] = f"certificate covers {item['shared_cert_names']} unrelated names (CDN/hosting)"
                    shared += 1
                found.append(e)
            entities = noise.tag_entities(ent.dedupe(found), host, {})
            warnings = ["certificate dates are validity windows (not_before..not_after), not DNS observations; "
                        "a name in a certificate may never have resolved"]
            if mass:
                warnings.append(f"{mass} names look like on-demand certificates for scanner-chosen or random labels "
                                "(tagged ct_mass_issuance, tier context, kept out of exports); names on two or more "
                                "certificates were kept as real hosts")
            if payload.get("co_certificate_names"):
                warnings.append(f"{len(payload['co_certificate_names'])} names outside {host} share certificates with "
                                "it: a strong link when the certificate is the operator's own, noise when a CDN or "
                                f"host bundles customers ({shared} tagged shared_certificate)")
            if payload.get("truncated"):
                warnings.append("crt.sh returned more certificates than StealthOps reads: list incomplete")
            if payload.get("source") == "certspotter":
                warnings.append(f"crt.sh was unavailable ({payload.get('crtsh_error')}): these names come from the "
                                "first page of Cert Spotter issuances, so the list may be incomplete; fresh=true "
                                "later retries crt.sh")
            if not include_expired:
                warnings.append("expired certificates excluded: include_expired=true for history (slower)")
            return self._envelope("ct_search", host, target_type="domain",
                                  results={"crtsh": {"ok": True, "class": "passive-third-party", "cached_at": cached_at,
                                                     "data": payload, "error": None}},
                                  entities=entities, warnings=warnings, defang=defang, cap=limit, offset=offset,
                                  result_cap=URLSCAN_RESULT_LIST_CAP)
        return self._safe("ct_search", domain, run)

    def _popularity(self, host: str) -> dict[str, Any] | None:
        """Tranco rank of the registrable domain (cached a day); None when unavailable."""
        return self._engine(passive=True).popularity_lookup(host)
