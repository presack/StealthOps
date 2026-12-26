"""StealthService mixin: Censys Platform search/aggregate, host history and credit balance.

Methods move here unchanged from the old single-file service.py; the class is
assembled in stealthops/service/__init__.py.
"""

from __future__ import annotations

import hashlib
import ipaddress
import re
import time
from typing import Any, Callable

from stealthops import budget, cache, entities as ent, noise
from stealthops.utils import redact_obj, refang

from stealthops.service._common import CENSYS_CREDITS_TTL, CENSYS_LOW_CREDITS, MAX_LIST_CAP, _iso


class CensysToolsMixin:

    # ------------------------------------------------------------ Censys

    def _censys_keys(self) -> list[str]:
        # Platform calls need a personal access token; legacy API ID/secret pairs can't make them.
        return [k for k in self.manager._keys.get("censys", []) if k.startswith("pat:")]

    def _censys(self, fn: Callable[[str], dict[str, Any]]) -> dict[str, Any]:
        return self._keyed_call("censys", fn, keys=self._censys_keys(), retry_codes=("401", "429"))

    def _censys_budget_sync(self, fresh: bool = False) -> dict[str, Any]:
        """Organization ID status + credit balance (free call, cached 10 min).  The balance caps
        the `censys` budget (month = used so far + credits left) unless STEALTHOPS_BUDGET_CENSYS is set."""
        from stealthops.enrichment.providers import censys
        keys = self._censys_keys()
        info: dict[str, Any] = {"organization_id_configured": censys.org_configured()}
        if not keys or not info["organization_id_configured"]:
            if keys:
                info["hint"] = censys.ORG_REQUIRED_HINT
            return info
        ck = hashlib.sha256((keys[0] + "\x1f" + censys._read_org_id()).encode()).hexdigest()
        hit = None if fresh else cache.get(ck, "censys:credits", ttl=CENSYS_CREDITS_TTL)
        if hit:
            account = hit[0]
        else:
            account = redact_obj(censys.credits(keys[0]), self._secrets())
            if not account.get("error"):
                cache.put(ck, "censys:credits", account)
        info.update(account)
        balance = account.get("balance")
        if isinstance(balance, (int, float)):
            used = budget.usage("censys").get("month", 0)
            budget.set_runtime_limits("censys", {"month": int(used + balance)})
            info["budget_source"] = budget.limits_source("censys")
        return info

    def _censys_ready(self, tool: str, target: str, target_type: str | None) -> dict[str, Any] | None:
        """An error envelope when Censys can't run this tool, else None."""
        from stealthops.enrichment.providers import censys
        reason = self._skip_reason("censys", "ip")
        if reason:
            return self._envelope(tool, target, target_type=target_type, error=reason)
        if not self._censys_keys():
            return self._envelope(tool, target, target_type=target_type, error="censys_pat_required",
                                  warnings=["Censys Platform tools need a personal access token in CENSYS_API_KEY "
                                            "(legacy API ID/secret pairs can't call the Platform API)"])
        if not censys.org_configured():
            return self._envelope(tool, target, target_type=target_type, error="organization_id_required",
                                  warnings=[censys.ORG_REQUIRED_HINT])
        return None

    def _censys_quota(self, warnings: list[str]) -> dict[str, Any]:
        account = self._censys_budget_sync()
        quota: dict[str, Any] = {"censys": budget.snapshot("censys")}
        if account.get("balance") is not None:
            quota["censys_account"] = {"credits_left": account.get("balance"),
                                       "expires": account.get("expires")}
            if account["balance"] < CENSYS_LOW_CREDITS:
                warnings.append(f"Censys organization has {account['balance']} credits left")
        return quota

    def censys_search(self, query: str, page_size: int = 25, cursor: str | None = None, count_only: bool = False,
                      by: str | None = None, buckets: int = 10, fields: list[str] | str | None = None,
                      fresh: bool = False, defang: bool = False) -> dict[str, Any]:
        """Censys Platform search (CenQL) over the current index (the API has no historical
        search: use censys_history per IP).  A page of up to 100 hits costs 1 credit; count_only
        fetches one hit just for the total (1 credit); by=<field> returns value counts instead
        (aggregate, 1 credit), e.g. by="host.services.port" or "host.autonomous_system.asn".
        Host hits carry `matched_services`: per matched service the port, scan_time, title,
        body_sha256, html_assets (script/link URLs, ?v= stamps kept) and the loaded resources'
        SHA256s, SSH host key).  fields=[...] asks Censys for those fields only and adds
        `fields: {path: values}` to every hit (values inside a service carry its port), e.g.
        host.services.ssh.server_host_key.fingerprint_sha256; leave out host.services.endpoints.*
        and the matched-service detail goes with it."""
        def run() -> dict[str, Any]:
            from stealthops.enrichment.providers import censys
            self._refresh_keys()
            q = str(query or "").strip()
            if not q or len(q) > 1000:
                return self._envelope("censys_search", q[:80], error="query must be 1-1000 characters")
            not_ready = self._censys_ready("censys_search", q, "query")
            if not_ready:
                return not_ready
            warnings: list[str] = []
            if isinstance(fields, str):
                field_list = [f.strip() for f in fields.split(",") if f.strip()]
            else:
                field_list = [str(f).strip() for f in fields or [] if str(f).strip()]
            if any(not re.fullmatch(r"[a-z0-9_.]{1,120}", f) for f in field_list) or len(field_list) > 50:
                return self._envelope("censys_search", q, target_type="query",
                                      error="fields must be up to 50 field names such as host.ip")
            self._censys_budget_sync()
            key_q = q.encode("utf-8").hex()
            results: dict[str, Any] = {}
            found: list[dict[str, Any]] = []
            extra: dict[str, Any] = {}
            if by:
                field = str(by).strip()
                if not re.fullmatch(r"[a-z0-9_.]{1,120}", field):
                    return self._envelope("censys_search", q, target_type="query", error="by must be a field name "
                                          "such as host.services.port")
                n = max(1, min(int(buckets or 10), 100))
                ck, scope = f"{key_q}\x1f{field}\x1f{n}", "censys:aggregate"
                fn: Callable[[str], dict[str, Any]] = lambda key: censys.aggregate(q, field, key, n)
            else:
                size = 1 if count_only else max(1, min(int(page_size or 25), 100))
                ck = f"{key_q}\x1f{(cursor or '').encode().hex()}\x1f{size}\x1f{','.join(field_list)}"
                scope = "censys:search"
                fn = lambda key: censys.search(q, key, page_size=size, page_token=cursor or None,
                                               fields=field_list or None)
            hit = None if fresh else cache.get(ck, scope)
            cached_at = None
            if hit:
                payload, fetched = hit
                cached_at = _iso(fetched)
                extra["credit_cost"] = 0
            else:
                payload = self._censys(fn)
                if payload.get("error") == "budget_exhausted":
                    return self._envelope("censys_search", q, target_type="query", error="budget_exhausted",
                                          quota=self._censys_quota(warnings), warnings=warnings)
                extra["credit_cost"] = payload.get("calls_made", 0)
                if not payload.get("error"):
                    cache.put(ck, scope, payload)
            error = payload.get("error")
            if error:
                warnings.append(f"censys: {error}")
            extra["total"] = payload.get("total")
            if by:
                extra["field"] = payload.get("field")
                extra["other_count"] = payload.get("other_count")
            else:
                if payload.get("next_page_token") and not count_only:
                    extra["next_cursor"] = payload["next_page_token"]
                    warnings.append(f"{payload.get('total')} matches; pass cursor=next_cursor for the next page "
                                    "(1 credit), or narrow with by=<field> first")
                if payload.get("fields_note"):
                    warnings.append(payload["fields_note"])
                for row in payload.get("hits") or []:
                    kind = row.get("kind")
                    if kind == "host" and row.get("ip"):
                        found.append(ent._entity("ip", str(row["ip"]), "censys", f"Censys match for {q[:80]}",
                                                 link=row.get("link")))
                    elif kind == "web" and row.get("hostname") and ent.classify(str(row["hostname"])) == "domain":
                        found.append(ent._entity("domain", str(row["hostname"]), "censys",
                                                 f"Censys web property match for {q[:60]}",
                                                 last_seen=row.get("scan_time")))
                    elif kind == "cert":
                        for name in (row.get("names") or [])[:20]:
                            name = str(name).lstrip("*.")
                            if ent.classify(name) == "domain":
                                found.append(ent._entity("domain", name, "censys", "name on a matching certificate",
                                                         first_seen=row.get("not_before"),
                                                         last_seen=row.get("not_after"), link=row.get("link")))
                if count_only:
                    payload = {k: v for k, v in payload.items() if k != "hits"}
            results["censys"] = {"ok": not error, "class": "passive-third-party", "cached_at": cached_at,
                                 "data": payload, "error": error}
            entities = noise.tag_entities(ent.dedupe(found), "", {})
            return self._envelope("censys_search", q, target_type="query", results=results, entities=entities,
                                  warnings=warnings, defang=defang, quota=self._censys_quota(warnings),
                                  cap=MAX_LIST_CAP, result_cap=100, **extra)
        return self._safe("censys_search", query, run)

    def censys_credits(self, fresh: bool = False) -> dict[str, Any]:
        """Censys organization credit balance and expiry (free call, cached 10 minutes; fresh=True
        asks again).  Also sets the `censys` budget ceiling to the balance."""
        def run() -> dict[str, Any]:
            self._refresh_keys()
            not_ready = self._censys_ready("censys_credits", None, None)
            if not_ready:
                return not_ready
            account = self._censys_budget_sync(fresh=fresh)
            warnings: list[str] = []
            if account.get("error"):
                warnings.append(f"censys: {account['error']}")
            return self._envelope("censys_credits", None, results={"censys": {
                "ok": not account.get("error"), "class": "passive-third-party", "data": account,
                "error": account.get("error")}}, warnings=warnings, quota=self._censys_quota(warnings),
                credits_left=account.get("balance"))
        return self._safe("censys_credits", None, run)

    def censys_history(self, ip: str, days: int = 90, max_pages: int = 6, fresh: bool = False,
                       defang: bool = False) -> dict[str, Any]:
        """Censys host timeline for an IP: per-port spans (protocol, title, status, server, software,
        cert, JARM, SSH banner) with first/last seen, hostnames that resolved to the IP (forward
        DNS) and reverse DNS over time, and a change list.  Pages of 100 events cost 1 credit each;
        it walks back `days` but stops after max_pages.  Never contacts the IP."""
        def run() -> dict[str, Any]:
            from stealthops.enrichment.providers import censys
            self._refresh_keys()
            clean = refang(str(ip or "").strip())
            try:
                addr = ipaddress.ip_address(clean)
            except ValueError:
                return self._envelope("censys_history", clean, error="censys_history needs an IP address")
            if not addr.is_global:
                return self._envelope("censys_history", clean, error="not a public IP address")
            not_ready = self._censys_ready("censys_history", clean, "ip")
            if not_ready:
                return not_ready
            span_days = max(1, min(int(days or 90), 730))
            pages = max(1, min(int(max_pages or 6), 50))
            warnings: list[str] = []
            self._censys_budget_sync()
            ck = f"{clean}\x1f{span_days}\x1f{pages}"
            hit = None if fresh else cache.get(ck, "censys:history")
            cached_at = None
            credit_cost = 0
            if hit:
                payload, fetched = hit
                cached_at = _iso(fetched)
            else:
                now = time.time()
                start = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(now))
                end = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(now - span_days * 86400))
                payload = self._censys(lambda key: censys.timeline(clean, key, start, end, max_pages=pages))
                if payload.get("error") == "budget_exhausted":
                    return self._envelope("censys_history", clean, target_type="ip", error="budget_exhausted",
                                          quota=self._censys_quota(warnings), warnings=warnings)
                credit_cost = payload.get("calls_made", 0)
                if not payload.get("error"):
                    cache.put(ck, "censys:history", payload)
            error = payload.get("error")
            if error:
                warnings.append(f"censys: {error}")
                if "historical data" in str(error) or "http 403" in str(error):
                    warnings.append("the Censys plan limits how far back history goes: try fewer days")
            if payload.get("page_error"):
                warnings.append(f"censys: stopped early: {payload['page_error']}")
            if not error and not payload.get("complete"):
                warnings.append(f"covered back to {payload.get('covered_back_to')} of the {span_days} days asked "
                                f"after {payload.get('pages')} pages: raise max_pages to go further (1 credit "
                                "per 100 events; routine re-scans fill most pages)")
            found: list[dict[str, Any]] = []
            for item in payload.get("forward_dns") or []:
                if ent.classify(item.get("name", "")) == "domain":
                    found.append(ent._entity("domain", item["name"], "censys",
                                             "resolved to this IP (Censys forward DNS)",
                                             first_seen=item.get("first_seen"), last_seen=item.get("last_seen")))
            for item in payload.get("reverse_dns") or []:
                if ent.classify(item.get("name", "")) == "domain":
                    found.append(ent._entity("domain", item["name"], "censys", "reverse DNS (Censys)",
                                             first_seen=item.get("first_seen"), last_seen=item.get("last_seen")))
            if len(payload.get("forward_dns") or []) > 5:
                warnings.append("many names resolve here: on shared hosting most are unrelated tenants; weigh the "
                                "first/last seen dates against your incident window")
            if noise.cdn_for_ip(clean):
                warnings.append(f"CDN address ({noise.cdn_for_ip(clean)}): history describes the CDN edge, not the site")
            entities = noise.tag_entities(ent.dedupe(found), clean, {})
            return self._envelope("censys_history", clean, target_type="ip",
                                  results={"censys": {"ok": not error, "class": "passive-third-party",
                                                      "cached_at": cached_at, "data": payload, "error": error}},
                                  entities=entities, warnings=warnings, defang=defang, credit_cost=credit_cost,
                                  quota=self._censys_quota(warnings), cap=MAX_LIST_CAP, result_cap=MAX_LIST_CAP)
        return self._safe("censys_history", ip, run)
