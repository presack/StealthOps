"""StealthService mixin: Shodan search, host history and fingerprint pivots (scans: shodan_scan.py).

Methods move here unchanged from the old single-file service.py; the class is
assembled in stealthops/service/__init__.py.
"""

from __future__ import annotations

import ipaddress
import re
from typing import Any, Callable

from stealthops import budget, cache, entities as ent, evidence, fingerprints, noise
from stealthops.utils import refang

from stealthops.service._common import MAX_LIST_CAP, _SHODAN_BUDGET_HINT, _iso


class ShodanToolsMixin:

    # ------------------------------------------------------------ Shodan

    _HTML_HASH_CAVEAT = ("http.html_hash only matches byte-identical pages: pages that embed per-install or "
                         "per-visit values (?v=<timestamp>, CSRF tokens, nonces) have a different hash on every "
                         "host; prefer title_hash, favicon or a static sub-page")

    def _shodan(self, fn: Callable[[str], dict[str, Any]]) -> dict[str, Any]:
        # Paid key first; dev-plan keys answer 403 on filtered searches, so 403 moves to the next key too.
        return self._keyed_call("shodan", fn, keys=self._shodan_key_order(), retry_codes=("401", "403", "429"))

    def shodan_search(self, query: str, page: int = 1, count_only: bool = False, facets: str | None = None,
                      fresh: bool = False, defang: bool = False, _tool: str = "shodan_search",
                      _extra: dict[str, Any] | None = None, include_html: bool = False) -> dict[str, Any]:
        """Shodan search.  The total (and facets) come from the free /count endpoint first; a page of
        results spends one query credit for filtered queries or page > 1 (budget `shodan_search`).
        Each match carries html_assets (script/link URLs with query strings); include_html=True also
        returns the page HTML (up to 64 KB per match)."""
        def run() -> dict[str, Any]:
            from stealthops.enrichment.providers import shodan
            self._refresh_keys()
            q = str(query or "").strip()
            if not q or len(q) > 1000:
                return self._envelope(_tool, q[:80], error="query must be 1-1000 characters")
            reason = self._skip_reason("shodan", "ip")
            if reason:
                return self._envelope(_tool, q, error=reason)
            pg = max(1, int(page or 1))
            warnings: list[str] = []
            extra: dict[str, Any] = dict(_extra or {})
            if "html_hash" in q:
                warnings.append(self._HTML_HASH_CAVEAT)
            fp_meta = (_extra or {}).get("fingerprint") or {}
            m_title = re.search(r'http\.title:"([^"]*)"', q)
            m_hash = re.search(r"http\.title_hash:(-?\d+)", q)
            generic = (fp_meta.get("generic_title")
                       or (fingerprints.generic_title(m_title.group(1)) if m_title else None)
                       or (fingerprints.generic_title(fingerprints.generic_title_for_hash(m_hash.group(1)))
                           if m_hash and fingerprints.generic_title_for_hash(m_hash.group(1)) else None))
            if generic:
                warnings.append(f"{generic}: matches are mostly unrelated hosts; add a second filter (port, org, "
                                "favicon, html) before treating hits as the same operator")
            key_q = q.encode("utf-8").hex()
            hit = None if fresh else cache.get(f"{key_q}\x1f{facets or ''}", "shodan:count")
            if hit:
                counted = hit[0]
            else:
                counted = self._shodan(lambda key: shodan.count(q, key, facets))
                if not counted.get("error"):
                    cache.put(f"{key_q}\x1f{facets or ''}", "shodan:count", counted)
            if counted.get("error"):
                return self._envelope(_tool, q, error=f"shodan: {counted['error']}",
                                      warnings=[_SHODAN_BUDGET_HINT] if counted["error"] == "budget_exhausted" else None)
            extra["total"] = counted.get("total")
            if counted.get("facets"):
                extra["facets"] = counted["facets"]
            costs_credit = ":" in q or pg > 1
            extra["credit_cost"] = 0 if count_only else (1 if costs_credit else 0)
            results: dict[str, Any] = {}
            found: list[dict[str, Any]] = []
            if count_only or not counted.get("total"):
                if not counted.get("total"):
                    extra["credit_cost"] = 0
                    warnings.append("no matches: nothing fetched, no credit spent")
                # mirror the count under results so an empty `results` is never read as "no results"
                count_data: dict[str, Any] = {"count_only": True, "total": counted.get("total")}
                if counted.get("facets"):
                    count_data["facets"] = counted["facets"]
                results["shodan"] = {"ok": True, "class": "passive-third-party", "cached_at": None,
                                     "data": count_data, "error": None}
            else:
                page_key = f"{key_q}\x1f{pg}"
                hit = None if fresh else cache.get(page_key, "shodan:search")
                cached_at = None
                if hit:
                    payload, fetched = hit
                    cached_at = _iso(fetched)
                    extra["credit_cost"] = 0
                else:
                    if costs_credit and self.enforce_budgets:
                        self._shodan_budget_sync()
                        verdict = budget.check("shodan_search")
                        if not verdict.allowed:
                            return self._envelope(_tool, q, error="budget_exhausted",
                                                  quota={"shodan_search": budget.snapshot("shodan_search")},
                                                  warnings=[_SHODAN_BUDGET_HINT], **extra)
                    payload = self._shodan(lambda key: shodan.search(q, key, pg))
                    if costs_credit and not payload.get("error"):
                        budget.record("shodan_search")
                    if not payload.get("error"):
                        cache.put(page_key, "shodan:search", payload)
                error = payload.get("error")
                shown = payload if include_html else shodan.strip_html(payload)
                results["shodan"] = {"ok": not error, "class": "passive-third-party", "cached_at": cached_at,
                                     "data": shown, "error": error}
                if error:
                    warnings.append(f"shodan: {error}")
                for m in payload.get("matches") or []:
                    when = m.get("timestamp")
                    relation = f"Shodan match for {q[:80]}" + (f" (port {m.get('port')})" if m.get("port") else "")
                    if m.get("ip"):
                        found.append(ent._entity("ip", str(m["ip"]), "shodan", relation, first_seen=when,
                                                 last_seen=when, link=f"https://www.shodan.io/host/{m['ip']}"))
                    for name in (m.get("hostnames") or []) + (m.get("domains") or []):
                        if ent.classify(str(name)) == "domain":
                            found.append(ent._entity("domain", str(name), "shodan",
                                                     f"hostname of a Shodan match for {q[:60]}", first_seen=when,
                                                     last_seen=when))
                ips = {m.get("ip") for m in payload.get("matches") or [] if m.get("ip")}
                extra["distinct_ips"] = len(ips)
                total = counted.get("total") or 0
                if total > pg * 100:
                    extra["next_page"] = pg + 1
                    warnings.append(f"{total} matches; this is page {pg} (100 per page). The next page costs a "
                                    "query credit: use facets / count_only to narrow first")
            entities = noise.tag_entities(ent.dedupe(found), "", {})
            info: dict[str, Any] = {}
            if not count_only:
                accounts = {a["index"]: a for a in self._shodan_budget_sync()}
                keys = self.manager._keys.get("shodan", [])
                used_key = getattr(self._last_key, "shodan", None)
                idx = keys.index(used_key) if used_key in keys else (
                    self.manager._keys["shodan"].index(self._shodan_key_order()[0]) if keys else None)
                info = dict(accounts.get(idx) or {}, key_index=idx) if idx is not None else {}
            quota = {"shodan_search": budget.snapshot("shodan_search")}
            if info.get("query_credits") is not None:
                quota["shodan_account"] = {"plan": info.get("plan"), "query_credits_left": info.get("query_credits"),
                                           "key_index": info.get("key_index")}
                limit = (budget.limits_for("shodan_search") or {}).get("month")
                if (limit and budget.limits_source("shodan_search").startswith("STEALTHOPS_")
                        and int(info.get("query_credits") or 0) > 2 * limit):
                    warnings.append(f"your Shodan plan ({info.get('plan')}) has {info.get('query_credits')} query "
                                    f"credits, but StealthOps budgets {limit}/month (the dev-plan default): set "
                                    f"STEALTHOPS_BUDGET_SHODAN_SEARCH=month=<n> to use more")
            return self._envelope(_tool, q, target_type="query", results=results, entities=entities,
                                  warnings=warnings, defang=defang, quota=quota, cap=MAX_LIST_CAP,
                                  result_cap=100, **extra)
        return self._safe(_tool, query, run)

    def shodan_history(self, ip: str, fresh: bool = False, defang: bool = False,
                       include_html: bool = False) -> dict[str, Any]:
        """Per-port banner timeline for an IP (title, hashes, server, cert, html_assets) from Shodan's
        history.  include_html=True adds each span's latest page HTML (up to 64 KB).  Spends no query
        credits; never contacts the IP."""
        def run() -> dict[str, Any]:
            from stealthops.enrichment.providers import shodan
            self._refresh_keys()
            clean = refang(str(ip or "").strip())
            try:
                addr = ipaddress.ip_address(clean)
            except ValueError:
                return self._envelope("shodan_history", clean, error="shodan_history needs an IP address")
            if not addr.is_global:
                return self._envelope("shodan_history", clean, error="not a public IP address")
            reason = self._skip_reason("shodan", "ip")
            if reason:
                return self._envelope("shodan_history", clean, target_type="ip", error=reason)
            hit = None if fresh else cache.get(clean, "shodan:history")
            cached_at = None
            if hit:
                payload, fetched = hit
                cached_at = _iso(fetched)
            else:
                payload = self._shodan(lambda key: shodan.history(clean, key))
                if not payload.get("error"):
                    cache.put(clean, "shodan:history", payload)
            error = payload.get("error")
            warnings = [f"shodan: {error}"] if error else []
            if payload.get("note"):
                warnings.append(payload["note"])
            if payload.get("history_note"):
                warnings.append(payload["history_note"])
            gone = sorted(p for p, row in (payload.get("port_summary") or {}).items() if not row.get("in_current_data"))
            if gone:
                warnings.append(f"not in Shodan's current data (seen only in history): {', '.join(gone[:20])}; "
                                "port_summary.last_seen says when each was last seen")
            queries: list[dict[str, Any]] = []
            seen: set[str] = set()
            found: list[dict[str, Any]] = []
            for port, spans in (payload.get("ports") or {}).items():
                for span in spans:
                    error_page = int(span.get("status") or 0) >= 400
                    for kind, field in (("title_hash", "title_hash"), ("favicon", "favicon_hash"),
                                        ("html_hash", "html_hash"), ("jarm", "jarm"), ("cert_sha256", "cert_sha256")):
                        value = span.get(field)
                        if value in (None, "") or (kind == "jarm" and set(str(value)) == {"0"}):
                            continue
                        if error_page and kind in ("title_hash", "html_hash"):
                            continue  # stock error pages (404/403) match every server of that kind
                        try:
                            q = fingerprints.shodan_query(kind, value)
                        except ValueError:
                            continue
                        if q in seen:
                            continue
                        seen.add(q)
                        strength = "strong"
                        if kind == "title_hash":
                            generic = fingerprints.generic_title(span.get("title"))
                            strength = f"weak: {generic}" if generic else "strong for a distinctive title"
                        elif kind == "html_hash":
                            strength = ("weak: changes with any per-install or per-visit value; confirm it repeats "
                                        "on a second host before relying on it")
                        elif kind == "jarm":
                            strength = "weak alone: shared by every host on the same TLS stack"
                        queries.append({"query": q, "port": port, "strength": strength,
                                        "first_seen": span.get("first_seen"), "last_seen": span.get("last_seen"),
                                        **({"title": span["title"]} if span.get("title") else {})})
                    if span.get("cert_cn") and ent.classify(str(span["cert_cn"]).lstrip("*.")) == "domain":
                        found.append(ent._entity("domain", str(span["cert_cn"]).lstrip("*."), "shodan",
                                                 f"TLS certificate CN on {port}", first_seen=span.get("first_seen"),
                                                 last_seen=span.get("last_seen")))
            queries.sort(key=lambda x: 0 if x["strength"].startswith("strong") else 1)
            for name in payload.get("hostnames") or []:
                if ent.classify(str(name)) == "domain":
                    found.append(ent._entity("domain", str(name), "shodan", "Shodan hostname"))
            data = dict(payload if include_html else shodan.strip_html(payload))
            data["pivot_queries"] = queries
            if any(not s.get("html_hash") for spans in (payload.get("ports") or {}).values() for s in spans
                   if s.get("product")):
                warnings.append("older Shodan banners often carry no http.* hashes: a span without hashes doesn't "
                                "mean the page was different")
            if noise.cdn_for_ip(clean):
                warnings.append(f"CDN address ({noise.cdn_for_ip(clean)}): banners describe the CDN edge, not the site")
            return self._envelope("shodan_history", clean, target_type="ip",
                                  results={"shodan": {"ok": not error, "class": "passive-third-party",
                                                      "cached_at": cached_at, "data": data, "error": error}},
                                  entities=ent.dedupe(found), warnings=warnings, defang=defang,
                                  quota={"shodan": budget.snapshot("shodan")}, cap=MAX_LIST_CAP,
                                  result_cap=MAX_LIST_CAP)
        return self._safe("shodan_history", ip, run)

    def fingerprint_search(self, kind: str, value: str | int | None = None, evidence_sha256: str | None = None,
                           page: int = 1, count_only: bool = False, fresh: bool = False) -> dict[str, Any]:
        """Shodan search for hosts sharing a fingerprint.  value, or computed locally from a file in the
        evidence store (favicon / html_hash / title_hash)."""
        def run() -> dict[str, Any]:
            k = str(kind or "").strip().lower()
            if k not in fingerprints.SHODAN_FILTERS:
                return self._envelope("fingerprint_search", str(value),
                                      error=f"kind must be one of {', '.join(sorted(fingerprints.SHODAN_FILTERS))}")
            computed: dict[str, Any] = {}
            v = value
            if v in (None, "") and evidence_sha256:
                if k not in ("favicon", "html_hash", "title_hash"):
                    return self._envelope("fingerprint_search", evidence_sha256,
                                          error=f"{k} can't be computed from a file: pass value")
                body = evidence.read_blob(evidence_sha256)
                if body is None:
                    return self._envelope("fingerprint_search", evidence_sha256,
                                          error="no such file in the evidence store (use the body sha256 from "
                                                "evidence_list; save it first with asset_hash(save_evidence=true))")
                if k == "favicon":
                    if not fingerprints.is_image(body):
                        return self._envelope("fingerprint_search", evidence_sha256,
                                              error="the stored file is not an image (an error page?): no favicon "
                                                    "hash; take the hash from shodan_history instead")
                    v = fingerprints.favicon_hash(body)
                elif k == "html_hash":
                    v = fingerprints.html_hash(body)
                else:
                    title = fingerprints.page_title(body)
                    if title is None:
                        return self._envelope("fingerprint_search", evidence_sha256, error="saved page has no <title>")
                    v = fingerprints.title_hash(title)
                    computed["title"] = title
                computed.update({"from_evidence": evidence_sha256, "value": v})
            if v in (None, ""):
                return self._envelope("fingerprint_search", "", error="give value or evidence_sha256")
            try:
                q = fingerprints.shodan_query(k, v)
            except ValueError as exc:
                return self._envelope("fingerprint_search", str(v), error=str(exc))
            extra: dict[str, Any] = {"fingerprint": {"kind": k, "value": v, **computed}}
            if k == "title_hash":
                known = fingerprints.generic_title_for_hash(v)
                why = fingerprints.generic_title(computed.get("title") or known) if (computed.get("title") or known) else None
                if why:
                    extra["fingerprint"]["generic_title"] = why
            return self.shodan_search(q, page=page, count_only=count_only, fresh=fresh,
                                      _tool="fingerprint_search", _extra=extra)
        return self._safe("fingerprint_search", str(value or evidence_sha256), run)
